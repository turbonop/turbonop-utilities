//! The export file (`x.exp`) `lib /DEF` writes beside the import library:
//! a COFF object that a link of the DLL takes in place of the `.def` file,
//! holding its export table and its `.def` file's directives.
//!
//! Measured with `lib.exe` 14.52 on x64, x86, and ARM64 (one object):
//!
//! **Sections**: `.edata` (`0x40000040`: initialized data, read), then
//! `.debug$S` (`0x42100040`), then, if there are any, `.drectve`
//! (`0x200`), laid out as `cl` lays objects out.
//!
//! **`.edata`** is the `IMAGE_EXPORT_DIRECTORY` (40 bytes: its time stamp,
//! then the DLL's name, the ordinal base, the counts, and the three tables,
//! relocated), then the address table (4 bytes for each ordinal from the
//! base to the last), the name table and the ordinal table (one entry for
//! each export with a name, sorted by name), then the DLL's name, then each
//! export's name and, for a forwarder, its target (`other.Func`), each with
//! a NUL.
//!
//! The exports are in their import symbols' order ([`Resolved::symbol`]),
//! for everything but the name table: which ordinal one without an ordinal
//! gets, the strings, and the symbols below. The base is the least ordinal
//! given (1 if none was), or less if the exports wouldn't fit below 65536
//! (`A @65535` and `B` give base 65534, and `B` 65534); then each export
//! without an ordinal gets the least one from the base up not yet taken.
//!
//! **Symbols**: `@comp.id` (`0x010090A5`, absolute), `@feat.00` (`0x810`),
//! the two sections' symbols (static, no auxiliary records), `szName`,
//! `rgpv` (if any ordinals), `rgszName` and `rgwOrd` (if any names), the
//! names' symbols `$N<ordinal>` (five digits) in the name table's order,
//! then each export's address: its internal symbol, external and
//! undefined, or for a forwarder a static symbol, named the export's
//! symbol, at the target's string. The relocations (`ADDR32NB`): the
//! directory's four, then each export's address and (if it has a name)
//! the next name table entry.
//!
//! **`.debug$S`** (C13): `S_OBJNAME` (the export file as named), the
//! linker's `S_COMPILE3` (14.52.37029), `S_ENVBLOCK` (`cwd` and `exe`, the
//! linker's path), then an `S_EXPORT` for each export (its ordinal, flags
//! for `CONSTANT`, `DATA`, `PRIVATE`, `NONAME`, an ordinal given, and a
//! forwarder, and its internal symbol); then, if there was a `.def` file,
//! its SHA-256 (zeros for an empty file) and its full path as a file
//! checksum and the string table.
//!
//! **`.drectve`**: a UTF-8 byte order mark, then each directive after a
//! space ([`directives`]).
//!
//! The time stamps (the file header's and the directory's) are the time
//! `lib.exe` ran, or `0xFFFFFFFF` with `/Brepro`.

use core::mem::{offset_of, size_of};

use turbonop_codeview::c13::CV_SIGNATURE_C13;
use turbonop_codeview::lines::{checksum_kind, subsection};
use turbonop_codeview::symbols::{COMPILE3_EXPORT_OBJECT, LANGUAGE_LINK, cpu, export_flags, kind};
use turbonop_coff::relocation::{amd64, arm64, i386};
use turbonop_coff::section_characteristics as scn;
use turbonop_coff::{Machine, StorageClass, object_features};
use turbonop_pe_image::exports::ExportDirectory;

use alloc::borrow::Cow;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};
use turbonop_coff_object::{
    Format, Object, Relocation, Section, SectionData, SectionId, SectionNumber, Symbol, SymbolId,
};

use crate::descriptors::count;
use crate::exports::Resolved;
use crate::{ExportKind, ModuleDefinition, ModuleKind, ModuleOption, SectionAttribute, Statement};

/// The `.def` file, as the export file records it.
#[derive(Clone, Copy, Debug)]
pub struct DefFile<'a> {
    /// Its full path.
    pub path: &'a [u8],
    /// Its contents.
    pub contents: &'a [u8],
}

/// What an export file holds.
#[derive(Clone, Copy, Debug)]
pub struct ExportFile<'a> {
    /// The machine.
    pub machine: Machine,
    /// The DLL's file name.
    pub dll: &'a [u8],
    /// The exports, `PRIVATE` ones too.
    pub exports: &'a [Resolved<'a>],
    /// The directives (without the byte order mark; empty for none).
    pub directives: &'a [u8],
    /// The export file's name, as the output was named (`sub\x.exp`).
    pub name: &'a [u8],
    /// The current directory.
    pub cwd: &'a [u8],
    /// The linker's path (`lib.exe` is `link.exe /LIB`).
    pub exe: &'a [u8],
    /// The `.def` file, if there was one.
    pub def: Option<DefFile<'a>>,
    /// The time stamp: the time it ran, or `None` for `/Brepro`
    /// (`0xFFFFFFFF`).
    pub time: Option<u32>,
    /// The least ordinal the base may be, and the greatest ordinal the
    /// address table must span. An ARM64EC library's native export file
    /// (`x.a64n.exp`) takes the ARM64EC one's base and greatest given
    /// ordinal; an ARM64X library's ARM64EC file's base is at most its
    /// native exports' least given ordinal (measured).
    pub reserved: Option<(u16, Option<u16>)>,
    /// The least number of address table entries, beyond what the
    /// directory counts (measured: in an ARM64EC or ARM64X library's two
    /// export files, room for every export of both, and the native one's
    /// for the ARM64EC one's `NumberOfFunctions`).
    pub slots: u32,
}

/// `@comp.id`: product 0x0100, build 37029.
const COMP_ID: u32 = 0x0100_90A5;
/// `@feat.00`: control flow guard's bit, and a bit every compiler's
/// object has (`lib.exe`'s and `link.exe`'s export files alike).
pub const FEATURES: u32 = object_features::GUARD_CF | 0x10;

/// How many ordinals there are, 0 included: they are 16-bit.
const ORDINAL_COUNT: u32 = 1 << 16;

/// `IMAGE_EXPORT_DIRECTORY`'s layout: `.edata` starts with it.
#[allow(clippy::cast_possible_truncation, reason = "the directory is 40 bytes")]
mod directory {
    use super::{ExportDirectory, offset_of, size_of};

    /// Its size: the address table follows it.
    pub const SIZE: u32 = size_of::<ExportDirectory>() as u32;
    /// `TimeDateStamp`.
    pub const TIME_DATE_STAMP: u32 = offset_of!(ExportDirectory, time_date_stamp) as u32;
    /// `Name`: the DLL's name.
    pub const NAME: u32 = offset_of!(ExportDirectory, name) as u32;
    /// `Base`: the ordinal base.
    pub const BASE: u32 = offset_of!(ExportDirectory, base) as u32;
    /// `NumberOfFunctions`.
    pub const NUMBER_OF_FUNCTIONS: u32 = offset_of!(ExportDirectory, number_of_functions) as u32;
    /// `NumberOfNames`.
    pub const NUMBER_OF_NAMES: u32 = offset_of!(ExportDirectory, number_of_names) as u32;
    /// `AddressOfFunctions`: the address table.
    pub const ADDRESS_OF_FUNCTIONS: u32 = offset_of!(ExportDirectory, address_of_functions) as u32;
    /// `AddressOfNames`: the name table.
    pub const ADDRESS_OF_NAMES: u32 = offset_of!(ExportDirectory, address_of_names) as u32;
    /// `AddressOfNameOrdinals`: the ordinal table.
    pub const ADDRESS_OF_NAME_ORDINALS: u32 =
        offset_of!(ExportDirectory, address_of_name_ordinals) as u32;
}

/// An address table entry's size (an RVA), and a name table entry's.
const ADDRESS_SIZE: u32 = 4;
/// An ordinal table entry's size.
const ORDINAL_SIZE: u32 = 2;

/// The sections' characteristics.
mod characteristics {
    use super::scn;

    /// `.edata`: initialized data, read.
    pub const EDATA: u32 = scn::CNT_INITIALIZED_DATA | scn::MEM_READ;
    /// `.debug$S`: initialized data, 1-byte aligned, discardable, read.
    pub const DEBUG: u32 =
        scn::CNT_INITIALIZED_DATA | scn::aligned(1) | scn::MEM_DISCARDABLE | scn::MEM_READ;
    /// `.drectve`: information for the linker.
    pub const DRECTVE: u32 = scn::LNK_INFO;
    /// `.hexpthk`: code, 16-byte aligned, execute, read, and `GPREL` (as
    /// `lib.exe` has it).
    pub const THUNKS: u32 =
        scn::CNT_CODE | scn::GPREL | scn::aligned(16) | scn::MEM_EXECUTE | scn::MEM_READ;
    /// `.gfids$y`: initialized data, 4-byte aligned, read.
    pub const GUARD_FUNCTIONS: u32 = scn::CNT_INITIALIZED_DATA | scn::aligned(4) | scn::MEM_READ;
}

/// The byte order mark `.drectve` starts with: UTF-8's.
const UTF8_BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";

/// Before an export's symbol: its x64 entry thunk's (ARM64EC).
const THUNK_PREFIX: &[u8] = b"EXP+";

/// The linker's name, in `S_COMPILE3`.
const LINKER_NAME: &[u8] = b"Microsoft (R) LINK\0";
/// The linker's versions, in `S_COMPILE3`: the front end's, then the back
/// end's (major, minor, build, and QFE).
const LINKER_VERSIONS: [u16; 8] = [0, 0, 0, 0, 14, 52, 37029, 0];

/// The ordinal base, and each export's ordinal, for `exports` in their
/// order (see the module's documentation); with `reserved`, the base is at
/// most its least.
pub fn ordinals(
    exports: &[Resolved<'_>],
    order: &[usize],
    reserved: Option<(u16, Option<u16>)>,
) -> (u16, Vec<u16>) {
    let mut taken = vec![false; ORDINAL_COUNT as usize];
    let mut least: Option<u16> = reserved.map(|r| r.0);
    for e in exports {
        if let Some(ordinal) = e.ordinal {
            taken[usize::from(ordinal)] = true;
            least = Some(least.map_or(ordinal, |l| l.min(ordinal)));
        }
    }
    let n = exports.len();
    let mut base = u32::from(least.unwrap_or(1));
    if base + count(n) > ORDINAL_COUNT {
        base = ORDINAL_COUNT.saturating_sub(count(n)).max(1);
    }
    let mut out: Vec<u16> = exports.iter().map(|e| e.ordinal.unwrap_or(0)).collect();
    let mut next = base;
    for &k in order {
        if exports[k].ordinal.is_some() {
            continue;
        }
        while next < ORDINAL_COUNT && taken[next as usize] {
            next += 1;
        }
        let ordinal = u16::try_from(next).unwrap_or(u16::MAX);
        out[k] = ordinal;
        if next < ORDINAL_COUNT {
            taken[next as usize] = true;
        }
    }
    (u16::try_from(base).unwrap_or(u16::MAX), out)
}

/// The greatest ordinal given in `exports`, if any.
pub fn greatest_given(exports: &[Resolved<'_>]) -> Option<u16> {
    exports.iter().filter_map(|e| e.ordinal).max()
}

/// The positions of `exports` sorted by their symbols.
pub fn symbol_order(exports: &[Resolved<'_>]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..exports.len()).collect();
    order.sort_by(|&a, &b| exports[a].symbol.cmp(&exports[b].symbol));
    order
}

/// The export file's directives for `def` (each after a space, without the
/// byte order mark): `/DLL` (for `LIBRARY`) and `/OUT:` (quoted if the name
/// was) for the module, with its `/BASE:` (hexadecimal) and `/SUBSYSTEM:`
/// (`WINDOWS` for `WINDOWAPI`, `CONSOLE` for `WINDOWCOMPAT`); `/HEAP:` and
/// `/STACK:` (decimal, either half may be missing); `/VERSION:`; and a
/// `/SECTION:name,letters` for each section with attributes (of `D`, `E`,
/// `R`, `S`, and `W`, in that order), in the file's order. A module without
/// a name gives none.
pub fn directives(def: &ModuleDefinition<'_>, def_stem: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut put = |s: &[u8]| {
        out.push(b' ');
        out.extend_from_slice(s);
    };
    let sizes = |what: &str, s: crate::Sizes| {
        let r = s.reserve.map(|v| format!("{v}")).unwrap_or_default();
        match s.commit {
            Some(c) => format!("/{what}:{r},{c}"),
            None => format!("/{what}:{r}"),
        }
    };
    for st in &def.statements {
        match *st {
            Statement::Module => {
                let Some(m) = &def.module else { continue };
                if m.name.is_none() {
                    continue;
                }
                if m.kind == ModuleKind::Library {
                    put(b"/DLL");
                }
                let file = m.file_name(def_stem);
                let mut directive = b"/OUT:".to_vec();
                if m.quoted {
                    directive.push(b'"');
                }
                directive.extend_from_slice(&file);
                if m.quoted {
                    directive.push(b'"');
                }
                put(&directive);
                for opt in &m.options {
                    match opt {
                        ModuleOption::Base(b) => put(format!("/BASE:0x{b:x}").as_bytes()),
                        ModuleOption::WindowApi => put(b"/SUBSYSTEM:WINDOWS"),
                        ModuleOption::WindowCompat => put(b"/SUBSYSTEM:CONSOLE"),
                    }
                }
            }
            Statement::Heap(s) => put(sizes("HEAP", s).as_bytes()),
            Statement::Stack(s) => put(sizes("STACK", s).as_bytes()),
            Statement::Version(v) => put(format!("/VERSION:{}.{}", v.major, v.minor).as_bytes()),
            Statement::Section(i) => {
                let s = &def.sections[i];
                let (mut d, mut e, mut r, mut sh, mut w) = (false, false, false, false, false);
                for a in &s.attributes {
                    match a {
                        SectionAttribute::Read | SectionAttribute::ReadOnly => r = true,
                        SectionAttribute::Write => w = true,
                        SectionAttribute::ReadWrite => (r, w) = (true, true),
                        SectionAttribute::Execute | SectionAttribute::ExecuteOnly => e = true,
                        SectionAttribute::ExecuteRead => (e, r) = (true, true),
                        SectionAttribute::Shared => sh = true,
                        SectionAttribute::Discardable => d = true,
                        SectionAttribute::NonShared => {}
                    }
                }
                let letters: Vec<u8> = [(d, b'D'), (e, b'E'), (r, b'R'), (sh, b'S'), (w, b'W')]
                    .iter()
                    .filter(|(on, _)| *on)
                    .map(|&(_, l)| l)
                    .collect();
                if !letters.is_empty() {
                    let mut directive = b"/SECTION:".to_vec();
                    directive.extend_from_slice(s.name);
                    directive.push(b',');
                    directive.extend_from_slice(&letters);
                    put(&directive);
                }
            }
        }
    }
    out
}

/// An ARM64EC export's x64 entry thunk: `mov rax, rsp; mov [rax+20h], rbx;
/// push rbp; pop rbp; jmp` to the export, then `int 3` twice.
const THUNK: [u8; 16] = [
    0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x20, 0x55, 0x5D, 0xE9, 0, 0, 0, 0, 0xCC, 0xCC,
];
/// [`THUNK`]'s size: the thunks are laid out one after another.
#[allow(clippy::cast_possible_truncation, reason = "the thunk is 16 bytes")]
const THUNK_SIZE: u32 = THUNK.len() as u32;
/// [`THUNK`]'s size, as `S_THUNK32`'s `len` has it.
#[allow(clippy::cast_possible_truncation, reason = "the thunk is 16 bytes")]
const THUNK_LENGTH: u16 = THUNK.len() as u16;
/// Where in [`THUNK`] the `jmp`'s target is (relocated).
const THUNK_TARGET: u32 = 10;
/// Where the first symbol record of a C13 `.debug$S` is: after the
/// signature and the subsection's kind and size.
const C13_SYMBOLS_START: u32 = 12;
/// A symbol record's kind's size, which its length counts.
const KIND_SIZE: u16 = 2;
/// `S_THUNK32`'s size without its name: the kind, the three pointers, the
/// offset, the segment, the length, and the ordinal.
const THUNK32_FIXED_SIZE: usize = 2 + 4 * 4 + 2 + 2 + 1;
/// Where `S_THUNK32`'s `off` is in the record.
const THUNK32_OFFSET: u32 = 16;
/// Where `S_THUNK32`'s `seg` is in the record.
const THUNK32_SEGMENT: u32 = 20;

impl ExportFile<'_> {
    /// The relocation type of an RVA (`ADDR32NB`): x64's on the machines
    /// other than x86 and ARM64's.
    fn addr32nb(&self) -> u16 {
        match self.machine {
            Machine::I386 => i386::DIR32NB,
            Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X => arm64::ADDR32NB,
            _ => amd64::ADDR32NB,
        }
    }

    /// The ordinal base.
    pub fn base(&self) -> u16 {
        ordinals(self.exports, &symbol_order(self.exports), self.reserved).0
    }

    /// The directory's `NumberOfFunctions`: from the base to the greatest
    /// ordinal (an export's, or the reserved range's; one below the base
    /// spans none).
    pub fn functions(&self) -> u32 {
        let order = symbol_order(self.exports);
        let (base, assigned) = ordinals(self.exports, &order, self.reserved);
        self.functions_of(base, &assigned)
    }

    /// [`functions`](Self::functions), given the base and the ordinals.
    fn functions_of(&self, base: u16, assigned: &[u16]) -> u32 {
        assigned
            .iter()
            .copied()
            .chain(self.reserved.and_then(|r| r.1))
            .map(|ordinal| (u32::from(ordinal) + 1).saturating_sub(u32::from(base)))
            .max()
            .unwrap_or(0)
    }

    /// The export file's bytes.
    pub fn write(&self) -> Vec<u8> {
        let stamp = self.time.unwrap_or(u32::MAX);
        let exports = self.exports;
        let order = symbol_order(exports);
        let (base, assigned) = ordinals(exports, &order, self.reserved);
        let functions = self.functions_of(base, &assigned);
        let mut names: Vec<usize> = order
            .iter()
            .copied()
            .filter(|&k| !exports[k].noname)
            .collect();
        names.sort_by(|&a, &b| exports[a].name.cmp(&exports[b].name));
        let name_count = count(names.len());

        // .edata's layout.
        let address_table = directory::SIZE;
        let slots = functions.max(self.slots);
        let name_table = address_table + ADDRESS_SIZE * slots;
        let ordinal_table = name_table + ADDRESS_SIZE * name_count;
        let dll_name_at = ordinal_table + ORDINAL_SIZE * name_count;
        let mut data = vec![0u8; dll_name_at as usize];
        let put32 = |d: &mut [u8], at: u32, v: u32| {
            d[at as usize..at as usize + 4].copy_from_slice(&v.to_le_bytes());
        };
        put32(&mut data, directory::TIME_DATE_STAMP, stamp);
        put32(&mut data, directory::BASE, u32::from(base));
        put32(&mut data, directory::NUMBER_OF_FUNCTIONS, functions);
        put32(&mut data, directory::NUMBER_OF_NAMES, name_count);
        data.extend_from_slice(self.dll);
        data.push(0);
        // Each export's strings, in order.
        let mut name_at = vec![0u32; exports.len()];
        let mut forwarder_at = vec![0u32; exports.len()];
        for &k in &order {
            let e = &exports[k];
            if !e.noname {
                name_at[k] = count(data.len());
                data.extend_from_slice(&e.name);
                data.push(0);
            }
            if let Some(f) = e.forwarder {
                forwarder_at[k] = count(data.len());
                data.extend_from_slice(f);
                data.push(0);
            }
        }
        for (slot, &k) in names.iter().enumerate() {
            let at = ordinal_table + ORDINAL_SIZE * count(slot);
            let v = assigned[k] - base;
            data[at as usize..at as usize + 2].copy_from_slice(&v.to_le_bytes());
        }

        // Symbols.
        let mut object = Object::new(Format::Regular, self.machine);
        if self.machine == Machine::I386 {
            object.characteristics = turbonop_coff::file_characteristics::MACHINE_32BIT;
        }
        object.time_date_stamp = stamp;
        let edata = SectionNumber::Section(SectionId::from_number(1).unwrap_or(SectionId(0)));
        let debug = SectionNumber::Section(SectionId::from_number(2).unwrap_or(SectionId(0)));
        let static_symbol = |name: Cow<'static, [u8]>, value: u32, section| {
            Symbol::new(
                turbonop_coff_object::Name::new(name),
                value,
                section,
                0,
                StorageClass::STATIC,
            )
        };
        object.symbols.push(static_symbol(
            Cow::Borrowed(b"@comp.id"),
            COMP_ID,
            SectionNumber::Absolute,
        ));
        object.symbols.push(static_symbol(
            Cow::Borrowed(b"@feat.00"),
            FEATURES,
            SectionNumber::Absolute,
        ));
        object
            .symbols
            .push(static_symbol(Cow::Borrowed(b".edata"), 0, edata));
        object
            .symbols
            .push(static_symbol(Cow::Borrowed(b".debug$S"), 0, debug));
        let dll_name_symbol = SymbolId(count(object.symbols.len()));
        object
            .symbols
            .push(static_symbol(Cow::Borrowed(b"szName"), dll_name_at, edata));
        let address_table_symbol = (slots > 0).then(|| {
            object
                .symbols
                .push(static_symbol(Cow::Borrowed(b"rgpv"), address_table, edata));
            SymbolId(count(object.symbols.len() - 1))
        });
        let tables = (name_count > 0).then(|| {
            object
                .symbols
                .push(static_symbol(Cow::Borrowed(b"rgszName"), name_table, edata));
            object.symbols.push(static_symbol(
                Cow::Borrowed(b"rgwOrd"),
                ordinal_table,
                edata,
            ));
            (
                SymbolId(count(object.symbols.len() - 2)),
                SymbolId(count(object.symbols.len() - 1)),
            )
        });
        let first_name = count(object.symbols.len());
        for &k in &names {
            let n = format!("$N{:05}", assigned[k]);
            object
                .symbols
                .push(static_symbol(Cow::Owned(n.into_bytes()), name_at[k], edata));
        }
        // ARM64EC: each code export's address is its x64 entry thunk's.
        let ec = self.machine == Machine::ARM64EC;
        let thunked: Vec<usize> = order
            .iter()
            .copied()
            .filter(|&k| {
                ec && exports[k].kind == ExportKind::Code && exports[k].forwarder.is_none()
            })
            .collect();
        let mut internal_symbol = vec![SymbolId(0); exports.len()];
        let mut address = vec![SymbolId(0); exports.len()];
        for &k in &order {
            let e = &exports[k];
            address[k] = SymbolId(count(object.symbols.len()));
            internal_symbol[k] = address[k];
            object.symbols.push(match e.forwarder {
                Some(_) => static_symbol(Cow::Owned(e.symbol.to_vec()), forwarder_at[k], edata),
                None => Symbol::new(
                    e.internal.to_vec(),
                    0,
                    SectionNumber::Undefined,
                    0,
                    StorageClass::EXTERNAL,
                ),
            });
        }

        // The thunks' section follows `.edata`, `.debug$S`, and any
        // `.drectve`.
        let thunk_section = if self.directives.is_empty() { 3 } else { 4 };
        let thunk_section =
            SectionNumber::Section(SectionId::from_number(thunk_section).unwrap_or(SectionId(0)));
        let mut thunk_symbols = Vec::with_capacity(thunked.len());
        for (i, &k) in thunked.iter().enumerate() {
            let mut name = THUNK_PREFIX.to_vec();
            name.extend_from_slice(&exports[k].symbol);
            address[k] = SymbolId(count(object.symbols.len()));
            thunk_symbols.push(address[k]);
            object.symbols.push(Symbol::new(
                name,
                THUNK_SIZE * count(i),
                thunk_section,
                turbonop_coff::symbol_type::FUNCTION,
                StorageClass::EXTERNAL,
            ));
        }

        // Relocations.
        let kind = self.addr32nb();
        let mut relocations = vec![Relocation {
            offset: directory::NAME,
            symbol: dll_name_symbol,
            kind,
        }];
        if let Some(s) = address_table_symbol {
            relocations.push(Relocation {
                offset: directory::ADDRESS_OF_FUNCTIONS,
                symbol: s,
                kind,
            });
        }
        if let Some((n, w)) = tables {
            relocations.push(Relocation {
                offset: directory::ADDRESS_OF_NAMES,
                symbol: n,
                kind,
            });
            relocations.push(Relocation {
                offset: directory::ADDRESS_OF_NAME_ORDINALS,
                symbol: w,
                kind,
            });
        }
        let mut slot = 0u32;
        for &k in &order {
            relocations.push(Relocation {
                offset: address_table + ADDRESS_SIZE * (u32::from(assigned[k]) - u32::from(base)),
                symbol: address[k],
                kind,
            });
            if !exports[k].noname {
                relocations.push(Relocation {
                    offset: name_table + ADDRESS_SIZE * slot,
                    symbol: SymbolId(first_name + slot),
                    kind,
                });
                slot += 1;
            }
        }

        let mut edata_section = Section::new(
            &b".edata"[..],
            characteristics::EDATA,
            SectionData::Bytes(data.into()),
        );
        edata_section.relocations = relocations;
        object.sections.push(edata_section);
        let debug_s = self.debug_s(&order, &assigned);
        object.sections.push(Section::new(
            &b".debug$S"[..],
            characteristics::DEBUG,
            SectionData::Bytes(debug_s.into()),
        ));
        if !self.directives.is_empty() {
            let mut d = UTF8_BYTE_ORDER_MARK.to_vec();
            d.extend_from_slice(self.directives);
            object.sections.push(Section::new(
                &b".drectve"[..],
                characteristics::DRECTVE,
                SectionData::Bytes(d.into()),
            ));
        }
        if !thunked.is_empty() {
            self.add_thunks(&mut object, &thunked, &internal_symbol, &thunk_symbols);
        }
        pad_edata_relocations(thunk_names_in_table(object.write().unwrap_or_default()))
    }

    /// An ARM64EC export file's x64 entry thunks (`.hexpthk`: each
    /// `mov rax, rsp; mov [rax+20h], rbx; push rbp; pop rbp; jmp` to the
    /// export, then `int 3` twice), their symbols' indices (`.gfids$y`),
    /// and an `S_THUNK32` and an `S_END` for each (a second `.debug$S`).
    fn add_thunks(
        &self,
        object: &mut Object<'_>,
        thunked: &[usize],
        internal: &[SymbolId],
        thunks: &[SymbolId],
    ) {
        let mut code = Vec::with_capacity(THUNK.len() * thunked.len());
        let mut relocations = Vec::with_capacity(thunked.len());
        for (i, &k) in thunked.iter().enumerate() {
            code.extend_from_slice(&THUNK);
            relocations.push(Relocation {
                offset: THUNK_SIZE * count(i) + THUNK_TARGET,
                symbol: internal[k],
                // The thunks are x64 code.
                kind: amd64::REL32,
            });
        }
        let mut text = Section::new(
            &b".hexpthk"[..],
            characteristics::THUNKS,
            SectionData::Bytes(code.into()),
        );
        text.relocations = relocations;
        object.sections.push(text);
        let mut gfids = Vec::with_capacity(size_of::<u32>() * thunks.len());
        // (Every symbol's index at once: one at a time is quadratic.)
        let indices = object.symbol_table_indices();
        for s in thunks {
            let index = indices.get(s.index()).copied().unwrap_or(0);
            gfids.extend_from_slice(&index.to_le_bytes());
        }
        object.sections.push(Section::new(
            &b".gfids$y"[..],
            characteristics::GUARD_FUNCTIONS,
            SectionData::Bytes(gfids.into()),
        ));
        let mut records = Vec::new();
        let mut relocations = Vec::new();
        for (i, &k) in thunked.iter().enumerate() {
            let mut name = THUNK_PREFIX.to_vec();
            name.extend_from_slice(&self.exports[k].symbol);
            name.push(0);
            // S_THUNK32: its kind, then `pParent`, `pEnd`, `pNext`, `off`
            // (relocated), `seg` (relocated), `len`, `ord`, and the name;
            // then S_END.
            let len = u16::try_from(THUNK32_FIXED_SIZE + name.len()).unwrap_or(u16::MAX);
            let at = C13_SYMBOLS_START + count(records.len());
            records.extend_from_slice(&len.to_le_bytes());
            records.extend_from_slice(&kind::S_THUNK32.to_le_bytes());
            records.extend_from_slice(&[0; 16]);
            records.extend_from_slice(&0u16.to_le_bytes());
            records.extend_from_slice(&THUNK_LENGTH.to_le_bytes());
            records.push(0);
            records.extend_from_slice(&name);
            // S_END: its length (its kind's), and kind.
            records.extend_from_slice(&KIND_SIZE.to_le_bytes());
            records.extend_from_slice(&kind::S_END.to_le_bytes());
            relocations.push(Relocation {
                offset: at + THUNK32_OFFSET,
                symbol: thunks[i],
                kind: arm64::SECREL,
            });
            relocations.push(Relocation {
                offset: at + THUNK32_SEGMENT,
                symbol: thunks[i],
                kind: arm64::SECTION,
            });
        }
        let mut debug_s = CV_SIGNATURE_C13.to_le_bytes().to_vec();
        debug_s.extend_from_slice(&subsection::DEBUG_S_SYMBOLS.to_le_bytes());
        debug_s.extend_from_slice(&count(records.len()).to_le_bytes());
        debug_s.extend_from_slice(&records);
        // Measured: one byte after an odd size (0x121 and 0x5F).
        if debug_s.len() % 2 == 1 {
            debug_s.push(0);
        }
        let mut debug = Section::new(
            &b".debug$S"[..],
            characteristics::DEBUG,
            SectionData::Bytes(debug_s.into()),
        );
        debug.relocations = relocations;
        object.sections.push(debug);
    }

    /// `.debug$S`.
    fn debug_s(&self, order: &[usize], assigned: &[u16]) -> Vec<u8> {
        let processor: u16 = match self.machine {
            // A native export file beside an ARM64EC one says ARM64EC.
            Machine::ARM64 if self.slots > 0 || self.reserved.is_some() => cpu::ARM64EC,
            m => processor(m),
        };
        let head = DebugHead {
            name: self.name,
            processor,
            cwd: self.cwd,
            exe: self.exe,
        };
        let exports = order.iter().map(|&k| {
            let e = &self.exports[k];
            ExportSymbol {
                ordinal: assigned[k],
                kind: e.kind,
                private: e.private,
                noname: e.noname,
                ordinal_given: e.ordinal.is_some(),
                forwarder: e.forwarder.is_some(),
                name: &e.internal,
            }
        });
        let records = symbol_records(&head, exports);
        let def = self.def.map(|d| (d.path, def_hash(d.contents)));
        debug_section(
            records.iter().map(|(kind, body)| (*kind, body.as_slice())),
            def.as_ref().map(|(path, hash)| (*path, hash)),
        )
    }
}

/// The CodeView processor (`CV_CPU_TYPE_e`) an export file's (and the
/// import descriptors') `S_COMPILE` records name for `machine`: ARM64EC's
/// for ARM64EC and ARM64X, x64's for the machines not named.
pub fn processor(machine: Machine) -> u16 {
    match machine {
        Machine::I386 => cpu::I80386,
        Machine::ARM64 => cpu::ARM64,
        Machine::ARM64EC | Machine::ARM64X => cpu::ARM64EC,
        _ => cpu::X64,
    }
}

/// What an export file's `.debug$S` says before its exports.
#[derive(Clone, Copy, Debug)]
pub struct DebugHead<'a> {
    /// The export file's name, as the output was named (`S_OBJNAME`).
    pub name: &'a [u8],
    /// The CodeView processor (`S_COMPILE3`): [`processor`]'s, or the
    /// linker's own choice.
    pub processor: u16,
    /// The current directory (`S_ENVBLOCK`'s `cwd`).
    pub cwd: &'a [u8],
    /// The linker's path (`S_ENVBLOCK`'s `exe`).
    pub exe: &'a [u8],
}

/// One export as its `S_EXPORT` record has it.
#[derive(Clone, Copy, Debug)]
pub struct ExportSymbol<'a> {
    /// Its ordinal (given or assigned).
    pub ordinal: u16,
    /// Code, `DATA`, or `CONSTANT`.
    pub kind: ExportKind,
    /// `PRIVATE`.
    pub private: bool,
    /// `NONAME`.
    pub noname: bool,
    /// Whether its ordinal was given (`@n`).
    pub ordinal_given: bool,
    /// Whether it is a forwarder.
    pub forwarder: bool,
    /// The symbol the record names: the export's internal symbol, or a
    /// forwarder's own.
    pub name: &'a [u8],
}

/// An export file's symbol records, each its kind and what follows it (the
/// body): `S_OBJNAME` (signature 0, the file's name), the linker's
/// `S_COMPILE3` (14.52.37029), `S_ENVBLOCK` (`cwd` and `exe`), then an
/// `S_EXPORT` for each of `exports`, in their order (its ordinal, its
/// flags, its name). Both `lib.exe`'s and `link.exe`'s; the linker's PDB
/// has them too, in the export object's module.
pub fn symbol_records<'e>(
    head: &DebugHead<'_>,
    exports: impl IntoIterator<Item = ExportSymbol<'e>>,
) -> Vec<(u16, Vec<u8>)> {
    let mut records = Vec::new();
    // S_OBJNAME: signature 0, and the name.
    let mut b = 0u32.to_le_bytes().to_vec();
    b.extend_from_slice(head.name);
    b.push(0);
    records.push((kind::S_OBJNAME, b));
    let mut b = (LANGUAGE_LINK | COMPILE3_EXPORT_OBJECT)
        .to_le_bytes()
        .to_vec();
    b.extend_from_slice(&head.processor.to_le_bytes());
    for v in LINKER_VERSIONS {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(LINKER_NAME);
    records.push((kind::S_COMPILE3, b));
    // S_ENVBLOCK: flags 0, then names and values, then an empty name.
    let mut b = vec![0u8];
    for s in [&b"cwd"[..], head.cwd, b"exe", head.exe] {
        b.extend_from_slice(s);
        b.push(0);
    }
    b.push(0);
    records.push((kind::S_ENVBLOCK, b));
    for e in exports {
        let mut flags = 0;
        match e.kind {
            ExportKind::Constant => flags |= export_flags::CONSTANT,
            ExportKind::Data => flags |= export_flags::DATA,
            ExportKind::Code => {}
        }
        if e.private {
            flags |= export_flags::PRIVATE;
        }
        if e.noname {
            flags |= export_flags::NO_NAME;
        }
        if e.ordinal_given {
            flags |= export_flags::ORDINAL;
        }
        if e.forwarder {
            flags |= export_flags::FORWARDER;
        }
        let mut b = e.ordinal.to_le_bytes().to_vec();
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(e.name);
        b.push(0);
        records.push((kind::S_EXPORT, b));
    }
    records
}

/// The size of a SHA-256, as a file checksum has it.
const SHA256_SIZE: u8 = 32;

/// A `.def` file's checksum, as the export file (and the linker's PDB)
/// records it: its contents' SHA-256, or zeros for an empty file
/// (measured, `lib.exe`'s and `link.exe`'s).
pub fn def_hash(contents: &[u8]) -> [u8; 32] {
    if contents.is_empty() {
        [0; 32]
    } else {
        Sha256::digest(contents).into()
    }
}

/// The file checksums subsection's entry of a file whose name is at `name`
/// in the string table and whose SHA-256 is `hash`: the name's offset, the
/// checksum's size and kind, the checksum, and padding to 4 bytes.
pub fn file_checksum(name: u32, hash: &[u8; 32]) -> Vec<u8> {
    let mut b = name.to_le_bytes().to_vec();
    b.extend_from_slice(&[SHA256_SIZE, checksum_kind::CHKSUM_TYPE_SHA_256]);
    b.extend_from_slice(hash);
    b.resize(b.len().next_multiple_of(4), 0);
    b
}

/// An export file's `.debug$S`: C13's signature, the symbols subsection
/// of `records` (each its kind and body), and with a `.def` file (its full
/// path, and [`def_hash`]'s checksum) its checksum and its path as the
/// string table. Each subsection starts on 4 bytes; nothing follows the
/// last (measured: `lib.exe` and `link.exe` alike).
pub fn debug_section<'r>(
    records: impl IntoIterator<Item = (u16, &'r [u8])>,
    def: Option<(&[u8], &[u8; 32])>,
) -> Vec<u8> {
    let mut symbols = Vec::new();
    for (record_kind, body) in records {
        let len = u16::try_from(body.len() + usize::from(KIND_SIZE)).unwrap_or(u16::MAX);
        symbols.extend_from_slice(&len.to_le_bytes());
        symbols.extend_from_slice(&record_kind.to_le_bytes());
        symbols.extend_from_slice(body);
    }
    let mut debug_s = CV_SIGNATURE_C13.to_le_bytes().to_vec();
    let put_subsection = |debug_s: &mut Vec<u8>, kind: u32, body: &[u8]| {
        while !debug_s.len().is_multiple_of(4) {
            debug_s.push(0);
        }
        debug_s.extend_from_slice(&kind.to_le_bytes());
        debug_s.extend_from_slice(&count(body.len()).to_le_bytes());
        debug_s.extend_from_slice(body);
    };
    put_subsection(&mut debug_s, subsection::DEBUG_S_SYMBOLS, &symbols);
    if let Some((path, hash)) = def {
        // (The name's offset in the string table: 1, after the empty
        // name.)
        put_subsection(
            &mut debug_s,
            subsection::DEBUG_S_FILECHKSMS,
            &file_checksum(1, hash),
        );
        let mut b = vec![0u8];
        b.extend_from_slice(path);
        b.push(0);
        put_subsection(&mut debug_s, subsection::DEBUG_S_STRINGTABLE, &b);
    }
    debug_s
}

/// Where the fields the fix-ups below read and write are in a COFF object.
mod layout {
    use core::mem::{offset_of, size_of};
    use turbonop_coff::raw::{FileHeader, NAME_SIZE, SectionHeader, Symbol};

    /// The file header's size: the section headers follow it.
    pub const FILE_HEADER_SIZE: usize = size_of::<FileHeader>();
    /// The file header's `NumberOfSections`.
    pub const NUMBER_OF_SECTIONS: usize = offset_of!(FileHeader, number_of_sections);
    /// The file header's `PointerToSymbolTable`.
    pub const POINTER_TO_SYMBOL_TABLE: usize = offset_of!(FileHeader, pointer_to_symbol_table);
    /// The file header's `NumberOfSymbols`.
    pub const NUMBER_OF_SYMBOLS: usize = offset_of!(FileHeader, number_of_symbols);
    /// A section header's size.
    pub const SECTION_HEADER_SIZE: usize = size_of::<SectionHeader>();
    /// A section header's `SizeOfRawData`.
    pub const SIZE_OF_RAW_DATA: usize = offset_of!(SectionHeader, size_of_raw_data);
    /// A section header's file pointers: to its data, relocations, and
    /// line numbers.
    pub const POINTERS: [usize; 3] = [
        offset_of!(SectionHeader, pointer_to_raw_data),
        offset_of!(SectionHeader, pointer_to_relocations),
        offset_of!(SectionHeader, pointer_to_linenumbers),
    ];
    /// A section header's `PointerToRawData`.
    pub const POINTER_TO_RAW_DATA: usize = POINTERS[0];
    /// A section header's `PointerToRelocations`.
    pub const POINTER_TO_RELOCATIONS: usize = POINTERS[1];
    /// A symbol record's size.
    pub const SYMBOL_SIZE: usize = size_of::<Symbol>();
    /// A symbol's name: 8 bytes, or 4 zeros and its offset in the string
    /// table.
    pub const NAME: usize = NAME_SIZE;
    /// Where a long name's offset is in the name field.
    pub const NAME_OFFSET: usize = 4;
    /// A symbol's `NumberOfAuxSymbols`.
    pub const NUMBER_OF_AUX_SYMBOLS: usize = offset_of!(Symbol, number_of_aux_symbols);
    /// The string table's size field, which starts it (and counts itself).
    pub const STRING_TABLE_SIZE: usize = 4;
}

/// `lib.exe`'s string table: each long name once, in the order of the
/// symbols that first have it (measured: two symbols `?Hidden@@YAHH@Z`
/// share one string), and a thunk's name (`EXP+...`) there even when it
/// fits the symbol's 8 bytes (measured: `EXP+#Ren`). The writer stores
/// each use, and short names in place, so the table is made again.
fn thunk_names_in_table(mut b: Vec<u8>) -> Vec<u8> {
    // (Nothing to do in what a writer refused, which is empty.)
    if b.len() < layout::FILE_HEADER_SIZE {
        return b;
    }
    let get = |b: &[u8], at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let (table, n) = (
        get(&b, layout::POINTER_TO_SYMBOL_TABLE) as usize,
        get(&b, layout::NUMBER_OF_SYMBOLS) as usize,
    );
    let strings = table + layout::SYMBOL_SIZE * n;
    if b.len() < strings + layout::STRING_TABLE_SIZE {
        return b;
    }
    let forced = |name: &[u8; layout::NAME]| name.starts_with(THUNK_PREFIX) && !name.contains(&0);
    let mut new = Vec::new();
    let mut offsets: alloc::collections::BTreeMap<Vec<u8>, u32> =
        alloc::collections::BTreeMap::new();
    let mut i = 0;
    while i < n {
        let at = table + layout::SYMBOL_SIZE * i;
        let field: [u8; layout::NAME] = b[at..at + layout::NAME].try_into().unwrap_or_default();
        let name: Option<Vec<u8>> = if field == [0; layout::NAME] {
            None
        } else if field[..layout::NAME_OFFSET] == [0; layout::NAME_OFFSET] {
            let off = strings + get(&b, at + layout::NAME_OFFSET) as usize;
            let end = b[off..]
                .iter()
                .position(|&c| c == 0)
                .map_or(b.len(), |e| off + e);
            Some(b[off..end].to_vec())
        } else if forced(&field) {
            Some(field.to_vec())
        } else {
            None
        };
        if name.as_ref().is_some_and(Vec::is_empty) {
            // An empty name is all zeros, in place.
            b[at..at + layout::NAME].copy_from_slice(&[0; layout::NAME]);
        } else if let Some(name) = name {
            let offset = *offsets.entry(name.clone()).or_insert_with(|| {
                let new_offset = count(layout::STRING_TABLE_SIZE + new.len());
                new.extend_from_slice(&name);
                new.push(0);
                new_offset
            });
            b[at..at + layout::NAME_OFFSET].copy_from_slice(&[0; layout::NAME_OFFSET]);
            b[at + layout::NAME_OFFSET..at + layout::NAME].copy_from_slice(&offset.to_le_bytes());
        }
        i += 1 + usize::from(b[at + layout::NUMBER_OF_AUX_SYMBOLS]);
    }
    b.truncate(strings);
    b.extend_from_slice(&count(layout::STRING_TABLE_SIZE + new.len()).to_le_bytes());
    b.extend_from_slice(&new);
    b
}

/// `lib.exe` starts `.edata`'s relocations at an even offset (measured: a
/// byte after 0x41 bytes of data); the writer packs them, so a byte is put
/// in and every later part moves.
fn pad_edata_relocations(mut b: Vec<u8>) -> Vec<u8> {
    let get = |b: &[u8], at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    // `.edata` is the first section.
    let edata = layout::FILE_HEADER_SIZE;
    if b.len() < edata + layout::SECTION_HEADER_SIZE {
        return b;
    }
    let (size, data, relocations) = (
        get(&b, edata + layout::SIZE_OF_RAW_DATA),
        get(&b, edata + layout::POINTER_TO_RAW_DATA),
        get(&b, edata + layout::POINTER_TO_RELOCATIONS),
    );
    let end = data + size;
    if relocations == 0 || relocations != end || end % 2 == 0 {
        return b;
    }
    let at = layout::NUMBER_OF_SECTIONS;
    let sections = usize::from(u16::from_le_bytes([b[at], b[at + 1]]));
    b.insert(end as usize, 0);
    let bump = |b: &mut Vec<u8>, at: usize| {
        let v = get(b, at);
        if v >= end && v != 0 {
            b[at..at + 4].copy_from_slice(&(v + 1).to_le_bytes());
        }
    };
    bump(&mut b, layout::POINTER_TO_SYMBOL_TABLE);
    for i in 0..sections {
        for field in layout::POINTERS {
            bump(
                &mut b,
                layout::FILE_HEADER_SIZE + layout::SECTION_HEADER_SIZE * i + field,
            );
        }
    }
    b
}
