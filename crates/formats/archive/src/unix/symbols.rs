//! Which symbols each tool's index lists for a member (F30 to F42), and
//! which members are objects (an archive with one gets an index, F27,
//! F28).
//!
//! | Member | GNU `ar` 2.46 | `llvm-ar` 24 |
//! |---|---|---|
//! | ELF (any type) | `.symtab`, [`gnu_lists`] | `.symtab`, [`llvm_lists`] |
//! | GCC LTO object (ELF with `.gnu.lto_.symtab.*`) | the LTO symbol table's definitions (F36) | as ELF (F37) |
//! | LLVM bitcode | its `irsymtab`'s global definitions, none for a Windows triple (F36) | its `irsymtab`'s global definitions (F38) |
//! | Mach-O | not an object (F39) | its external definitions and commons (F40) |
//! | COFF object | external definitions and commons (F41) | as `llvm-lib` lists them ([`crate::symbols`]) |
//! | COFF import object | not an object | as `llvm-lib` |
//! | anything else (text, archives) | not an object | not an object |
//!
//! **A GCC LTO object**'s symbol table, `.gnu.lto_.symtab.<id>` (measured:
//! experiment E28 of `tools/clean-room/ar/format_experiments.py`), is a
//! list of entries: the name and the comdat's name (each NUL-terminated),
//! a kind byte (0 a definition, 1 a weak one, 2 undefined, 3 weakly
//! undefined, 4 common), a visibility byte, an 8-byte size, and a 4-byte
//! slot. GNU `ar` lists the names of kinds 0, 1, and 4, in order.
//!
//! **Bitcode**'s symbols are read from its `irsymtab` (the symbol table
//! LTO links with), whose flags are `ModuleSymbolTable::getSymbolFlags`'s;
//! both tools list those global, defined, and not format-specific
//! (`llvm-ar` as `ArchiveWriter.cpp`'s `isArchiveSymbol`; GNU `ar` through
//! `LLVMgold.so`, which LTO's `InputFile` gives those global and not
//! format-specific, and of them, not undefined).
//!
//! # Provenance
//!
//! `llvm-ar`'s rules follow LLVM 24 (llvm-project `c74b358f44c3`):
//! `llvm/lib/Object/ArchiveWriter.cpp` (`isArchiveSymbol`,
//! `getSymbolicFile`), `llvm/include/llvm/Object/ELFObjectFile.h`
//! (`getSymbolFlags`), `llvm/lib/Object/MachOObjectFile.cpp`
//! (`getSymbolFlags`), `llvm/lib/Object/IRSymtab.cpp` (`addSymbol`),
//! `llvm/lib/LTO/LTO.cpp` (`InputFile::create`), and
//! `llvm/tools/gold/gold-plugin.cpp` (`claim_file_hook`). See LICENSE-LLVM.

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::fmt;

use turbonop_coff::Machine;
use turbonop_elf::{SectionType, SymbolBinding, SymbolType, section_index};

use super::{Archiver, Dialect};

/// What the index takes from a member.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberSymbols<'a> {
    /// Whether the member is an object to the tool (an archive of one has an
    /// index, even if it has no symbols).
    pub object: bool,
    /// The symbols the index lists for it, in order.
    pub symbols: Vec<Cow<'a, [u8]>>,
}

/// Why a member's symbols aren't known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolError {
    /// The member is damaged where the tool reads it.
    Malformed(&'static str),
    /// A member the tool reads that isn't modeled here.
    Unmodeled(&'static str),
}

impl fmt::Display for SymbolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SymbolError::Malformed(what) => write!(f, "malformed: {what}"),
            SymbolError::Unmodeled(what) => write!(f, "not modeled: {what}"),
        }
    }
}

impl core::error::Error for SymbolError {}

/// An ELF symbol, as the rules read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfSymbol<'a> {
    /// Its name.
    pub name: &'a [u8],
    /// Its binding.
    pub bind: SymbolBinding,
    /// Its type.
    pub kind: SymbolType,
    /// Its section index: `st_shndx`, or with `extended`, the index
    /// `SHT_SYMTAB_SHNDX` holds for it.
    pub shndx: u32,
    /// Whether `st_shndx` is `SHN_XINDEX` (and the extended index isn't 0):
    /// in a section, whatever the index.
    pub extended: bool,
}

/// Whether GNU `ar` lists an ELF symbol (F30): a common one (`SHN_COMMON`,
/// or on x86-64 `SHN_X86_64_LCOMMON`), whatever its binding; else a
/// defined one that is global, weak, or `STB_GNU_UNIQUE`.
pub fn gnu_lists(machine: turbonop_elf::Machine, s: &ElfSymbol<'_>) -> bool {
    if !s.extended
        && (s.shndx == section_index::COMMON
            || (machine == turbonop_elf::Machine::X86_64
                && s.shndx == section_index::X86_64_LCOMMON))
    {
        return true;
    }
    if !s.extended && s.shndx == section_index::UNDEF {
        return false;
    }
    matches!(
        s.bind,
        SymbolBinding::GLOBAL | SymbolBinding::WEAK | SymbolBinding::GNU_UNIQUE
    )
}

/// Whether a name is one `llvm-ar` takes for a mapping or other
/// format-specific symbol on `machine` (F31).
fn format_specific(machine: turbonop_elf::Machine, name: &[u8]) -> bool {
    use turbonop_elf::Machine;
    let starts = |prefixes: &[&[u8]]| prefixes.iter().any(|p| name.starts_with(p));
    match machine {
        Machine::AARCH64 => starts(&[b"$d", b"$x"]),
        Machine::ARM => name.is_empty() || starts(&[b"$d", b"$t", b"$a"]),
        Machine::CSKY => starts(&[b"$d", b"$t"]),
        Machine::RISCV => name == b".L0 " || starts(&[b"$d", b"$x"]),
        _ => false,
    }
}

/// Whether `llvm-ar` lists an ELF symbol (F31): not local, not a section's
/// or a file's, defined (common and absolute count), and not a mapping
/// symbol of the machine's.
pub fn llvm_lists(machine: turbonop_elf::Machine, s: &ElfSymbol<'_>) -> bool {
    s.bind != SymbolBinding::LOCAL
        && s.kind != SymbolType::SECTION
        && s.kind != SymbolType::FILE
        && (s.extended || s.shndx != section_index::UNDEF)
        && !format_specific(machine, s.name)
}

/// The symbols `archiver` lists from an ELF object's `.symtab` entries
/// (`symbols`, entry 0 left out), for an object of `machine`; `lto`: GCC's
/// LTO object (whose symbols GNU `ar` takes from elsewhere, see
/// [`member_symbols`]).
pub fn elf_symbols<'a>(
    archiver: Archiver,
    machine: turbonop_elf::Machine,
    lto: bool,
    symbols: impl IntoIterator<Item = ElfSymbol<'a>>,
) -> Result<MemberSymbols<'a>, SymbolError> {
    let lists = match archiver {
        Archiver::GnuAr if lto => {
            return Err(SymbolError::Unmodeled(
                "a GCC LTO object's symbols come from its LTO symbol table",
            ));
        }
        Archiver::GnuAr => gnu_lists,
        Archiver::LlvmAr => llvm_lists,
    };
    Ok(MemberSymbols {
        object: true,
        symbols: symbols
            .into_iter()
            .filter(|s| lists(machine, s))
            .map(|s| Cow::Borrowed(s.name))
            .collect(),
    })
}

/// What a member is, as far as the tools tell members apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// ELF.
    Elf,
    /// A (thin) Mach-O file.
    MachO,
    /// A COFF object (or `/bigobj` object).
    Coff,
    /// A COFF import object.
    CoffImport,
    /// LLVM bitcode (bare or wrapped).
    Bitcode,
    /// WebAssembly.
    Wasm,
    /// None of these.
    Other,
}

/// The machines `llvm-ar` takes a COFF object's header for.
const COFF_MACHINES: &[Machine] = &[
    Machine::I386,
    Machine::AMD64,
    Machine::ARM64,
    Machine::ARMNT,
    Machine::ARM64EC,
    Machine::ARM64X,
    Machine::ARM,
    Machine::IA64,
    Machine::RISCV32,
    Machine::RISCV64,
    Machine::RISCV128,
];

/// What `data` is.
pub fn format_of(data: &[u8]) -> Format {
    if data.starts_with(b"\x7fELF") {
        return Format::Elf;
    }
    if turbonop_macho::is_macho(data) {
        return Format::MachO;
    }
    if data.starts_with(b"BC\xC0\xDE") || data.starts_with(&[0xDE, 0xC0, 0x17, 0x0B]) {
        return Format::Bitcode;
    }
    if data.starts_with(b"\0asm") {
        return Format::Wasm;
    }
    if turbonop_coff_object::import_object::ImportObject::is_import_object(data) {
        return Format::CoffImport;
    }
    let machine = data
        .get(..2)
        .map(|b| Machine(u16::from_le_bytes([b[0], b[1]])));
    let bigobj = data.get(..4) == Some(&[0, 0, 0xFF, 0xFF]);
    if (bigobj || machine.is_some_and(|m| COFF_MACHINES.contains(&m)))
        && turbonop_coff_object::ObjectFile::parse(data).is_ok()
    {
        return Format::Coff;
    }
    Format::Other
}

/// A bitcode file's target triple's OS, and so the dialect `llvm-ar`
/// chooses for it (`Archive::getDefaultKindForTriple`): Darwin's OSes,
/// Windows, or GNU for others. (AIX's and z/OS's dialects aren't written:
/// GNU is given for them too.)
fn dialect_for_triple(triple: &[u8]) -> Dialect {
    let os = triple.split(|&b| b == b'-').nth(2).unwrap_or(&[]);
    let darwin: &[&[u8]] = &[
        b"darwin",
        b"macos",
        b"ios",
        b"tvos",
        b"watchos",
        b"xros",
        b"visionos",
        b"bridgeos",
        b"driverkit",
    ];
    if darwin.iter().any(|p| os.starts_with(p)) {
        Dialect::Darwin
    } else if os.starts_with(b"windows") || os.starts_with(b"win32") {
        Dialect::Coff
    } else {
        Dialect::Gnu
    }
}

/// The dialect `llvm-ar` writes for an archive whose first member is
/// `data`, with no `--format` (F48); `None`: not an object, the host's
/// (GNU's, on Linux).
pub fn llvm_default_dialect(data: &[u8]) -> Option<Dialect> {
    match format_of(data) {
        Format::Elf | Format::Wasm => Some(Dialect::Gnu),
        Format::MachO => Some(Dialect::Darwin),
        Format::Coff | Format::CoffImport => Some(Dialect::Coff),
        Format::Bitcode => match turbonop_bitcode::read_symtab(data) {
            Ok(Some(t)) => Some(dialect_for_triple(t.target_triple())),
            _ => None,
        },
        Format::Other => None,
    }
}

/// The symbols `archiver` lists for the member `data`, and whether it's an
/// object to it.
pub fn member_symbols(data: &[u8], archiver: Archiver) -> Result<MemberSymbols<'_>, SymbolError> {
    let none = || MemberSymbols {
        object: false,
        symbols: Vec::new(),
    };
    match (format_of(data), archiver) {
        (Format::Elf, _) => {
            let elf = RawElf::parse(data).ok_or(SymbolError::Malformed("ELF header"))?;
            if archiver == Archiver::GnuAr && elf.has_lto_symtab() {
                return Ok(MemberSymbols {
                    object: true,
                    symbols: elf.lto_symbols()?,
                });
            }
            let machine = elf.machine;
            elf_symbols(archiver, machine, false, elf.symbols()?)
        }
        (Format::Bitcode, _) => bitcode_symbols(data, archiver),
        (Format::MachO, Archiver::LlvmAr) => macho_symbols(data),
        (Format::Coff | Format::CoffImport, Archiver::LlvmAr) => {
            let s = crate::symbols::member_symbols(data, crate::write::Tool::LlvmLib, false)
                .map_err(|e| match e {
                    crate::symbols::SymbolsError::Ltcg => SymbolError::Unmodeled("an LTCG object"),
                    _ => SymbolError::Malformed("COFF object"),
                })?;
            Ok(MemberSymbols {
                object: true,
                symbols: s.symbols.into_iter().map(|s| s.name).collect(),
            })
        }
        (Format::Coff, Archiver::GnuAr) => gnu_coff_symbols(data).map_or_else(|| Ok(none()), Ok),
        (Format::Wasm, Archiver::LlvmAr) => Err(SymbolError::Unmodeled("a WebAssembly module")),
        // (What GNU ar doesn't read, and what isn't an object.)
        (Format::MachO | Format::CoffImport | Format::Wasm, Archiver::GnuAr)
        | (Format::Other, Archiver::GnuAr | Archiver::LlvmAr) => Ok(none()),
    }
}

/// GNU `ar`'s symbols of a COFF object of a machine it knows (i386,
/// x86-64): external symbols in a section or absolute, and commons (F41);
/// `None` for another machine's (not an object to it).
fn gnu_coff_symbols(data: &[u8]) -> Option<MemberSymbols<'_>> {
    use turbonop_coff::{Machine, StorageClass};
    let file = turbonop_coff_object::ObjectFile::parse(data).ok()?;
    if file.machine() != Machine::I386 && file.machine() != Machine::AMD64 {
        return None;
    }
    let mut symbols = Vec::new();
    if let Ok(Some(table)) = file.symbols() {
        for s in table.iter() {
            if s.storage_class == StorageClass::EXTERNAL && (s.section != 0 || s.value != 0) {
                symbols.push(Cow::Borrowed(table.name(&s).unwrap_or_default()));
            }
        }
    }
    Some(MemberSymbols {
        object: true,
        symbols,
    })
}

/// `llvm-ar`'s symbols of a Mach-O file (F40): its nlist entries with
/// `N_EXT`, without `N_STAB`, and not undefined (`N_UNDF` with a value is
/// common, and listed), in order.
fn macho_symbols(data: &[u8]) -> Result<MemberSymbols<'_>, SymbolError> {
    use turbonop_macho::nlist::{N_EXT, N_STAB, N_TYPE};
    let o = turbonop_macho::MachO::parse(data).map_err(|_| SymbolError::Malformed("Mach-O"))?;
    let symbols = o
        .symbols()
        .into_iter()
        .filter(|s| {
            s.n_type & N_STAB == 0
                && s.n_type & N_EXT != 0
                && !(s.n_type & N_TYPE == 0 && s.n_value == 0)
        })
        .map(|s| Cow::Borrowed(s.name))
        .collect();
    Ok(MemberSymbols {
        object: true,
        symbols,
    })
}

/// Bitcode's symbols, from its `irsymtab` (see the module's
/// documentation).
fn bitcode_symbols(data: &[u8], archiver: Archiver) -> Result<MemberSymbols<'_>, SymbolError> {
    use turbonop_bitcode::symtab::flags;
    let table = turbonop_bitcode::read_symtab(data)
        .map_err(|_| SymbolError::Malformed("bitcode"))?
        .ok_or(SymbolError::Unmodeled("bitcode without a symbol table"))?;
    if !table.is_valid() {
        return Err(SymbolError::Malformed("bitcode's symbol table"));
    }
    if archiver == Archiver::GnuAr && dialect_for_triple(table.target_triple()) == Dialect::Coff {
        // (Measured: an empty index, F36.)
        return Ok(MemberSymbols {
            object: true,
            symbols: Vec::new(),
        });
    }
    let symbols = table
        .symbols()
        .into_iter()
        .filter(|s| {
            s.has(flags::GLOBAL) && !s.has(flags::FORMAT_SPECIFIC) && !s.has(flags::UNDEFINED)
        })
        .map(|s| Cow::Borrowed(s.name))
        .collect();
    Ok(MemberSymbols {
        object: true,
        symbols,
    })
}

/// An ELF file's header and section headers, read for its symbols.
struct RawElf<'a> {
    data: &'a [u8],
    wide: bool,
    big: bool,
    machine: turbonop_elf::Machine,
    shoff: u64,
    shentsize: u64,
    shnum: u64,
    shstrndx: u64,
}

/// A section header's fields the symbols need.
#[derive(Clone, Copy)]
struct RawSection {
    name: u32,
    kind: SectionType,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

impl<'a> RawElf<'a> {
    fn bytes(&self, at: u64, n: u64) -> Option<&'a [u8]> {
        let s = usize::try_from(at).ok()?;
        let e = s.checked_add(usize::try_from(n).ok()?)?;
        self.data.get(s..e)
    }

    fn uint(&self, at: u64, n: u64) -> Option<u64> {
        let b = self.bytes(at, n)?;
        Some(if self.big {
            b.iter().fold(0, |a, &x| (a << 8) | u64::from(x))
        } else {
            b.iter().rev().fold(0, |a, &x| (a << 8) | u64::from(x))
        })
    }

    fn u32_at(&self, at: u64) -> Option<u32> {
        u32::try_from(self.uint(at, 4)?).ok()
    }

    fn word(&self, at: u64) -> Option<u64> {
        self.uint(at, if self.wide { 8 } else { 4 })
    }

    fn parse(data: &'a [u8]) -> Option<Self> {
        let ident = data.get(..16)?;
        let wide = match ident[4] {
            1 => false,
            2 => true,
            _ => return None,
        };
        let big = match ident[5] {
            1 => false,
            2 => true,
            _ => return None,
        };
        let mut e = Self {
            data,
            wide,
            big,
            machine: turbonop_elf::Machine::NONE,
            shoff: 0,
            shentsize: 0,
            shnum: 0,
            shstrndx: 0,
        };
        let w = if wide { 8 } else { 4 };
        e.machine = turbonop_elf::Machine(u16::try_from(e.uint(0x12, 2)?).ok()?);
        e.shoff = e.word(0x18 + 2 * w)?;
        let rest = 0x18 + 3 * w;
        e.shentsize = e.uint(rest + 10, 2)?;
        e.shnum = e.uint(rest + 12, 2)?;
        e.shstrndx = e.uint(rest + 14, 2)?;
        if e.shoff != 0 && (e.shnum == 0 || e.shstrndx == u64::from(section_index::XINDEX)) {
            // Extended numbering, in section 0.
            let s0 = e.section(0)?;
            if e.shnum == 0 {
                e.shnum = s0.size;
            }
            if e.shstrndx == u64::from(section_index::XINDEX) {
                e.shstrndx = u64::from(s0.link);
            }
        }
        if e.shoff == 0 {
            e.shnum = 0;
        }
        Some(e)
    }

    fn section(&self, i: u64) -> Option<RawSection> {
        let min = if self.wide { 64 } else { 40 };
        if self.shentsize < min {
            return None;
        }
        let at = self.shoff.checked_add(i.checked_mul(self.shentsize)?)?;
        Some(if self.wide {
            RawSection {
                name: self.u32_at(at)?,
                kind: SectionType(self.u32_at(at + 4)?),
                offset: self.uint(at + 24, 8)?,
                size: self.uint(at + 32, 8)?,
                link: self.u32_at(at + 40)?,
                entsize: self.uint(at + 56, 8)?,
            }
        } else {
            RawSection {
                name: self.u32_at(at)?,
                kind: SectionType(self.u32_at(at + 4)?),
                offset: self.uint(at + 16, 4)?,
                size: self.uint(at + 20, 4)?,
                link: self.u32_at(at + 24)?,
                entsize: self.uint(at + 36, 4)?,
            }
        })
    }

    /// The sections, in order.
    fn sections(&self) -> impl Iterator<Item = (u64, RawSection)> + '_ {
        (0..self.shnum).map_while(move |i| Some((i, self.section(i)?)))
    }

    /// A section's bytes.
    fn data_of(&self, s: &RawSection) -> Option<&'a [u8]> {
        self.bytes(s.offset, s.size)
    }

    /// A section's name.
    fn name_of(&self, s: &RawSection) -> &'a [u8] {
        let Some(names) = self.section(self.shstrndx).and_then(|n| self.data_of(&n)) else {
            return &[];
        };
        cstr(names, s.name)
    }

    /// Whether a section's name starts `.gnu.lto_.symtab` (GCC's LTO
    /// symbol tables).
    fn has_lto_symtab(&self) -> bool {
        self.sections()
            .any(|(_, s)| self.name_of(&s).starts_with(b".gnu.lto_.symtab"))
    }

    /// GNU `ar`'s symbols of a GCC LTO object: each LTO symbol table's
    /// definitions, in order (see the module's documentation).
    fn lto_symbols(&self) -> Result<Vec<Cow<'a, [u8]>>, SymbolError> {
        let bad = SymbolError::Malformed("GCC LTO symbol table");
        let mut out = Vec::new();
        for (_, s) in self.sections() {
            if !self.name_of(&s).starts_with(b".gnu.lto_.symtab") {
                continue;
            }
            let mut d = self.data_of(&s).ok_or(bad)?;
            while !d.is_empty() {
                let n = d.iter().position(|&b| b == 0).ok_or(bad)?;
                let name = &d[..n];
                d = &d[n + 1..];
                let c = d.iter().position(|&b| b == 0).ok_or(bad)?;
                d = &d[c + 1..];
                let fixed = d.get(..14).ok_or(bad)?;
                if matches!(fixed[0], 0 | 1 | 4) {
                    out.push(Cow::Borrowed(name));
                }
                d = &d[14..];
            }
        }
        Ok(out)
    }

    /// `.symtab`'s entries (the first `SHT_SYMTAB`), entry 0 left out.
    fn symbols(&self) -> Result<Vec<ElfSymbol<'a>>, SymbolError> {
        let Some((index, table)) = self.sections().find(|(_, s)| s.kind == SectionType::SYMTAB)
        else {
            return Ok(Vec::new());
        };
        let size: u64 = if self.wide { 24 } else { 16 };
        if table.entsize != size {
            return Err(SymbolError::Malformed("ELF symbol table entry size"));
        }
        let bytes = self
            .data_of(&table)
            .ok_or(SymbolError::Malformed("ELF symbol table"))?;
        let strings = self
            .section(u64::from(table.link))
            .and_then(|s| self.data_of(&s))
            .unwrap_or(&[]);
        let extended = self
            .sections()
            .find(|(_, s)| s.kind == SectionType::SYMTAB_SHNDX && u64::from(s.link) == index)
            .and_then(|(_, s)| self.data_of(&s));
        let count = bytes.len() as u64 / size;
        let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for i in 1..count {
            let at = table.offset + i * size;
            let bad = SymbolError::Malformed("ELF symbol");
            let name = self.u32_at(at).ok_or(bad)?;
            let (info, shndx) = if self.wide {
                (self.uint(at + 4, 1), self.uint(at + 6, 2))
            } else {
                (self.uint(at + 12, 1), self.uint(at + 14, 2))
            };
            let info = u8::try_from(info.ok_or(bad)?).unwrap_or(0);
            let raw = u16::try_from(shndx.ok_or(bad)?).unwrap_or(0);
            let (shndx, is_extended) = if u32::from(raw) == section_index::XINDEX {
                let x = extended
                    .and_then(|x| x.get(usize::try_from(i * 4).ok()?..)?.get(..4))
                    .map_or(0, |b| {
                        let b = [b[0], b[1], b[2], b[3]];
                        if self.big {
                            u32::from_be_bytes(b)
                        } else {
                            u32::from_le_bytes(b)
                        }
                    });
                (x, x != 0)
            } else {
                (u32::from(raw), false)
            };
            out.push(ElfSymbol {
                name: cstr(strings, name),
                bind: SymbolBinding::of(info),
                kind: SymbolType::of(info),
                shndx,
                extended: is_extended,
            });
        }
        Ok(out)
    }
}

/// The NUL-terminated string at `at` in `table` (empty past it).
fn cstr(table: &[u8], at: u32) -> &[u8] {
    let rest = usize::try_from(at)
        .ok()
        .and_then(|a| table.get(a..))
        .unwrap_or(&[]);
    &rest[..rest.iter().position(|&b| b == 0).unwrap_or(rest.len())]
}
