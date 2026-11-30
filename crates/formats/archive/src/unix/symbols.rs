//! Which symbols each tool's index lists for a member (F30 to F42), and
//! which members are objects (an archive with one gets an index, F27,
//! F28), computed from the members through the object view
//! (`turbonop_object::ObjectView`: [`object_symbols`] over any object,
//! [`lists`] for one symbol), not through readers of this crate's own.
//!
//! | Member | GNU `ar` 2.46 | `llvm-ar` 24 |
//! |---|---|---|
//! | ELF (any type) | `.symtab`, [`lists`] | `.symtab`, [`lists`] |
//! | GCC LTO object (ELF with `.gnu.lto_.symtab.*`) | the LTO symbol table's definitions (F36) | as ELF (F37) |
//! | LLVM bitcode | its `irsymtab`'s global definitions, none for a Windows triple (F36) | its `irsymtab`'s global definitions (F38) |
//! | Mach-O | not an object (F39) | its external definitions and commons (F40) |
//! | COFF object | external definitions and commons (F41) | as `llvm-lib` lists them ([`crate::coff::symbols`]) |
//! | COFF import object | not an object | as `llvm-lib` |
//! | anything else (text, archives) | not an object | not an object |
//!
//! **A GCC LTO object**'s symbol table, `.gnu.lto_.symtab.<id>` (measured:
//! experiment E28 of `tools/clean-room/ar/format_experiments.py`; read by
//! `turbonop_elf_object::lto`, the view's `lto_symbols`): GNU `ar` lists
//! the names of its definitions, weak definitions, and commons, in order.
//!
//! **Bitcode**'s symbols are read from its `irsymtab` (the symbol table
//! LTO links with: `turbonop_bitcode::ObjectFile`), whose flags are
//! `ModuleSymbolTable::getSymbolFlags`'s; both tools list those global,
//! defined, and not format-specific (`llvm-ar` as `ArchiveWriter.cpp`'s
//! `isArchiveSymbol`; GNU `ar` through `LLVMgold.so`, which LTO's
//! `InputFile` gives those global and not format-specific, and of them,
//! not undefined).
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
use turbonop_object::{Binding, Definition, ObjectFormat, ObjectSymbol, ObjectView, SymbolKind};
use turbonop_object_any::{AnyObject, FileFormat, file_format};

use super::{Archiver, Contents, Dialect, IndexSymbol};

/// What the index takes from a member.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberSymbols<'a> {
    /// Whether the member is an object to the tool (an archive of one has an
    /// index, even if it has no symbols).
    pub object: bool,
    /// The symbols the index lists for it, in order.
    pub symbols: Vec<Cow<'a, [u8]>>,
}

impl MemberSymbols<'_> {
    /// Not an object to the tool.
    const NONE: Self = Self {
        object: false,
        symbols: Vec::new(),
    };
}

/// Why a member's symbols aren't known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolError {
    /// The member is damaged where the tool reads it (what its reader
    /// says).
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

/// Whether `archiver` lists `symbol` of an object of `format` (an object
/// it reads: see [`object_symbols`]):
///
/// - GNU `ar`, ELF (F30): a common one (`SHN_COMMON`, or on x86-64
///   `SHN_X86_64_LCOMMON`), whatever its binding; else a defined one that
///   is global, weak, or `STB_GNU_UNIQUE` (global, to the view).
/// - `llvm-ar`, ELF (F31): not local, not a section's or a file's, defined
///   (common and absolute count), and not format-specific (the machine's
///   mapping symbols).
/// - GNU `ar`, COFF (F41): external, and defined or common.
/// - `llvm-ar`, COFF: as `llvm-lib` ([`crate::coff::symbols::lists`]).
/// - `llvm-ar`, Mach-O (F40): external, not a STABS entry, and defined or
///   common. (GNU `ar` reads no Mach-O, F39.)
/// - Both, bitcode (F36, F38): global, defined, and not format-specific.
pub fn lists(archiver: Archiver, format: ObjectFormat, symbol: &ObjectSymbol<'_>) -> bool {
    let s = symbol;
    let defined = s.definition != Definition::Undefined;
    match (format, archiver) {
        (ObjectFormat::Elf, Archiver::GnuAr) => {
            matches!(s.definition, Definition::Common { .. })
                || (defined && matches!(s.binding, Binding::Global | Binding::Weak))
        }
        (ObjectFormat::Elf, Archiver::LlvmAr) => {
            s.binding != Binding::Local
                && s.kind != SymbolKind::Section
                && s.kind != SymbolKind::File
                && defined
                && !s.format_specific
        }
        (ObjectFormat::Coff, Archiver::GnuAr) => s.binding == Binding::Global && defined,
        (ObjectFormat::Coff, Archiver::LlvmAr) => {
            crate::coff::symbols::lists(crate::coff::Tool::LlvmLib, s) == Ok(true)
        }
        (ObjectFormat::MachO, Archiver::GnuAr) => false,
        (ObjectFormat::MachO, Archiver::LlvmAr) => {
            s.binding != Binding::Local && defined && s.definition != Definition::Debug
        }
        (ObjectFormat::Bitcode, Archiver::GnuAr | Archiver::LlvmAr) => {
            s.binding != Binding::Local && defined && !s.format_specific
        }
    }
}

/// The symbols `archiver` lists for `object` (a member read through the
/// object view), and whether it's an object to it: [`lists`]'s, in order;
/// for GNU `ar`, a GCC LTO object's LTO symbols' definitions (F36), and
/// nothing of Mach-O (F39) or of a COFF object of a machine but i386 and
/// x86-64 (not objects to it). (Windows-triple bitcode's empty index under
/// GNU `ar` is [`member_symbols`]'s: the view has no triple.)
///
/// # Errors
///
/// If a GCC LTO object's symbol table can't be read.
pub fn object_symbols<'d, O: ObjectView<'d>>(
    archiver: Archiver,
    object: &O,
) -> Result<MemberSymbols<'d>, SymbolError> {
    let format = object.format();
    match (format, archiver) {
        (ObjectFormat::MachO, Archiver::GnuAr) => return Ok(MemberSymbols::NONE),
        (ObjectFormat::Coff, Archiver::GnuAr) => {
            let known =
                [Machine::I386, Machine::AMD64].map(|m| turbonop_object::Machine::Coff(m.0));
            if !known.contains(&object.machine()) {
                return Ok(MemberSymbols::NONE);
            }
        }
        (ObjectFormat::Elf, Archiver::GnuAr) => {
            if let Some(lto) = object.lto_symbols() {
                let lto = lto.map_err(|e| SymbolError::Malformed(e.what))?;
                return Ok(MemberSymbols {
                    object: true,
                    symbols: lto
                        .into_iter()
                        .filter(|s| s.definition != Definition::Undefined)
                        .map(|s| Cow::Borrowed(s.name))
                        .collect(),
                });
            }
        }
        (ObjectFormat::Coff | ObjectFormat::Elf | ObjectFormat::MachO, Archiver::LlvmAr)
        | (ObjectFormat::Bitcode, Archiver::GnuAr | Archiver::LlvmAr) => {}
    }
    let name = |s: ObjectSymbol<'d>| Cow::Borrowed(s.name);
    // (Only GNU ar lists a local symbol: an ELF common.)
    let symbols = if (format, archiver) == (ObjectFormat::Elf, Archiver::GnuAr) {
        object
            .symbols()
            .filter(|s| lists(archiver, format, s))
            .map(name)
            .collect()
    } else {
        object
            .external_symbols()
            .filter(|s| lists(archiver, format, s))
            .map(name)
            .collect()
    };
    Ok(MemberSymbols {
        object: true,
        symbols,
    })
}

impl<'a> Contents<'a> {
    /// The index made again from its members' symbols, each member's given
    /// in order (as [`member_symbols`] computes them: a caller may compute
    /// them on every core, or from a model it edited); none if no member is
    /// an object (F27). An archive written without an index stays so.
    pub fn set_index(&mut self, members: impl IntoIterator<Item = MemberSymbols<'a>>) {
        if !self.options.index {
            return;
        }
        let mut objects = false;
        let mut symbols = Vec::new();
        for (i, m) in members.into_iter().enumerate() {
            objects |= m.object;
            let member = u32::try_from(i).unwrap_or(u32::MAX);
            symbols.extend(
                m.symbols
                    .into_iter()
                    .map(|name| IndexSymbol { name, member }),
            );
        }
        self.symbols = objects.then_some(symbols);
    }

    /// The index computed again from the members as `archiver` lists their
    /// symbols ([`member_symbols`], one member after another), as after a
    /// member's data is replaced (a model of it written again: see
    /// `turbonop_object_any::AnyModel`).
    ///
    /// # Errors
    ///
    /// As [`member_symbols`]'s, for the first member that has one; the
    /// index is then as it was.
    pub fn reindex(&mut self, archiver: Archiver) -> Result<(), SymbolError> {
        let members: Vec<MemberSymbols<'a>> = self
            .members
            .iter()
            .map(|m| member_symbols(m.data, archiver))
            .collect::<Result<_, _>>()?;
        self.set_index(members);
        Ok(())
    }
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

/// What `data` is: by its signature (`turbonop_object_any::file_format`),
/// and a COFF object as `llvm-ar` takes one (a `/bigobj` signature or a
/// machine `llvm-ar` knows, and a header that reads).
pub fn format_of(data: &[u8]) -> Format {
    match file_format(data) {
        Some(FileFormat::Elf) => return Format::Elf,
        Some(FileFormat::MachO) => return Format::MachO,
        Some(FileFormat::Bitcode) => return Format::Bitcode,
        Some(FileFormat::Wasm) => return Format::Wasm,
        Some(FileFormat::Coff | FileFormat::CoffImport | FileFormat::CoffLtcg) | None => {}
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
        Format::Bitcode => match AnyObject::parse(data) {
            Ok(AnyObject::Bitcode(b)) => Some(dialect_for_triple(b.target_triple())),
            _ => None,
        },
        Format::Other => None,
    }
}

/// The symbols `archiver` lists for the member `data`, and whether it's an
/// object to it: its format told ([`format_of`]), and the member read
/// through the object view ([`object_symbols`]; any ELF or Mach-O file
/// read as an object, `AnyObject::parse_any`).
///
/// # Errors
///
/// If the member is damaged where the tool reads it, or is one the tool
/// reads that isn't modeled here (a WebAssembly module for `llvm-ar`, an
/// LTCG object, bitcode without a symbol table).
pub fn member_symbols(data: &[u8], archiver: Archiver) -> Result<MemberSymbols<'_>, SymbolError> {
    let read = |data| AnyObject::parse_any(data).map_err(|e| SymbolError::Malformed(e.what));
    match (format_of(data), archiver) {
        (Format::Elf, _) | (Format::MachO, Archiver::LlvmAr) => {
            object_symbols(archiver, &read(data)?)
        }
        (Format::Bitcode, _) => {
            let object = AnyObject::parse(data).map_err(|e| match e.kind {
                turbonop_core::ErrorKind::Unsupported => SymbolError::Unmodeled(e.what),
                _ => SymbolError::Malformed(e.what),
            })?;
            if let AnyObject::Bitcode(b) = &object
                && archiver == Archiver::GnuAr
                && dialect_for_triple(b.target_triple()) == Dialect::Coff
            {
                // (Measured: an empty index, F36.)
                return Ok(MemberSymbols {
                    object: true,
                    symbols: Vec::new(),
                });
            }
            object_symbols(archiver, &object)
        }
        (Format::Coff | Format::CoffImport, Archiver::LlvmAr) => {
            let s = crate::coff::symbols::member_symbols(data, crate::coff::Tool::LlvmLib, false)
                .map_err(|e| match e {
                crate::coff::symbols::SymbolsError::Ltcg => {
                    SymbolError::Unmodeled("an LTCG object")
                }
                _ => SymbolError::Malformed("COFF object"),
            })?;
            Ok(MemberSymbols {
                object: true,
                symbols: s.symbols.into_iter().map(|s| s.name).collect(),
            })
        }
        (Format::Coff, Archiver::GnuAr) => match turbonop_coff_object::ObjectFile::parse(data) {
            Ok(o) => object_symbols(archiver, &o),
            Err(_) => Ok(MemberSymbols::NONE),
        },
        (Format::Wasm, Archiver::LlvmAr) => Err(SymbolError::Unmodeled("a WebAssembly module")),
        // (What GNU ar doesn't read, and what isn't an object.)
        (Format::MachO | Format::CoffImport | Format::Wasm, Archiver::GnuAr)
        | (Format::Other, Archiver::GnuAr | Archiver::LlvmAr) => Ok(MemberSymbols::NONE),
    }
}
