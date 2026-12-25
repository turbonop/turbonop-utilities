//! ELF relocatable objects (`ET_REL`): read in place ([`ObjectFile`]),
//! and as values ([`Object`]): read an object into an editable model,
//! change it, and write it back.
//!
//! [`ObjectFile`] is what an object has beyond what every ELF file has
//! (`turbonop_elf::Elf`, which it holds): where a linker would lay its
//! sections out ([`ObjectFile::section_addresses`], from [`OBJECT_BASE`]),
//! and so its symbols' addresses. Images are `turbonop-elf-image`'s
//! (`ImageFile`); `turbonop_elf::file_kind` tells which a file is.
//!
//! [`Object`] holds an object's header and its [`Section`]s, each with its
//! contents in a typed form where turbonop-lib edits them ([`Data`]): symbol
//! tables ([`Symbol`]), relocations ([`Relocation`], `SHT_REL` and
//! `SHT_RELA`), COMDAT groups ([`Group`]), and extended section indexes
//! (`SHT_SYMTAB_SHNDX`, kept in step with the symbols); everything else is
//! bytes. Both classes and both byte orders are covered, and extended
//! numbering (more than 0xFF00 sections) in both directions.
//!
//! An object read and written back unchanged is the same file, byte for
//! byte, whichever tool wrote it: the reader keeps the file, and the writer
//! re-encodes every part into its place in a copy of it while every part
//! keeps its size and the section count is the same (so the padding and
//! any bytes between the parts are the original's). String tables are kept
//! as they were while every name is found at its offset in them, so a
//! table's order and its shared suffixes (which GNU `as` and LLVM's
//! assembler each make in their own way) survive. Otherwise the writer
//! lays the object out afresh: the header, the sections in file order,
//! each at its alignment, then the section headers ([`Object::forget_layout`]).
//!
//! Sections and symbols are numbered by [`SectionId`] (the section header
//! index) and [`SymbolId`] (the symbol table index). Edits
//! ([`Object::retain`], [`Object::remove_sections`],
//! [`Object::remove_symbols`], [`Object::reorder_symbols`]) renumber every
//! reference the model holds, and refuse to leave one to something removed
//! ([`EditError`]), as the COFF and Mach-O models' do: see [`edit`].
//!
//! A GCC LTO object's symbol tables (`.gnu.lto_.symtab.*`) are read by
//! [`lto`] (the object view's `lto_symbols`).
//!
//! Errors are `turbonop_core::Error`s (what was read or written, how it
//! failed, and where), as every reader's: [`Object::parse`] and the writers
//! give a `Result`, a lookup an `Option`.
//!
//! # Evidence
//!
//! Covers relocatable objects (`ET_REL`) of every machine, class, and byte
//! order: the model decodes symbol tables, `SHT_REL`, `SHT_RELA`, and
//! `SHT_CREL` sections, groups, and extended section indexes, and keeps
//! every other section as bytes. Leaves out: images (`turbonop-elf-image`'s),
//! decoding notes, compressed sections, `.eh_frame`, or debug information
//! (bytes to the model), and what a relocation means (the machine's).
//!
//! Its oracles, and how they're checked:
//!
//! - llvm-readobj (LLVM 24): `tests/golden.rs` (CI) reads each of
//!   testdata/elf/model's 23 objects (GCC and GNU `as`, LLVM 24, clang 21;
//!   16 machines, both classes and byte orders, CREL, GCC LTO, compressed
//!   debug sections, groups, symbol versions), writes it back byte for byte,
//!   and checks its dump and fresh layout against goldens that a private
//!   script checked against llvm-readobj's sections, symbols, relocations
//!   (type names too), and groups, of the object and of its fresh layout.
//! - Every object the toolchains wrote: `examples/roundtrip.rs -relayout`
//!   (private: testdata, and the gcc and clang builds' libraries, 11,770
//!   objects) writes each back byte for byte, lays it out afresh and reads
//!   it back the same, and encodes every relocation section again the same.
//! - The reader in place, `turbonop_elf::Elf`: the unit tests
//!   (`reader_agrees_with_turbonop_elf`), and object-any's tests (CI) and the
//!   `object-view` fuzz target, which check the model's object view says
//!   what the file's says.
//! - Damage: the `elf-model` fuzz target (read, written back, as parts,
//!   relocations encoded again, laid out afresh: each must agree), its
//!   fixed findings replayed by apps/fuzz's `regressions` test (CI).
//!
//! # Provenance
//!
//! CREL's codec (`relocation::decode_crel`, `relocation::encode_crel`) follows
//! LLVM's `decodeCrel` (`llvm/Object/ELF.h`) and `encodeCrel`
//! (`llvm/MC/MCELFExtras.h`), as of LLVM 24 (llvm-project
//! `c74b358f44c3`) (Apache License 2.0 with LLVM Exceptions: see
//! LICENSE-LLVM). String tables laid out afresh are turbonop-core's
//! (`string_table`, of the ELF kind), as LLVM's assembler and GNU `as` lay
//! theirs (measured).

#![no_std]
// ELF fields are unpacked by masks and shifts, and the writer checks that a
// 32-bit object's values fit before it narrows them.
#![allow(clippy::cast_possible_truncation)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod edit;
pub mod lto;
mod object_file;
mod read;
mod relocation;
mod view;
mod write;

use alloc::borrow::Cow;
use alloc::vec::Vec;

pub use edit::{EditError, Renumbering, SectionId, SymbolId};
pub use object_file::{OBJECT_BASE, ObjectFile};
pub use relocation::{
    CrelEntry, Form as RelocationForm, Iter as RelocationIter, Relocations, decode_crel,
    encode_crel,
};
pub use turbonop_core::Endian;
use turbonop_core::Result;
pub use turbonop_elf::Class;
use turbonop_elf::{
    FileType, Machine, SectionType, SymbolBinding, SymbolType, SymbolVisibility,
    endian_from_identification, identification, section_index,
};
pub use write::Parts;

/// The file header's fields the model keeps (the counts and offsets are
/// the layout's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// `e_ident`, all 16 bytes (class, byte order, version, OS ABI, ABI
    /// version, padding).
    pub ident: [u8; 16],
    /// `e_type` (`ET_REL`, for an object).
    pub kind: FileType,
    /// `e_machine`.
    pub machine: Machine,
    /// `e_version`.
    pub version: u32,
    /// `e_entry`.
    pub entry: u64,
    /// `e_flags`.
    pub flags: u32,
}

impl Header {
    /// The class `e_ident` gives.
    pub fn class(&self) -> Class {
        Class::from_identification(self.ident[identification::EI_CLASS]).unwrap_or(Class::Elf64)
    }

    /// The byte order `e_ident` gives.
    pub fn endian(&self) -> Endian {
        endian_from_identification(self.ident[identification::EI_DATA]).unwrap_or(Endian::Little)
    }
}

/// A symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol<'a> {
    /// Its name.
    pub name: Cow<'a, [u8]>,
    /// Where its name was in the string table (kept while the name is
    /// still there).
    pub name_offset: u32,
    pub value: u64,
    pub size: u64,
    /// `st_info`: binding (high 4 bits) and type.
    pub info: u8,
    /// `st_other`: visibility (low 2 bits) and the rest.
    pub other: u8,
    /// Its section's index, or a special index (`SHN_UNDEF`, `SHN_ABS`,
    /// `SHN_COMMON`, a processor's).
    pub shndx: u32,
    /// Whether `st_shndx` is `SHN_XINDEX` (the index is in the extended
    /// table).
    pub xindex: bool,
}

impl Symbol<'_> {
    /// Its binding (`st_info`'s).
    pub fn bind(&self) -> SymbolBinding {
        SymbolBinding::of(self.info)
    }

    /// Its type (`st_info`'s).
    pub fn kind(&self) -> SymbolType {
        SymbolType::of(self.info)
    }

    /// Its visibility (`st_other`'s).
    pub fn visibility(&self) -> SymbolVisibility {
        SymbolVisibility::of(self.other)
    }

    /// Whether `shndx` names a section (not undefined, absolute, common, or
    /// another special index).
    pub fn in_section(&self) -> bool {
        self.shndx != section_index::UNDEF && (self.xindex || self.shndx < section_index::LORESERVE)
    }

    /// Its section, if `shndx` names one.
    pub fn section(&self) -> Option<SectionId> {
        self.in_section().then_some(SectionId(self.shndx))
    }

    /// Puts the symbol in section `id` (with `SHN_XINDEX` when its index is
    /// a reserved one's).
    pub fn set_section(&mut self, id: SectionId) {
        self.shndx = id.0;
        self.xindex = id.0 >= section_index::LORESERVE;
    }

    /// Makes it a special index (`SHN_UNDEF`, `SHN_ABS`, `SHN_COMMON`).
    pub fn set_special(&mut self, index: u32) {
        self.shndx = index;
        self.xindex = false;
    }
}

/// A relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// `r_offset`.
    pub offset: u64,
    /// `r_info`, as the file holds it (read in its byte order): use
    /// [`Object::relocation_symbol`] and [`Object::relocation_type`].
    pub info: u64,
    /// `r_addend` (`SHT_RELA` only).
    pub addend: i64,
}

/// A COMDAT group (`SHT_GROUP`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// Its flag word (`GRP_COMDAT`, 1).
    pub flags: u32,
    /// Its member sections.
    pub members: Vec<SectionId>,
}

/// A section's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Data<'a> {
    /// Bytes (any type the model doesn't decode, and string tables).
    Bytes(Cow<'a, [u8]>),
    /// `SHT_NOBITS` (and an inactive section, `SHT_NULL`): a size and no
    /// bytes.
    NoBits,
    /// `SHT_SYMTAB` (or `SHT_DYNSYM`): the symbols, index 0 included.
    Symbols(Vec<Symbol<'a>>),
    /// `SHT_REL` or `SHT_RELA`.
    Relocations(Relocations<'a>),
    /// `SHT_GROUP`.
    Group(Group),
    /// `SHT_SYMTAB_SHNDX`: written from the symbol table it names
    /// (`sh_link`).
    SymtabShndx,
}

/// A section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section<'a> {
    /// Its name.
    pub name: Cow<'a, [u8]>,
    /// Where its name was in the section-name string table.
    pub name_offset: u32,
    /// `sh_type`.
    pub kind: SectionType,
    pub flags: u64,
    pub addr: u64,
    pub link: u32,
    pub info: u32,
    pub addralign: u64,
    pub entsize: u64,
    /// The size of `SHT_NOBITS` and `SHT_NULL` sections (section 0's holds
    /// an extended section count); others' sizes are their contents'.
    pub nobits_size: u64,
    pub data: Data<'a>,
}

impl Section<'_> {
    /// Whether it holds relocations (`SHT_REL`, `SHT_RELA`, or `SHT_CREL`).
    pub fn is_relocations(&self) -> bool {
        self.kind.is_relocations()
    }
}

/// Where the parts of the object read were, for writing it back the same.
#[derive(Clone, Debug)]
struct Original<'a> {
    file: &'a [u8],
    /// Each section's offset and size in the file.
    sections: Vec<(u64, u64)>,
    shoff: u64,
    /// `e_shnum` and `e_shstrndx` as they were.
    shnum: u16,
    shstrndx: u16,
    /// `e_phoff` and `e_phentsize` (with no program headers, whatever
    /// the writer left there).
    phoff: u64,
    phentsize: u16,
}

/// An ELF relocatable object.
#[derive(Clone, Debug)]
pub struct Object<'a> {
    pub header: Header,
    /// Every section, section 0 included.
    pub sections: Vec<Section<'a>>,
    /// The section-name string table's index.
    pub shstrndx: u32,
    original: Option<Original<'a>>,
}

impl<'a> Object<'a> {
    /// An object of `sections` (section 0 included), laid out afresh when
    /// written; `shstrndx` is to be set.
    pub fn new(header: Header, sections: Vec<Section<'a>>) -> Self {
        Self {
            header,
            sections,
            shstrndx: 0,
            original: None,
        }
    }

    /// Reads an object (any ELF file without program headers).
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        read::parse(data)
    }

    /// Its class.
    pub fn class(&self) -> Class {
        self.header.class()
    }

    /// Its byte order.
    pub fn endian(&self) -> Endian {
        self.header.endian()
    }

    /// Whether `r_info` packs MIPS64's form (a 32-bit symbol, then `r_ssym`
    /// and three types).
    fn mips64(&self) -> bool {
        self.header.machine == Machine::MIPS && self.class() == Class::Elf64
    }

    /// A relocation's symbol (of a relocation or a reference to one).
    pub fn relocation_symbol(&self, r: impl core::borrow::Borrow<Relocation>) -> SymbolId {
        let r = r.borrow();
        SymbolId(match (self.class(), self.mips64(), self.endian()) {
            (Class::Elf32, ..) => (r.info >> 8) as u32 & 0x00FF_FFFF,
            (Class::Elf64, true, Endian::Little) => (r.info & 0xFFFF_FFFF) as u32,
            (Class::Elf64, ..) => (r.info >> 32) as u32,
        })
    }

    /// A relocation's type (MIPS64's three, packed as `r_info`'s low 32
    /// bits hold them: the first in the low byte).
    pub fn relocation_type(&self, r: impl core::borrow::Borrow<Relocation>) -> u32 {
        let r = r.borrow();
        match (self.class(), self.mips64(), self.endian()) {
            (Class::Elf32, ..) => (r.info & 0xFF) as u32,
            (Class::Elf64, true, Endian::Little) => {
                let hi = (r.info >> 32) as u32;
                // Bytes: ssym, type3, type2, type.
                let [_, t3, t2, t] = hi.to_le_bytes();
                u32::from_le_bytes([t, t2, t3, 0])
            }
            (Class::Elf64, true, Endian::Big) => {
                let [_, t3, t2, t] = ((r.info & 0xFFFF_FFFF) as u32).to_be_bytes();
                u32::from_le_bytes([t, t2, t3, 0])
            }
            (Class::Elf64, false, _) => (r.info & 0xFFFF_FFFF) as u32,
        }
    }

    /// Gives a relocation another symbol, its type kept.
    pub fn set_relocation_symbol(&self, r: &mut Relocation, symbol: SymbolId) {
        let symbol = symbol.0;
        match (self.class(), self.mips64(), self.endian()) {
            (Class::Elf32, ..) => r.info = (r.info & 0xFF) | (u64::from(symbol) << 8),
            (Class::Elf64, true, Endian::Little) => {
                r.info = (r.info & 0xFFFF_FFFF_0000_0000) | u64::from(symbol);
            }
            (Class::Elf64, ..) => r.info = (r.info & 0xFFFF_FFFF) | (u64::from(symbol) << 32),
        }
    }

    /// The `r_info` of a CREL entry's symbol and type, as a `REL` entry
    /// of this object holds them (`None` for MIPS64's packing, or a 32-bit
    /// object's type past a byte).
    pub fn crel_info(&self, symbol: SymbolId, kind: u32) -> Option<u64> {
        crel_info(self.class(), self.mips64(), symbol, kind)
    }

    /// How this object encodes `SHT_RELA` (`rela`) or `SHT_REL` entries.
    pub fn relocation_form(&self, rela: bool) -> RelocationForm {
        RelocationForm {
            class: self.class(),
            endian: self.endian(),
            rela,
        }
    }

    /// The symbol table (the first `SHT_SYMTAB`), if any.
    pub fn symtab(&self) -> Option<SectionId> {
        self.sections
            .iter()
            .position(|s| s.kind == SectionType::SYMTAB)
            .map(|i| SectionId(i as u32))
    }

    /// The symbols of the symbol table, if any.
    pub fn symbols(&self) -> &[Symbol<'a>] {
        match self.symtab().map(|i| &self.sections[i.index()].data) {
            Some(Data::Symbols(s)) => s,
            _ => &[],
        }
    }

    /// The symbols of the symbol table, to change.
    pub fn symbols_mut(&mut self) -> Option<&mut Vec<Symbol<'a>>> {
        let i = self.symtab()?;
        match &mut self.sections[i.index()].data {
            Data::Symbols(s) => Some(s),
            _ => None,
        }
    }

    /// Whether the object will be written in the layout it was read with.
    pub fn keeps_layout(&self) -> bool {
        write::keeps_layout(self)
    }

    /// Forgets the layout read, so the next write lays the object out
    /// afresh.
    pub fn forget_layout(&mut self) {
        self.original = None;
    }

    /// The object's bytes.
    pub fn write(&self) -> Result<Vec<u8>> {
        write::write(self)
    }

    /// The object's bytes ([`Object::write`]'s) as parts in order, so that
    /// they can be written out without being gathered in memory first: the
    /// sections' contents are borrowed from the model where it holds them
    /// as they are written (a section read and not changed borrows the
    /// file read).
    pub fn write_parts(&self) -> Result<Parts<'_>> {
        write::write_parts(self)
    }
}

/// See [`Object::crel_info`].
fn crel_info(class: Class, mips64: bool, symbol: SymbolId, kind: u32) -> Option<u64> {
    let symbol = symbol.0;
    match (class, mips64) {
        (_, true) => None,
        (Class::Elf32, _) => {
            (kind <= 0xFF && symbol <= 0x00FF_FFFF).then(|| u64::from(symbol << 8 | kind))
        }
        (Class::Elf64, _) => Some(u64::from(symbol) << 32 | u64::from(kind)),
    }
}

#[cfg(test)]
mod tests;
