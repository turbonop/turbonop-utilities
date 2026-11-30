//! Objects read in place: [`ObjectFile`].

use alloc::vec::Vec;

use turbonop_core::{Endian, Error, ErrorKind, Result};
use turbonop_elf::{
    Class, Elf, FileKind, Group, Header, Machine, Relocation, Section, SectionType, Symbol,
    section_index,
};

/// Where an object's first allocated section is laid out (see
/// [`ObjectFile::section_addresses`]): a page in, as a linker would put
/// code, so that no symbol is at 0, which tools take for none.
pub const OBJECT_BASE: u64 = 0x1000;

/// A relocatable ELF object (`ET_REL`; or with [`ObjectFile::parse_any`],
/// any ELF file read as one), read in place: parsing reads only
/// its file header; everything else is read on demand. (The editable
/// model is [`Object`](crate::Object).)
#[derive(Clone, Debug)]
pub struct ObjectFile<'data> {
    elf: Elf<'data>,
}

impl<'data> ObjectFile<'data> {
    /// Reads a relocatable object. Images (executables, shared objects,
    /// core files) are refused: they are `turbonop-elf-image`'s
    /// `ImageFile`s.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Self::new(Elf::parse(data)?)
    }

    /// The object `elf` is, if it is a relocatable object.
    pub fn new(elf: Elf<'data>) -> Result<Self> {
        if elf.header().kind != FileKind::Relocatable {
            return Err(Error::new(
                ErrorKind::Unsupported,
                0x10,
                "an ELF image, not a relocatable object",
            ));
        }
        Ok(Self { elf })
    }

    /// Reads any ELF file as an object: its sections and symbols as an
    /// object's, whatever its type (an executable, a shared object), as
    /// LLVM's `ELFObjectFile` reads every one; for tools that take every
    /// file alike, as archivers index any ELF member. (Its view's symbols
    /// are `.symtab`'s, not `.dynsym`'s.)
    pub fn parse_any(data: &'data [u8]) -> Result<Self> {
        Ok(Self {
            elf: Elf::parse(data)?,
        })
    }

    /// What it shares with every ELF file: its header, sections, symbols,
    /// and relocations.
    #[inline]
    pub fn elf(&self) -> &Elf<'data> {
        &self.elf
    }

    /// The file's bytes.
    #[inline]
    pub fn data(&self) -> &'data [u8] {
        self.elf.data()
    }

    /// The file header (see [`Elf::header`]).
    #[inline]
    pub fn header(&self) -> &Header {
        self.elf.header()
    }

    #[inline]
    pub fn class(&self) -> Class {
        self.elf.class()
    }

    #[inline]
    pub fn endian(&self) -> Endian {
        self.elf.endian()
    }

    /// The machine it is for.
    #[inline]
    pub fn machine(&self) -> Machine {
        self.elf.header().machine
    }

    /// The section at `index` (see [`Elf::section`]).
    #[inline]
    pub fn section(&self, index: usize) -> Option<&Section<'data>> {
        self.elf.section(index)
    }

    /// Every section, in order (see [`Elf::sections`]).
    #[inline]
    pub fn sections(&self) -> &[Section<'data>] {
        self.elf.sections()
    }

    /// The section named `name`.
    #[inline]
    pub fn section_by_name(&self, name: &[u8]) -> Option<&Section<'data>> {
        self.elf.section_by_name(name)
    }

    /// The bytes of a section (see [`Elf::section_data`]).
    #[inline]
    pub fn section_data(&self, s: &Section<'_>) -> &'data [u8] {
        self.elf.section_data(s)
    }

    /// The symbols of a symbol table section (see [`Elf::symbols_in`]).
    #[inline]
    pub fn symbols_in(&self, table: &Section<'data>) -> Vec<Symbol<'data>> {
        self.elf.symbols_in(table)
    }

    /// The symbols of `.symtab` (see [`Elf::symbols`]).
    #[inline]
    pub fn symbols(&self) -> Vec<Symbol<'data>> {
        self.elf.symbols()
    }

    /// The entries of a relocation section (see [`Elf::relocations_in`]).
    #[inline]
    pub fn relocations_in(&self, s: &Section<'_>) -> Vec<Relocation> {
        self.elf.relocations_in(s)
    }

    /// The section groups, in section order.
    #[inline]
    pub fn groups(&self) -> Vec<Group<'data>> {
        self.elf.groups()
    }

    /// Each section's address, by its index, as a linker would lay the
    /// allocated sections out: in order, from [`OBJECT_BASE`], each at its
    /// alignment; the others at 0. (An object's sections all say 0, and its
    /// symbols' values and DWARF's addresses are offsets in their
    /// sections.)
    pub fn section_addresses(&self) -> Vec<u64> {
        let mut next = OBJECT_BASE;
        self.sections()
            .iter()
            .map(|s| {
                if !s.is_alloc() || s.kind == SectionType::NULL {
                    return 0;
                }
                let align = s.addralign.clamp(1, 1 << 32);
                let at = next.checked_next_multiple_of(align).unwrap_or(next);
                next = at.saturating_add(s.size);
                at
            })
            .collect()
    }

    /// A symbol's address, its sections' addresses (see
    /// [`ObjectFile::section_addresses`]) given: its value in its section,
    /// from where its section is laid out (a special index's, its value).
    pub fn symbol_address(&self, sym: &Symbol<'_>, sections: &[u64]) -> u64 {
        // (A special index, SHN_ABS or SHN_COMMON, is no section's, as
        // where the file has fewer sections than they are.)
        let special = sym.shndx >= section_index::LORESERVE
            && u64::from(self.header().shnum) <= u64::from(section_index::LORESERVE);
        match sections.get(sym.shndx as usize) {
            Some(&base) if sym.shndx != 0 && !special => base.wrapping_add(sym.value),
            _ => sym.value,
        }
    }
}
