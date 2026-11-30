//! The interface every relocatable object's reader implements, so that what
//! consumes objects (archivers' symbol indexes, folders, verifiers, size
//! analyses, linkers) is written once over any format, rather than once per
//! format: COFF's (`turbonop-coff-object`), ELF's (`turbonop-elf-object`),
//! and Mach-O's (`turbonop-macho-object`) `ObjectFile`s implement
//! [`ObjectView`], and `turbonop-object-any`'s `AnyObject` is any of them.
//! So do their models (a `&Object`, its names borrowed from the model), so
//! that a tool takes an object read in place or one being edited alike.
//!
//! # Shape
//!
//! An object is its sections ([`ObjectSection`]), its symbols
//! ([`ObjectSymbol`]: each one's binding, where it is defined, and what it
//! names), each section's relocations ([`ObjectRelocation`]), and its COMDAT
//! groups ([`Group`]): the sections a linker keeps one copy of. Sections are
//! numbered as each format's symbols number them ([`SectionIndex`]), and
//! symbols as its relocations do (an index into its symbol table), so that
//! what one refers to is found in the other without translation.
//!
//! What a format has beyond these (COFF's weak externals' search kinds and
//! section definitions' checksums, ELF's symbol versions and section
//! flags, Mach-O's atoms and subsections) stays its reader's: the common
//! view gives each value's raw form beside the common one where a consumer
//! needs it ([`ObjectSection::flags`], [`ObjectRelocation::kind`]).
//!
//! # Performance
//!
//! The readers read in place: [`ObjectView::sections`] and
//! [`ObjectView::symbols`] are iterators over the file's tables (ELF's and
//! Mach-O's symbols decoded once, as their readers do); nothing is
//! allocated per element but what a format must make (an ELF symbol
//! table's list). Generic code over [`ObjectView`] is compiled once per
//! format: `AnyObject` dispatches once per object, not per symbol.
//!
//! (WebAssembly objects and LLVM bitcode aren't here yet: a WebAssembly
//! object's symbols are its `linking` section's, by kind and index rather
//! than by section, and bitcode's are its symbol table's, without sections;
//! they come with step 7's archive over objects.)

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;

pub use turbonop_core::{Arch, Endian};

/// An object's format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectFormat {
    /// A COFF object (regular or `/bigobj`).
    Coff,
    /// A relocatable ELF object (`ET_REL`).
    Elf,
    /// A relocatable Mach-O object (`MH_OBJECT`).
    MachO,
}

/// The machine an object is for, as its format numbers it (each format's
/// shared crate names the numbers: `turbonop_coff::Machine`,
/// `turbonop_elf::Machine`, `turbonop_macho::CpuType`). The instruction
/// set is [`ObjectView::arch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Machine {
    /// A COFF machine (`IMAGE_FILE_MACHINE_*`).
    Coff(u16),
    /// An ELF machine (`EM_*`).
    Elf(u16),
    /// A Mach-O CPU type and subtype.
    MachO {
        /// `CPU_TYPE_*`.
        cputype: u32,
        /// `CPU_SUBTYPE_*`.
        cpusubtype: u32,
    },
}

/// A section's number, as its format's symbols number it: a COFF
/// section's (from 1), an ELF section header's index, a Mach-O section's
/// ordinal (`n_sect`, from 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SectionIndex(pub u32);

/// What a section holds, as its format's flags and type say.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SectionKind {
    /// Code.
    Code,
    /// Writable data.
    Data,
    /// Read-only data (constants, strings).
    ReadOnlyData,
    /// Zero-initialized data: memory, but no bytes in the file.
    ZeroFill,
    /// Debug information (DWARF, CodeView).
    Debug,
    /// What only the linker reads (COFF's `.drectve`, Mach-O's `__LD`).
    LinkerInfo,
    /// The format's own tables (ELF's symbol, string, relocation, and group
    /// sections).
    Metadata,
    /// Something else, not loaded.
    Other,
}

/// A section of an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectSection<'data> {
    /// Its number (see [`SectionIndex`]).
    pub index: SectionIndex,
    /// Its name (a Mach-O section's without its segment's).
    pub name: &'data [u8],
    /// Its segment's name: a Mach-O section's; empty for the others.
    pub segment: &'data [u8],
    /// Its size.
    pub size: u64,
    /// Its alignment in bytes (1 if none).
    pub alignment: u64,
    /// Its contents; `None` for a section without any in the file
    /// (zero-fill; a COFF section with no data pointer, which an empty
    /// section of a model also is).
    pub contents: Option<&'data [u8]>,
    /// What it holds.
    pub kind: SectionKind,
    /// The format's own flags: COFF's `Characteristics`, ELF's `sh_flags`,
    /// Mach-O's `flags` (its type and attributes).
    pub flags: u64,
}

/// How far a symbol is seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Binding {
    /// In its object only.
    Local,
    /// From every object.
    Global,
    /// From every object, giving way to a global definition (a COFF weak
    /// external, ELF's `STB_WEAK`, a Mach-O weak definition or reference).
    Weak,
}

/// Where a symbol is defined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Definition {
    /// Not here: another object's.
    Undefined,
    /// In a section, at its value's offset (or address, Mach-O's).
    Section(SectionIndex),
    /// Absolute: its value is what it is.
    Absolute,
    /// A common block the linker allocates, of a size (and alignment, if
    /// the format says: 0 if not).
    Common {
        /// Its size.
        size: u64,
        /// Its alignment in bytes, or 0.
        alignment: u64,
    },
    /// Debug information's (COFF's `IMAGE_SYM_DEBUG`, a Mach-O STABS
    /// entry): no definition the linker resolves.
    Debug,
}

/// What a symbol names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SymbolKind {
    /// Code.
    Function,
    /// Data.
    Data,
    /// A section (its start).
    Section,
    /// A source file.
    File,
    /// Thread-local data.
    Tls,
    /// A debugger entry (a Mach-O STABS entry).
    Debug,
    /// Something else, or not said.
    Other,
}

/// A symbol of an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectSymbol<'data> {
    /// Its index in the symbol table, as relocations refer to it (COFF's
    /// counts auxiliary records).
    pub index: usize,
    /// Its name.
    pub name: &'data [u8],
    /// How far it is seen.
    pub binding: Binding,
    /// Where it is defined.
    pub definition: Definition,
    /// What it names.
    pub kind: SymbolKind,
    /// Its value: an offset in its section (COFF, ELF), an address
    /// (Mach-O), an absolute value.
    pub value: u64,
    /// Its size, if the format records one (ELF's; 0 if not).
    pub size: u64,
    /// Whether it is hidden from other linked modules though global (ELF's
    /// `STV_HIDDEN` and `STV_INTERNAL`, Mach-O's private externals).
    pub hidden: bool,
}

/// What a relocation refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RelocationTarget {
    /// A symbol, by its index (see [`ObjectSymbol::index`]).
    Symbol(usize),
    /// A section (a Mach-O section-relative entry's).
    Section(SectionIndex),
    /// An address (a Mach-O scattered entry's).
    Address(u64),
    /// Nothing (ELF's symbol 0, Mach-O's `R_ABS`).
    None,
}

/// A relocation of a section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectRelocation {
    /// Where it patches, in its section (COFF's virtual address, which is
    /// the offset for an object's sections at 0).
    pub offset: u64,
    /// What it refers to.
    pub target: RelocationTarget,
    /// Its type, as its format and machine number it (the format's shared
    /// crate names them).
    pub kind: u32,
    /// Its addend, if it has its own (ELF's `SHT_RELA`); else the bytes it
    /// patches hold it.
    pub addend: Option<i64>,
}

/// How a linker chooses among a COMDAT group's copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Selection {
    /// Any one (ELF's every COMDAT group; COFF's `IMAGE_COMDAT_SELECT_ANY`).
    Any,
    /// Only one may be (`NODUPLICATES`).
    NoDuplicates,
    /// Any, but all the same size (`SAME_SIZE`).
    SameSize,
    /// Any, but all the same contents (`EXACT_MATCH`).
    ExactMatch,
    /// The largest (`LARGEST`).
    Largest,
    /// The newest (`NEWEST`).
    Newest,
    /// Another value (an associative section's own, which is in its
    /// parent's group, aside).
    Other(u8),
}

/// A COMDAT group: sections a linker keeps one copy of among objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group<'data> {
    /// Its signature: the name its copies share (ELF's group symbol's;
    /// COFF's COMDAT symbol's).
    pub signature: &'data [u8],
    /// Its sections: the leader first (COFF's COMDAT section), then those
    /// associated with it.
    pub members: Vec<SectionIndex>,
    /// How a linker chooses a copy.
    pub selection: Selection,
}

/// What every relocatable object's reader offers alike.
pub trait ObjectView<'data> {
    /// Its format.
    fn format(&self) -> ObjectFormat;

    /// The machine it is for, as its format numbers it.
    fn machine(&self) -> Machine;

    /// The instruction set of its code.
    fn arch(&self) -> Arch;

    /// The byte order of its data.
    fn endian(&self) -> Endian;

    /// How many sections it has (ELF's null section aside).
    fn section_count(&self) -> usize;

    /// Its sections, in their table's order.
    fn sections(&self) -> impl Iterator<Item = ObjectSection<'data>>;

    /// The section numbered `index`, if there is one.
    fn section(&self, index: SectionIndex) -> Option<ObjectSection<'data>> {
        self.sections().find(|s| s.index == index)
    }

    /// Its symbols, in their table's order (COFF's auxiliary records and
    /// ELF's null symbol aside).
    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'data>>;

    /// The relocations of the section numbered `section`, in their table's
    /// order (none if there is no such section).
    fn relocations(&self, section: SectionIndex) -> Vec<ObjectRelocation>;

    /// Its COMDAT groups, in their leaders' order.
    fn groups(&self) -> Vec<Group<'data>>;
}
