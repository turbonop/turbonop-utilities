//! Objects read in place: [`ObjectFile`].

use alloc::vec::Vec;

use turbonop_core::{Endian, Error, ErrorKind, Result};
use turbonop_macho::{
    FileType, Header, LoadCommand, LoadCommandType, MachO, Nlist, Relocation, Section, Segment,
};

/// A relocatable Mach-O object (`MH_OBJECT`; or with
/// [`ObjectFile::parse_any`], any Mach-O file read as one), read in place: parsing reads
/// its header, load commands, segment, and sections; symbols and
/// relocations are read on demand. (The editable model is
/// [`Object`](crate::Object).) An object's sections have their addresses
/// already: their offsets in its one segment.
#[derive(Clone, Debug)]
pub struct ObjectFile<'data> {
    macho: MachO<'data>,
}

impl<'data> ObjectFile<'data> {
    /// Reads a relocatable object. Images (executables, dylibs, bundles,
    /// dSYMs, core files, ...) are refused: they are
    /// `turbonop-macho-image`'s `ImageFile`s.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Self::new(MachO::parse(data)?)
    }

    /// The object `macho` is, if it is a relocatable object.
    pub fn new(macho: MachO<'data>) -> Result<Self> {
        if macho.header().filetype != FileType::OBJECT {
            return Err(Error::new(
                ErrorKind::Unsupported,
                12,
                "a Mach-O image, not a relocatable object",
            ));
        }
        Ok(Self { macho })
    }

    /// Reads any (thin) Mach-O file as an object: its sections and symbols
    /// as an object's, whatever its type (an executable, a dylib, a
    /// bundle), as LLVM's `MachOObjectFile` reads every one; for tools that
    /// take every file alike, as archivers index any Mach-O member.
    pub fn parse_any(data: &'data [u8]) -> Result<Self> {
        Ok(Self {
            macho: MachO::parse(data)?,
        })
    }

    /// What it shares with every Mach-O file: its header, load commands,
    /// segment and sections, symbols, and relocations.
    #[inline]
    pub fn macho(&self) -> &MachO<'data> {
        &self.macho
    }

    /// The file's bytes.
    #[inline]
    pub fn data(&self) -> &'data [u8] {
        self.macho.data()
    }

    /// The header (see [`MachO::header`]).
    #[inline]
    pub fn header(&self) -> &Header {
        self.macho.header()
    }

    #[inline]
    pub fn endian(&self) -> Endian {
        self.macho.endian()
    }

    /// The load commands (see [`MachO::load_commands`]).
    #[inline]
    pub fn load_commands(&self) -> &[LoadCommand<'data>] {
        self.macho.load_commands()
    }

    /// The first load command of type `cmd`.
    #[inline]
    pub fn command(&self, cmd: LoadCommandType) -> Option<&LoadCommand<'data>> {
        self.macho.command(cmd)
    }

    /// The segment (an object has one) and its sections.
    #[inline]
    pub fn segments(&self) -> &[Segment<'data>] {
        self.macho.segments()
    }

    /// Every section (see [`MachO::sections`]).
    #[inline]
    pub fn sections(&self) -> &[Section<'data>] {
        self.macho.sections()
    }

    /// A section by its segment's name and its own (see
    /// [`MachO::section_by_name`]).
    #[inline]
    pub fn section_by_name(&self, segment: &[u8], section: &[u8]) -> Option<&Section<'data>> {
        self.macho.section_by_name(segment, section)
    }

    /// A section's bytes (see [`MachO::section_data`]).
    #[inline]
    pub fn section_data(&self, section: &Section<'_>) -> &'data [u8] {
        self.macho.section_data(section)
    }

    /// The symbol table's entries (see [`MachO::symbols`]).
    #[inline]
    pub fn symbols(&self) -> Vec<Nlist<'data>> {
        self.macho.symbols()
    }

    /// A section's relocation entries (see [`MachO::relocations`]).
    #[inline]
    pub fn relocations(&self, section: &Section<'_>) -> Vec<Relocation> {
        self.macho.relocations(section)
    }
}
