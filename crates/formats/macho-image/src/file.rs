//! Images read in place: [`ImageFile`].

use alloc::vec::Vec;

use turbonop_core::{Endian, Error, ErrorKind, Result};
use turbonop_macho::{
    FileType, Header, LoadCommand, LoadCommandType, MachO, Nlist, Section, Segment,
};

/// A Mach-O image (any thin Mach-O file but a relocatable object), read in
/// place: parsing reads its header, load commands, segments, and sections;
/// the tables they locate are read on demand.
#[derive(Clone, Debug)]
pub struct ImageFile<'data> {
    pub(crate) macho: MachO<'data>,
}

impl<'data> ImageFile<'data> {
    /// Reads a thin Mach-O image. Relocatable objects (`MH_OBJECT`) are
    /// refused: they are `turbonop-macho-object`'s `ObjectFile`s.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Self::new(MachO::parse(data)?)
    }

    /// The image `macho` is, unless it is a relocatable object.
    pub fn new(macho: MachO<'data>) -> Result<Self> {
        if macho.header().filetype == FileType::OBJECT {
            return Err(Error::new(
                ErrorKind::Unsupported,
                12,
                "a relocatable Mach-O object, not an image",
            ));
        }
        Ok(Self { macho })
    }

    /// What it shares with every Mach-O file: its header, load commands,
    /// segments and sections, and symbols.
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

    /// The segments and their sections (see [`MachO::segments`]).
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

    /// A `linkedit_data_command`'s (offset, size) (see
    /// [`MachO::linkedit_data`]).
    #[inline]
    pub fn linkedit_data(&self, lc: &LoadCommand<'_>) -> Option<(u32, u32)> {
        self.macho.linkedit_data(lc)
    }

    /// The preferred address of the image's start (the segment that maps
    /// the file's first bytes, its `__TEXT`), which offsets in fixups and
    /// unwind tables are relative to; 0 if none does.
    pub fn base_address(&self) -> u64 {
        base_address(self.segments())
    }

    /// The file offset of the preferred address `vmaddr`, if a segment
    /// maps it from the file.
    pub fn address_to_offset(&self, vmaddr: u64) -> Option<u64> {
        address_to_offset(self.segments(), vmaddr)
    }

    /// The `len` bytes the file holds at the preferred address `vmaddr`,
    /// if one segment maps them all.
    pub fn bytes_at_address(&self, vmaddr: u64, len: u64) -> Option<&'data [u8]> {
        let s = self
            .segments()
            .iter()
            .find(|s| vmaddr >= s.vmaddr && vmaddr - s.vmaddr < s.filesize)?;
        if len > s.filesize - (vmaddr - s.vmaddr) {
            return None;
        }
        let start = usize::try_from(s.fileoff.checked_add(vmaddr - s.vmaddr)?).ok()?;
        self.data()
            .get(start..start.checked_add(usize::try_from(len).ok()?)?)
    }
}

/// The preferred address of the segment that maps the file's start.
pub(crate) fn base_address(segments: &[Segment<'_>]) -> u64 {
    segments
        .iter()
        .find(|s| s.fileoff == 0 && s.filesize > 0)
        .map_or(0, |s| s.vmaddr)
}

/// The file offset of the preferred address `addr`.
pub(crate) fn address_to_offset(segments: &[Segment<'_>], addr: u64) -> Option<u64> {
    let s = segments
        .iter()
        .find(|s| addr >= s.vmaddr && addr - s.vmaddr < s.filesize)?;
    s.fileoff.checked_add(addr - s.vmaddr)
}
