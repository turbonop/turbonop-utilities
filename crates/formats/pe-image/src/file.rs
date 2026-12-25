//! Images read in place: [`ImageFile`].

use turbonop_coff::raw::{FileHeader, SectionHeader};
use turbonop_coff::{
    Coff, Machine, NEW_HEADER_OFFSET_FIELD, PE_SIGNATURE, SymbolTable, file_characteristics,
};
use turbonop_core::{Error, ErrorKind, Result, Rva, Va, bytes_at, cstr_at, read_at, read_slice_at};
use turbonop_mz::{MzFile, NewHeaderKind};

use crate::raw::{
    CHECKSUM_OFFSET, DataDirectory, DebugDirectory, OptionalHeader32, OptionalHeader64,
};
use crate::{debug_type, directory, magic};

/// The optional header of an image, in either of its two widths.
#[derive(Clone, Copy, Debug)]
pub enum OptionalHeader<'data> {
    Pe32(&'data OptionalHeader32),
    Pe64(&'data OptionalHeader64),
}

macro_rules! common_fields {
    ($($name:ident: $ty:ty),* $(,)?) => {$(
        #[inline]
        pub fn $name(&self) -> $ty {
            match self {
                OptionalHeader::Pe32(h) => h.$name.into(),
                OptionalHeader::Pe64(h) => h.$name.into(),
            }
        }
    )*};
}

impl OptionalHeader<'_> {
    /// Whether it is PE32+ (`IMAGE_OPTIONAL_HEADER64`).
    #[inline]
    pub fn is_64(&self) -> bool {
        matches!(self, OptionalHeader::Pe64(_))
    }

    common_fields! {
        magic: u16,
        major_linker_version: u8,
        minor_linker_version: u8,
        size_of_code: u32,
        size_of_initialized_data: u32,
        size_of_uninitialized_data: u32,
        address_of_entry_point: u32,
        base_of_code: u32,
        section_alignment: u32,
        file_alignment: u32,
        major_operating_system_version: u16,
        minor_operating_system_version: u16,
        major_image_version: u16,
        minor_image_version: u16,
        major_subsystem_version: u16,
        minor_subsystem_version: u16,
        win32_version_value: u32,
        size_of_image: u32,
        size_of_headers: u32,
        check_sum: u32,
        subsystem: u16,
        dll_characteristics: u16,
        loader_flags: u32,
        number_of_rva_and_sizes: u32,
    }

    /// `BaseOfData`, which only PE32 has.
    #[inline]
    pub fn base_of_data(&self) -> Option<u32> {
        match self {
            OptionalHeader::Pe32(h) => Some(h.base_of_data.get()),
            OptionalHeader::Pe64(_) => None,
        }
    }

    /// `ImageBase`: where the image prefers to load.
    #[inline]
    pub fn image_base(&self) -> Va {
        Va(match self {
            OptionalHeader::Pe32(h) => u64::from(h.image_base.get()),
            OptionalHeader::Pe64(h) => h.image_base.get(),
        })
    }

    /// `SizeOfStackReserve`, in either width.
    #[inline]
    pub fn size_of_stack_reserve(&self) -> u64 {
        match self {
            OptionalHeader::Pe32(h) => h.size_of_stack_reserve.get().into(),
            OptionalHeader::Pe64(h) => h.size_of_stack_reserve.get(),
        }
    }

    /// `SizeOfStackCommit`, in either width.
    #[inline]
    pub fn size_of_stack_commit(&self) -> u64 {
        match self {
            OptionalHeader::Pe32(h) => h.size_of_stack_commit.get().into(),
            OptionalHeader::Pe64(h) => h.size_of_stack_commit.get(),
        }
    }

    /// `SizeOfHeapReserve`, in either width.
    #[inline]
    pub fn size_of_heap_reserve(&self) -> u64 {
        match self {
            OptionalHeader::Pe32(h) => h.size_of_heap_reserve.get().into(),
            OptionalHeader::Pe64(h) => h.size_of_heap_reserve.get(),
        }
    }

    /// `SizeOfHeapCommit`, in either width.
    #[inline]
    pub fn size_of_heap_commit(&self) -> u64 {
        match self {
            OptionalHeader::Pe32(h) => h.size_of_heap_commit.get().into(),
            OptionalHeader::Pe64(h) => h.size_of_heap_commit.get(),
        }
    }

    /// The size of the fixed part, before the data directories.
    #[inline]
    fn fixed_size(&self) -> u64 {
        match self {
            OptionalHeader::Pe32(_) => size_of::<OptionalHeader32>() as u64,
            OptionalHeader::Pe64(_) => size_of::<OptionalHeader64>() as u64,
        }
    }
}

/// What a file isn't ([`turbonop_core::Error::what`]) whose MS-DOS header
/// leads to no PE one: an older executable, or a damaged image.
pub const PE_IMAGE: &str = "PE signature";

/// A PE image (`.exe`, `.dll`, `.sys`, `.efi`, ...), read in place:
/// parsing it reads only the MZ stub, the headers, and the section table;
/// everything else is located on demand.
#[derive(Clone, Copy, Debug)]
pub struct ImageFile<'data> {
    coff: Coff<'data>,
    mz: MzFile<'data>,
    file_header_offset: u64,
    optional: OptionalHeader<'data>,
    directories: &'data [DataDirectory],
}

impl<'data> ImageFile<'data> {
    /// Reads a PE image: an MZ stub whose new header is `PE\0\0`, the file
    /// header, the optional header (PE32 or PE32+), and the section table.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        let mz = MzFile::parse(data)?;
        let new_header = mz
            .new_header()
            .filter(|h| h.kind == NewHeaderKind::Pe)
            .ok_or(Error::new(
                ErrorKind::BadMagic,
                NEW_HEADER_OFFSET_FIELD as u64,
                PE_IMAGE,
            ))?;
        let file_header_offset = new_header.offset + PE_SIGNATURE.len() as u64;
        let file_header: &FileHeader = read_at(data, file_header_offset)?;
        let optional_offset = file_header_offset + size_of::<FileHeader>() as u64;
        let optional_size = u64::from(file_header.size_of_optional_header.get());

        let magic: u16 = read_at::<turbonop_core::U16Le>(data, optional_offset)?.get();
        let optional = match magic {
            magic::PE32 => OptionalHeader::Pe32(read_at(data, optional_offset)?),
            magic::PE32_PLUS => OptionalHeader::Pe64(read_at(data, optional_offset)?),
            _ => {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    optional_offset,
                    "optional header magic",
                ));
            }
        };

        // The directory count is bounded both by the header's own count and
        // by the declared size of the optional header.
        let room =
            optional_size.saturating_sub(optional.fixed_size()) / size_of::<DataDirectory>() as u64;
        let count = u64::from(optional.number_of_rva_and_sizes()).min(room);
        let directories = read_slice_at(data, optional_offset + optional.fixed_size(), count)?;

        let coff = Coff::new(
            data,
            *file_header,
            optional_offset + optional_size,
            u64::from(file_header.number_of_sections.get()),
            false,
        )?;
        Ok(Self {
            coff,
            mz,
            file_header_offset,
            optional,
            directories,
        })
    }

    /// What it shares with objects: its headers, sections, and symbols.
    #[inline]
    pub fn coff(&self) -> &Coff<'data> {
        &self.coff
    }

    /// The file's bytes.
    #[inline]
    pub fn data(&self) -> &'data [u8] {
        self.coff.data()
    }

    /// The MZ stub.
    #[inline]
    pub fn mz(&self) -> &MzFile<'data> {
        &self.mz
    }

    /// Where the file header is: after the `PE\0\0` signature.
    #[inline]
    pub fn file_header_offset(&self) -> u64 {
        self.file_header_offset
    }

    /// The COFF file header.
    #[inline]
    pub fn file_header(&self) -> &FileHeader {
        self.coff.file_header()
    }

    /// The machine it is for.
    #[inline]
    pub fn machine(&self) -> Machine {
        self.coff.machine()
    }

    /// Whether it is a DLL (`IMAGE_FILE_DLL`).
    #[inline]
    pub fn is_dll(&self) -> bool {
        self.file_header().characteristics.get() & file_characteristics::DLL != 0
    }

    /// The file offsets of the optional header's checksum and of data
    /// directory `index`'s entry (the entry's only if the header has room
    /// for it): what an Authenticode hash leaves out, with the
    /// certificates themselves.
    pub fn checksum_and_directory_offsets(&self, index: usize) -> (u64, Option<u64>) {
        let at = self.file_header_offset + size_of::<FileHeader>() as u64;
        let entry = (index < self.directories.len())
            .then(|| at + self.optional.fixed_size() + (index * size_of::<DataDirectory>()) as u64);
        (at + CHECKSUM_OFFSET as u64, entry)
    }

    /// The optional header.
    #[inline]
    pub fn optional_header(&self) -> &OptionalHeader<'data> {
        &self.optional
    }

    /// The data directories (as many as the optional header has room for).
    #[inline]
    pub fn data_directories(&self) -> &'data [DataDirectory] {
        self.directories
    }

    /// A data directory, if present and non-empty.
    pub fn data_directory(&self, index: usize) -> Option<&'data DataDirectory> {
        self.directories
            .get(index)
            .filter(|d| d.virtual_address.get() != 0 || d.size.get() != 0)
    }

    /// The section table.
    #[inline]
    pub fn sections(&self) -> &'data [SectionHeader] {
        self.coff.sections()
    }

    /// A section's name (see [`Coff::section_name`]).
    #[inline]
    pub fn section_name(&self, section: &'data SectionHeader) -> &'data [u8] {
        self.coff.section_name(section)
    }

    /// The section named `name` (see [`Coff::section_by_name`]).
    #[inline]
    pub fn section_by_name(&self, name: &[u8]) -> Option<&'data SectionHeader> {
        self.coff.section_by_name(name)
    }

    /// A section's raw data (see [`Coff::section_data`]).
    #[inline]
    pub fn section_data(&self, section: &SectionHeader) -> &'data [u8] {
        self.coff.section_data(section)
    }

    /// The COFF symbol table, if the image has one (rarely: MinGW's).
    #[inline]
    pub fn symbols(&self) -> Result<Option<SymbolTable<'data>>> {
        self.coff.symbols()
    }

    /// Each section's address, by its index: its RVA.
    pub fn section_addresses(&self) -> alloc::vec::Vec<u64> {
        self.sections()
            .iter()
            .map(|h| u64::from(h.virtual_address.get()))
            .collect()
    }

    /// The file offset that holds the byte at `rva`, if any. Bytes in a
    /// section's virtual extent beyond its raw data (zero-fill) have none.
    pub fn rva_to_offset(&self, rva: Rva) -> Option<u64> {
        let rva = rva.get();
        for section in self.sections() {
            let start = section.virtual_address.get();
            let raw_size = section.size_of_raw_data.get();
            let extent = match section.virtual_size.get() {
                0 => raw_size,
                size => size,
            };
            let delta = rva.wrapping_sub(start);
            if rva >= start && delta < extent {
                return (delta < raw_size)
                    .then(|| u64::from(section.pointer_to_raw_data.get()) + u64::from(delta));
            }
        }
        // The headers are mapped at RVA 0.
        (rva < self.optional.size_of_headers()).then_some(u64::from(rva))
    }

    /// `size` bytes of file data starting at `rva`. The range must lie within
    /// the raw data of one section (or the headers).
    pub fn bytes_at_rva(&self, rva: Rva, size: u32) -> Result<&'data [u8]> {
        let offset = self.rva_to_offset(rva).ok_or(Error::new(
            ErrorKind::Malformed,
            u64::from(rva.get()),
            "RVA not in file",
        ))?;
        let end = rva.checked_add(size.saturating_sub(1));
        if size > 1 && end.and_then(|e| self.rva_to_offset(e)) != Some(offset + u64::from(size) - 1)
        {
            return Err(Error::new(ErrorKind::Truncated, offset, "RVA range"));
        }
        bytes_at(self.data(), offset, u64::from(size))
    }

    /// The little-endian 32-bit value at `rva`, if the file holds its four
    /// bytes (as [`bytes_at_rva`](Self::bytes_at_rva) finds them).
    pub fn u32_at_rva(&self, rva: Rva) -> Option<u32> {
        turbonop_core::u32_le_at(self.bytes_at_rva(rva, 4).ok()?, 0)
    }

    /// The NUL-terminated string at `rva` (without its NUL), if the file
    /// holds its first byte and its end.
    pub(crate) fn cstr_at_rva(&self, rva: Rva) -> Option<&'data [u8]> {
        cstr_at(self.data(), self.rva_to_offset(rva)?).ok()
    }

    /// The RVA of `va`, if it is at or above the image base.
    pub fn va_to_rva(&self, va: Va) -> Option<Rva> {
        let base = self.optional.image_base().get();
        let rva = va.get().checked_sub(base)?;
        u32::try_from(rva).ok().map(Rva)
    }

    /// `size` bytes of file data starting at `va`.
    pub fn bytes_at_va(&self, va: Va, size: u32) -> Result<&'data [u8]> {
        let rva = self.va_to_rva(va).ok_or(Error::new(
            ErrorKind::Malformed,
            va.get(),
            "VA not in image",
        ))?;
        self.bytes_at_rva(rva, size)
    }

    /// The debug directory entries.
    pub fn debug_directories(&self) -> Result<&'data [DebugDirectory]> {
        let Some(dir) = self.data_directory(directory::DEBUG) else {
            return Ok(&[]);
        };
        let count = u64::from(dir.size.get()) / size_of::<DebugDirectory>() as u64;
        let offset = self
            .rva_to_offset(Rva(dir.virtual_address.get()))
            .ok_or(Error::new(ErrorKind::Malformed, 0, "debug directory RVA"))?;
        read_slice_at(self.data(), offset, count)
    }

    /// Whether the image was linked reproducibly (`/Brepro`), in which case
    /// its timestamps are content hashes rather than times.
    pub fn is_reproducible(&self) -> bool {
        self.debug_directories()
            .is_ok_and(|dirs| dirs.iter().any(|d| d.kind.get() == debug_type::REPRO))
    }
}
