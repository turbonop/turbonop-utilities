//! An image as values that write back: [`Image`].
//!
//! Where [`ImageFile`] reads an image in place, [`Image`] holds it as
//! values to edit: the headers as numbers, each section's header and
//! bytes, and whatever else the file holds as [`Filler`]. It is the
//! format model, layer 1, of docs/raising-images.md.
//!
//! - [`Image::parse`] then [`Image::write`] gives the same bytes, for any
//!   image [`ImageFile`] reads: every byte of the file is a header's, a
//!   section's, or a filler's.
//! - [`Image::lay_out`] places the sections afresh, one after another, by
//!   the file and section alignments, and sets the headers' sizes. On an
//!   image link.exe or lld-link wrote, nothing changes.
//! - [`checksum`] is the optional header's `CheckSum` of a written file.
//!
//! What an image's bytes mean (its directories' tables, its code) is the
//! caller's: this keeps them as they are, wherever they go.

use alloc::borrow::Cow;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use turbonop_coff::raw::{FileHeader, SectionHeader};
use turbonop_core::{Error, ErrorKind, Result, U16Le, U32Le, U64Le, as_bytes};

use crate::raw::{DataDirectory, OptionalHeader32, OptionalHeader64};
use crate::{ImageFile, magic};

/// The `PE\0\0` signature, before the file header.
const SIGNATURE: [u8; 4] = *b"PE\0\0";

/// Where the DOS header says the signature is (`e_lfanew`).
const NEW_HEADER_FIELD: usize = 0x3C;

/// The most `FileAlignment` may be.
const MAX_FILE_ALIGNMENT: u32 = 0x1_0000;

/// Where the optional header's `CheckSum` is, from its start (in both
/// widths).
const CHECKSUM_FIELD: usize = 64;

/// An image's file and optional headers, as numbers. The section count
/// and the data directories are the [`Image`]'s.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Headers {
    // The file header.
    pub machine: u16,
    pub time_date_stamp: u32,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    /// The optional header's size, as the file header says: its fixed part
    /// and its directories, or more (a filler holds the rest).
    pub size_of_optional_header: u16,
    pub characteristics: u16,

    // The optional header.
    /// [`magic::PE32`] or [`magic::PE32_PLUS`]: which width it is written in.
    pub magic: u16,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub size_of_code: u32,
    pub size_of_initialized_data: u32,
    pub size_of_uninitialized_data: u32,
    pub address_of_entry_point: u32,
    pub base_of_code: u32,
    /// `BaseOfData`: PE32's only; 0, and not written, in PE32+.
    pub base_of_data: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub major_operating_system_version: u16,
    pub minor_operating_system_version: u16,
    pub major_image_version: u16,
    pub minor_image_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub win32_version_value: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub check_sum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub size_of_stack_reserve: u64,
    pub size_of_stack_commit: u64,
    pub size_of_heap_reserve: u64,
    pub size_of_heap_commit: u64,
    pub loader_flags: u32,
    /// The directory count the header says; the directories written are
    /// [`Image::directories`] (fewer, when the header has no room for
    /// them all).
    pub number_of_rva_and_sizes: u32,
}

impl Headers {
    /// Whether it is PE32+.
    #[inline]
    pub fn is_64(&self) -> bool {
        self.magic == magic::PE32_PLUS
    }

    /// The optional header's fixed part's size, before the directories.
    #[inline]
    pub fn fixed_optional_size(&self) -> usize {
        if self.is_64() {
            size_of::<OptionalHeader64>()
        } else {
            size_of::<OptionalHeader32>()
        }
    }
}

/// A data directory: where a table is, and its size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Directory {
    /// Its RVA (the certificate table's is a file offset).
    pub address: u32,
    pub size: u32,
}

/// A section: its header's values, and its bytes in the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section<'data> {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub pointer_to_relocations: u32,
    pub pointer_to_linenumbers: u32,
    pub number_of_relocations: u16,
    pub number_of_linenumbers: u16,
    pub characteristics: u32,
    /// What the file holds from `pointer_to_raw_data`: `size_of_raw_data`
    /// bytes, or fewer where the file ends sooner. Written where
    /// `pointer_to_raw_data` says.
    pub data: Cow<'data, [u8]>,
}

impl Section<'_> {
    /// How far it extends in memory: `VirtualSize`, or its raw size when
    /// that is 0 (as the loader reads it).
    #[inline]
    pub fn extent(&self) -> u32 {
        match self.virtual_size {
            0 => self.size_of_raw_data,
            size => size,
        }
    }
}

/// Bytes of the file that no header or section holds: padding between
/// sections, what lies between the section table and the first section,
/// an optional header's room past its directories, a COFF symbol table,
/// certificates, an overlay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filler<'data> {
    pub offset: usize,
    pub bytes: Cow<'data, [u8]>,
}

impl Filler<'_> {
    #[inline]
    fn range(&self) -> Range<usize> {
        self.offset..self.offset + self.bytes.len()
    }
}

/// A PE image as values that write back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image<'data> {
    /// What comes before the `PE\0\0` signature: the DOS header, its stub,
    /// and the Rich header. Its length is where the signature goes
    /// (`e_lfanew`, which writing sets).
    pub dos: Cow<'data, [u8]>,
    pub headers: Headers,
    pub directories: Vec<Directory>,
    pub sections: Vec<Section<'data>>,
    /// The rest of the file, sorted by offset, none overlapping.
    pub filler: Vec<Filler<'data>>,
}

/// `value`, rounded up to a multiple of `alignment` (any alignment; 0 and 1
/// leave it as it is).
#[inline]
fn align_up(value: u64, alignment: u32) -> u64 {
    match u64::from(alignment) {
        0 | 1 => value,
        a => value.div_ceil(a) * a,
    }
}

impl<'data> Image<'data> {
    /// Reads an image as values, borrowing its bytes.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        let file = ImageFile::parse(data)?;
        let signature = usize::try_from(file.file_header_offset()).unwrap_or(usize::MAX) - 4;
        let dos = &data[..signature];
        let h = file.file_header();
        let o = file.optional_header();
        let headers = Headers {
            machine: h.machine.get(),
            time_date_stamp: h.time_date_stamp.get(),
            pointer_to_symbol_table: h.pointer_to_symbol_table.get(),
            number_of_symbols: h.number_of_symbols.get(),
            size_of_optional_header: h.size_of_optional_header.get(),
            characteristics: h.characteristics.get(),
            magic: o.magic(),
            major_linker_version: o.major_linker_version(),
            minor_linker_version: o.minor_linker_version(),
            size_of_code: o.size_of_code(),
            size_of_initialized_data: o.size_of_initialized_data(),
            size_of_uninitialized_data: o.size_of_uninitialized_data(),
            address_of_entry_point: o.address_of_entry_point(),
            base_of_code: o.base_of_code(),
            base_of_data: o.base_of_data().unwrap_or(0),
            image_base: o.image_base().get(),
            section_alignment: o.section_alignment(),
            file_alignment: o.file_alignment(),
            major_operating_system_version: o.major_operating_system_version(),
            minor_operating_system_version: o.minor_operating_system_version(),
            major_image_version: o.major_image_version(),
            minor_image_version: o.minor_image_version(),
            major_subsystem_version: o.major_subsystem_version(),
            minor_subsystem_version: o.minor_subsystem_version(),
            win32_version_value: o.win32_version_value(),
            size_of_image: o.size_of_image(),
            size_of_headers: o.size_of_headers(),
            check_sum: o.check_sum(),
            subsystem: o.subsystem(),
            dll_characteristics: o.dll_characteristics(),
            size_of_stack_reserve: o.size_of_stack_reserve(),
            size_of_stack_commit: o.size_of_stack_commit(),
            size_of_heap_reserve: o.size_of_heap_reserve(),
            size_of_heap_commit: o.size_of_heap_commit(),
            loader_flags: o.loader_flags(),
            number_of_rva_and_sizes: o.number_of_rva_and_sizes(),
        };
        let directories: Vec<Directory> = file
            .data_directories()
            .iter()
            .map(|d| Directory {
                address: d.virtual_address.get(),
                size: d.size.get(),
            })
            .collect();
        let length = data.len();
        let sections: Vec<Section<'data>> = file
            .sections()
            .iter()
            .map(|s| {
                let start = (s.pointer_to_raw_data.get() as usize).min(length);
                let end = start
                    .saturating_add(s.size_of_raw_data.get() as usize)
                    .min(length);
                Section {
                    name: s.name,
                    virtual_size: s.virtual_size.get(),
                    virtual_address: s.virtual_address.get(),
                    size_of_raw_data: s.size_of_raw_data.get(),
                    pointer_to_raw_data: s.pointer_to_raw_data.get(),
                    pointer_to_relocations: s.pointer_to_relocations.get(),
                    pointer_to_linenumbers: s.pointer_to_linenumbers.get(),
                    number_of_relocations: s.number_of_relocations.get(),
                    number_of_linenumbers: s.number_of_linenumbers.get(),
                    characteristics: s.characteristics.get(),
                    data: Cow::Borrowed(&data[start..end]),
                }
            })
            .collect();

        let mut image = Self {
            dos: Cow::Borrowed(dos),
            headers,
            directories,
            sections,
            filler: Vec::new(),
        };
        // The filler: every byte nothing above holds.
        let mut held = image.held();
        held.sort_unstable_by_key(|r| (r.start, r.end));
        let mut at = 0;
        held.push(length..length);
        for range in held {
            if range.start > at {
                image.filler.push(Filler {
                    offset: at,
                    bytes: Cow::Borrowed(&data[at..range.start]),
                });
            }
            at = at.max(range.end);
        }
        Ok(image)
    }

    /// Where the file header is: after the signature.
    #[inline]
    fn file_header_offset(&self) -> usize {
        self.dos.len() + SIGNATURE.len()
    }

    /// Where the optional header is.
    #[inline]
    pub fn optional_header_offset(&self) -> usize {
        self.file_header_offset() + size_of::<FileHeader>()
    }

    /// Where the optional header's `CheckSum` is: what [`checksum`] skips.
    #[inline]
    pub fn checksum_offset(&self) -> usize {
        self.optional_header_offset() + CHECKSUM_FIELD
    }

    /// Where the section table is: after the optional header, as long as
    /// the file header says it is.
    #[inline]
    pub fn section_table_offset(&self) -> usize {
        self.optional_header_offset() + usize::from(self.headers.size_of_optional_header)
    }

    /// Where the section table ends: the headers' end, before alignment.
    #[inline]
    pub fn headers_end(&self) -> usize {
        self.section_table_offset() + self.sections.len() * size_of::<SectionHeader>()
    }

    /// The ranges of the file the headers and sections hold (overlapping,
    /// where the file has them overlap).
    fn held(&self) -> Vec<Range<usize>> {
        let optional = self.optional_header_offset();
        let directories = self.headers.fixed_optional_size()
            + self.directories.len() * size_of::<DataDirectory>();
        let mut held = vec![
            0..self.dos.len(),
            self.dos.len()..self.optional_header_offset(),
            optional..optional + directories,
            self.section_table_offset()..self.headers_end(),
        ];
        // (A section with no bytes in the file holds none, wherever its
        // header says they are.)
        held.extend(
            self.sections
                .iter()
                .filter(|s| !s.data.is_empty())
                .map(|s| {
                    let start = s.pointer_to_raw_data as usize;
                    start..start + s.data.len()
                }),
        );
        held
    }

    /// The file's bytes. Fails only when a value doesn't fit its field
    /// (PE32's 32-bit image base and sizes; more than 65,535 sections).
    pub fn write(&self) -> Result<Vec<u8>> {
        let h = &self.headers;
        let too_big = |what| Error::new(ErrorKind::Unsupported, 0, what);
        let length = self
            .held()
            .iter()
            .map(|r| r.end)
            .chain(self.filler.iter().map(|f| f.range().end))
            .max()
            .unwrap_or(0);
        let mut out = vec![0u8; length];
        let mut put = |at: usize, bytes: &[u8]| {
            out[at..at + bytes.len()].copy_from_slice(bytes);
        };

        for f in &self.filler {
            put(f.offset, &f.bytes);
        }
        for s in self.sections.iter().filter(|s| !s.data.is_empty()) {
            put(s.pointer_to_raw_data as usize, &s.data);
        }

        put(0, &self.dos);
        // `e_lfanew`, where there is a DOS header to hold it apart from
        // the new one.
        if self.dos.len() >= NEW_HEADER_FIELD + 4 {
            let at = u32::try_from(self.dos.len()).map_err(|_| too_big("DOS stub"))?;
            put(NEW_HEADER_FIELD, &at.to_le_bytes());
        }
        put(self.dos.len(), &SIGNATURE);

        let file_header = FileHeader {
            machine: U16Le::new(h.machine),
            number_of_sections: U16Le::new(
                u16::try_from(self.sections.len()).map_err(|_| too_big("section count"))?,
            ),
            time_date_stamp: U32Le::new(h.time_date_stamp),
            pointer_to_symbol_table: U32Le::new(h.pointer_to_symbol_table),
            number_of_symbols: U32Le::new(h.number_of_symbols),
            size_of_optional_header: U16Le::new(h.size_of_optional_header),
            characteristics: U16Le::new(h.characteristics),
        };
        put(self.file_header_offset(), as_bytes(&file_header));

        let optional = self.optional_header_offset();
        if h.is_64() {
            let header = OptionalHeader64 {
                magic: U16Le::new(h.magic),
                major_linker_version: h.major_linker_version,
                minor_linker_version: h.minor_linker_version,
                size_of_code: U32Le::new(h.size_of_code),
                size_of_initialized_data: U32Le::new(h.size_of_initialized_data),
                size_of_uninitialized_data: U32Le::new(h.size_of_uninitialized_data),
                address_of_entry_point: U32Le::new(h.address_of_entry_point),
                base_of_code: U32Le::new(h.base_of_code),
                image_base: U64Le::new(h.image_base),
                section_alignment: U32Le::new(h.section_alignment),
                file_alignment: U32Le::new(h.file_alignment),
                major_operating_system_version: U16Le::new(h.major_operating_system_version),
                minor_operating_system_version: U16Le::new(h.minor_operating_system_version),
                major_image_version: U16Le::new(h.major_image_version),
                minor_image_version: U16Le::new(h.minor_image_version),
                major_subsystem_version: U16Le::new(h.major_subsystem_version),
                minor_subsystem_version: U16Le::new(h.minor_subsystem_version),
                win32_version_value: U32Le::new(h.win32_version_value),
                size_of_image: U32Le::new(h.size_of_image),
                size_of_headers: U32Le::new(h.size_of_headers),
                check_sum: U32Le::new(h.check_sum),
                subsystem: U16Le::new(h.subsystem),
                dll_characteristics: U16Le::new(h.dll_characteristics),
                size_of_stack_reserve: U64Le::new(h.size_of_stack_reserve),
                size_of_stack_commit: U64Le::new(h.size_of_stack_commit),
                size_of_heap_reserve: U64Le::new(h.size_of_heap_reserve),
                size_of_heap_commit: U64Le::new(h.size_of_heap_commit),
                loader_flags: U32Le::new(h.loader_flags),
                number_of_rva_and_sizes: U32Le::new(h.number_of_rva_and_sizes),
            };
            put(optional, as_bytes(&header));
        } else {
            let narrow = |value: u64, what| u32::try_from(value).map_err(|_| too_big(what));
            let header = OptionalHeader32 {
                magic: U16Le::new(h.magic),
                major_linker_version: h.major_linker_version,
                minor_linker_version: h.minor_linker_version,
                size_of_code: U32Le::new(h.size_of_code),
                size_of_initialized_data: U32Le::new(h.size_of_initialized_data),
                size_of_uninitialized_data: U32Le::new(h.size_of_uninitialized_data),
                address_of_entry_point: U32Le::new(h.address_of_entry_point),
                base_of_code: U32Le::new(h.base_of_code),
                base_of_data: U32Le::new(h.base_of_data),
                image_base: U32Le::new(narrow(h.image_base, "PE32 image base")?),
                section_alignment: U32Le::new(h.section_alignment),
                file_alignment: U32Le::new(h.file_alignment),
                major_operating_system_version: U16Le::new(h.major_operating_system_version),
                minor_operating_system_version: U16Le::new(h.minor_operating_system_version),
                major_image_version: U16Le::new(h.major_image_version),
                minor_image_version: U16Le::new(h.minor_image_version),
                major_subsystem_version: U16Le::new(h.major_subsystem_version),
                minor_subsystem_version: U16Le::new(h.minor_subsystem_version),
                win32_version_value: U32Le::new(h.win32_version_value),
                size_of_image: U32Le::new(h.size_of_image),
                size_of_headers: U32Le::new(h.size_of_headers),
                check_sum: U32Le::new(h.check_sum),
                subsystem: U16Le::new(h.subsystem),
                dll_characteristics: U16Le::new(h.dll_characteristics),
                size_of_stack_reserve: U32Le::new(narrow(h.size_of_stack_reserve, "PE32 stack")?),
                size_of_stack_commit: U32Le::new(narrow(h.size_of_stack_commit, "PE32 stack")?),
                size_of_heap_reserve: U32Le::new(narrow(h.size_of_heap_reserve, "PE32 heap")?),
                size_of_heap_commit: U32Le::new(narrow(h.size_of_heap_commit, "PE32 heap")?),
                loader_flags: U32Le::new(h.loader_flags),
                number_of_rva_and_sizes: U32Le::new(h.number_of_rva_and_sizes),
            };
            put(optional, as_bytes(&header));
        }
        let mut at = optional + h.fixed_optional_size();
        for d in &self.directories {
            let entry = DataDirectory {
                virtual_address: U32Le::new(d.address),
                size: U32Le::new(d.size),
            };
            put(at, as_bytes(&entry));
            at += size_of::<DataDirectory>();
        }

        let mut at = self.section_table_offset();
        for s in &self.sections {
            let header = SectionHeader {
                name: s.name,
                virtual_size: U32Le::new(s.virtual_size),
                virtual_address: U32Le::new(s.virtual_address),
                size_of_raw_data: U32Le::new(s.size_of_raw_data),
                pointer_to_raw_data: U32Le::new(s.pointer_to_raw_data),
                pointer_to_relocations: U32Le::new(s.pointer_to_relocations),
                pointer_to_linenumbers: U32Le::new(s.pointer_to_linenumbers),
                number_of_relocations: U16Le::new(s.number_of_relocations),
                number_of_linenumbers: U16Le::new(s.number_of_linenumbers),
                characteristics: U32Le::new(s.characteristics),
            };
            put(at, as_bytes(&header));
            at += size_of::<SectionHeader>();
        }
        Ok(out)
    }

    /// Places the sections afresh, in order, as link.exe does: the headers
    /// in the room they had, or more if they need it, then each
    /// section's raw data at the next file-aligned offset and its memory
    /// at the next section-aligned address.
    ///
    /// - Each section's raw size is its data's, file-aligned (its data
    ///   padded with zeros to it); a section with no data has none, and no
    ///   file offset. Its `VirtualSize` is kept: set it before.
    /// - The headers' `SizeOfHeaders` (never less than it was),
    ///   `SizeOfImage`, directory count, and optional header size are set.
    /// - The overlay (the filler after the last section's data and the
    ///   headers' room) moves to the new end; the rest of the filler
    ///   (padding, what lay between the headers and the first section) is
    ///   dropped.
    ///
    /// What points into the file or the image (the directories, the entry
    /// point, a COFF symbol table's offset, the certificate table's) is
    /// the caller's to set, as are the header sizes of code and data.
    /// Fails when the image grows past 4 GB, or when its alignments aren't
    /// powers of two (or the file's is past 64 KB, the format's most).
    pub fn lay_out(&mut self) -> Result<()> {
        let too_big = || Error::new(ErrorKind::Unsupported, 0, "image size");
        let narrow = |value: u64| u32::try_from(value).map_err(|_| too_big());
        let file_alignment = self.headers.file_alignment;
        let section_alignment = self.headers.section_alignment;
        // (The format's bounds: what lay_out pads to is file-aligned.)
        if !file_alignment.is_power_of_two()
            || file_alignment > MAX_FILE_ALIGNMENT
            || !section_alignment.is_power_of_two()
        {
            return Err(Error::new(ErrorKind::Unsupported, 0, "alignment"));
        }

        let data_end = self
            .sections
            .iter()
            .filter(|s| !s.data.is_empty())
            .map(|s| s.pointer_to_raw_data as usize + s.data.len())
            .max()
            .unwrap_or(0)
            .max(self.headers_end())
            // (The headers' room is theirs, not the overlay's.)
            .max(self.headers.size_of_headers as usize);
        // The overlay: what lies past that, cut where a filler straddles it.
        self.filler.retain(|f| f.range().end > data_end);
        for f in &mut self.filler {
            if f.offset < data_end {
                f.bytes = match core::mem::take(&mut f.bytes) {
                    Cow::Borrowed(b) => Cow::Borrowed(&b[data_end - f.offset..]),
                    Cow::Owned(mut b) => Cow::Owned(b.split_off(data_end - f.offset)),
                };
                f.offset = data_end;
            }
        }

        let count = self.directories.len();
        self.headers.number_of_rva_and_sizes = narrow(count as u64)?;
        self.headers.size_of_optional_header =
            u16::try_from(self.headers.fixed_optional_size() + count * size_of::<DataDirectory>())
                .map_err(|_| too_big())?;
        // The room the headers had, unless they need more (lld-link
        // reserves 0x400 bytes where link.exe takes what it needs).
        let size_of_headers = align_up(self.headers_end() as u64, file_alignment)
            .max(u64::from(self.headers.size_of_headers));
        self.headers.size_of_headers = narrow(size_of_headers)?;

        let mut offset = size_of_headers;
        let mut address = align_up(size_of_headers, section_alignment);
        for s in &mut self.sections {
            let raw = align_up(s.data.len() as u64, file_alignment);
            if raw == 0 {
                s.size_of_raw_data = 0;
                s.pointer_to_raw_data = 0;
            } else {
                // (Copied only when it must grow.)
                if s.data.len() as u64 != raw {
                    let raw = usize::try_from(raw).map_err(|_| too_big())?;
                    s.data.to_mut().resize(raw, 0);
                }
                s.size_of_raw_data = narrow(raw)?;
                s.pointer_to_raw_data = narrow(offset)?;
                offset += raw;
            }
            s.virtual_address = narrow(address)?;
            address = align_up(address + u64::from(s.extent()), section_alignment);
        }
        self.headers.size_of_image = narrow(address)?;

        let overlay = self.filler.first().map_or(0, |f| f.offset);
        let offset = usize::try_from(offset).map_err(|_| too_big())?;
        for f in &mut self.filler {
            f.offset = f.offset - overlay + offset;
        }
        Ok(())
    }
}

/// The optional header's `CheckSum` of `file`: its 16-bit words summed
/// with their carries folded back, the four bytes at `checksum_offset`
/// left out, plus the file's length.
///
/// (Folding the carries once at the end gives what folding them after
/// every word does: both are the sum's ones'-complement residue.)
pub fn checksum(file: &[u8], checksum_offset: usize) -> u32 {
    let word = |pair: &[u8]| u64::from(u16::from_le_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    // A 64-bit sum of 16-bit words can't overflow below 2^48 words.
    let mut sum: u64 = file.chunks(2).map(word).sum();
    // Less the checksum's own words, where the file holds them.
    for skipped in [checksum_offset, checksum_offset + 2] {
        if skipped % 2 == 0 && skipped < file.len() {
            sum -= word(&file[skipped..]);
        }
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    // The length's low 32 bits, as the loader adds it.
    #[allow(clippy::cast_possible_truncation)]
    let length = file.len() as u32;
    // (At most 0xFFFF, after the folding.)
    #[allow(clippy::cast_possible_truncation)]
    let sum = sum as u32;
    sum.wrapping_add(length)
}
