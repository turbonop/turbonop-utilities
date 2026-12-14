//! Where things are in an image's headers: what reads a finished image's, or
//! changes them in place, finds each field here. (They are written by
//! `write::headers`.)

use crate::address::Rva;
use std::mem::{offset_of, size_of};
use turbonop_coff::raw::{FileHeader, SectionHeader};
use turbonop_pe_image::imports::{DelayLoadDescriptor, ImportDescriptor};
use turbonop_pe_image::magic;
use turbonop_pe_image::raw::{DataDirectory, DebugDirectory, OptionalHeader32, OptionalHeader64};

/// `e_lfanew`'s offset in the image: the PE header's offset is there.
pub const PE_OFFSET_AT: usize = 0x3C;

/// What starts the PE header, before the file header.
pub const PE_SIGNATURE: [u8; 4] = *b"PE\0\0";

/// How many data directories an image has.
pub const DIRECTORIES: usize = 16;

/// The optional header's size, with its data directories.
pub const fn optional_header_size(is_64: bool) -> usize {
    let fields = if is_64 {
        size_of::<OptionalHeader64>()
    } else {
        size_of::<OptionalHeader32>()
    };
    fields + DIRECTORIES * size_of::<DataDirectory>()
}

/// The size of the PE header, the file header, the optional header and
/// `sections` section headers.
pub const fn headers_size(is_64: bool, sections: usize) -> usize {
    PE_SIGNATURE.len()
        + size_of::<FileHeader>()
        + optional_header_size(is_64)
        + sections * size_of::<SectionHeader>()
}

/// `T`'s size, a small one.
#[allow(clippy::cast_possible_truncation)]
const fn size_32<T>() -> u32 {
    size_of::<T>() as u32
}

/// The size of an import descriptor.
pub const IMPORT_DESCRIPTOR: u32 = size_32::<ImportDescriptor>();

/// The size of a delay-load descriptor.
pub const DELAY_LOAD_DESCRIPTOR: u32 = size_32::<DelayLoadDescriptor>();

/// The size of a debug directory's entry.
pub const DEBUG_ENTRY: u32 = size_32::<DebugDirectory>();

/// The `u16` at `at`.
pub fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

/// The `u32` at `at`.
pub fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// The `u64` at `at`.
pub fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// An image's headers: offsets in the image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageHeaders {
    /// The PE header's.
    pub pe: usize,
    /// Whether the image is PE32+.
    pub is_64: bool,
    /// How many sections there are.
    pub sections: usize,
    /// The optional header's size, as the file header has it.
    optional_size: usize,
}

impl ImageHeaders {
    /// Those of the image `bytes` start with, if its file header and the
    /// start of its optional header are there.
    pub fn of(bytes: &[u8]) -> Option<ImageHeaders> {
        let pe = u32_at(bytes, PE_OFFSET_AT)? as usize;
        let file = pe.checked_add(PE_SIGNATURE.len())?;
        let at = |field: usize| u16_at(bytes, file.checked_add(field)?);
        let optional = file.checked_add(size_of::<FileHeader>())?;
        Some(ImageHeaders {
            pe,
            is_64: u16_at(bytes, optional)? == magic::PE32_PLUS,
            sections: usize::from(at(offset_of!(FileHeader, number_of_sections))?),
            optional_size: usize::from(at(offset_of!(FileHeader, size_of_optional_header))?),
        })
    }

    /// The file header's.
    fn file(&self) -> usize {
        self.pe + PE_SIGNATURE.len()
    }

    /// The file header's time stamp's.
    pub fn time_stamp(&self) -> usize {
        self.file() + offset_of!(FileHeader, time_date_stamp)
    }

    fn optional(&self) -> usize {
        self.file() + size_of::<FileHeader>()
    }

    // (Up to the sizes of the stack and the heap, the two optional headers'
    // fields are where each other's are, but `BaseOfData` and `ImageBase`.)

    /// The entry point's RVA's.
    pub fn entry_point(&self) -> usize {
        self.optional() + offset_of!(OptionalHeader64, address_of_entry_point)
    }

    /// The file alignment's.
    pub fn file_alignment(&self) -> usize {
        self.optional() + offset_of!(OptionalHeader64, file_alignment)
    }

    /// The checksum's.
    pub fn check_sum(&self) -> usize {
        self.optional() + offset_of!(OptionalHeader64, check_sum)
    }

    /// The DLL characteristics'.
    pub fn dll_characteristics(&self) -> usize {
        self.optional() + offset_of!(OptionalHeader64, dll_characteristics)
    }

    /// Data directory `index`'s ([`turbonop_pe_image::directory`]): its RVA,
    /// then its size.
    pub fn directory(&self, index: usize) -> usize {
        let fields = if self.is_64 {
            size_of::<OptionalHeader64>()
        } else {
            size_of::<OptionalHeader32>()
        };
        self.optional() + fields + index * size_of::<DataDirectory>()
    }

    /// Data directory `index`'s size's.
    pub fn directory_size(&self, index: usize) -> usize {
        self.directory(index) + offset_of!(DataDirectory, size)
    }

    /// Section `index`'s header's.
    pub fn section(&self, index: usize) -> usize {
        self.optional() + self.optional_size + index * size_of::<SectionHeader>()
    }

    /// Where the headers end.
    pub fn end(&self) -> usize {
        self.section(self.sections)
    }

    /// Section `index`'s RVA, of the image `bytes` start with.
    pub fn section_rva(&self, bytes: &[u8], index: usize) -> Option<Rva> {
        let at = self.section(index) + offset_of!(SectionHeader, virtual_address);
        u32_at(bytes, at).map(Rva::new)
    }

    /// Where in the file the image `bytes` start with has `rva`.
    pub fn file_offset(&self, bytes: &[u8], rva: Rva) -> Option<u64> {
        (0..self.sections).find_map(|i| {
            let field = |offset: usize| u32_at(bytes, self.section(i) + offset);
            let into = rva.checked_sub(self.section_rva(bytes, i)?)?;
            let raw = field(offset_of!(SectionHeader, size_of_raw_data))?;
            let at = field(offset_of!(SectionHeader, pointer_to_raw_data))?;
            (into < raw).then(|| u64::from(at) + u64::from(into))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fields both optional headers have where the other has them.
    #[test]
    fn the_optional_headers_agree() {
        macro_rules! same {
            ($($field:ident),*) => {$(assert_eq!(
                offset_of!(OptionalHeader32, $field),
                offset_of!(OptionalHeader64, $field)
            );)*};
        }
        same!(
            address_of_entry_point,
            file_alignment,
            check_sum,
            dll_characteristics
        );
        assert_eq!(optional_header_size(true), 240);
        assert_eq!(optional_header_size(false), 224);
    }

    /// Headers cut short, or whose offsets are anywhere, are read as far as
    /// they go.
    #[test]
    fn broken_headers_are_not_read() {
        let mut image = vec![0u8; 0x400];
        image[PE_OFFSET_AT..][..4].copy_from_slice(&0x80u32.to_le_bytes());
        image[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        image[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        image[0x98..0x9A].copy_from_slice(&magic::PE32_PLUS.to_le_bytes());
        let headers = ImageHeaders::of(&image).unwrap();
        assert_eq!(
            (headers.pe, headers.sections, headers.is_64),
            (0x80, 2, true)
        );
        assert_eq!(headers.end(), 0x80 + headers_size(true, 2));
        // The second section's: 0x10 bytes at 0x2000, from 0x300.
        let second = headers.section(1);
        for (k, v) in [(12, 0x2000u32), (16, 0x10), (20, 0x300)] {
            image[second + k..][..4].copy_from_slice(&v.to_le_bytes());
        }
        assert_eq!(headers.file_offset(&image, Rva::new(0x200F)), Some(0x30F));
        assert_eq!(headers.file_offset(&image, Rva::new(0x2010)), None);
        assert_eq!(
            headers.file_offset(&image[..second], Rva::new(0x2000)),
            None
        );
        for len in [0, 0x3C, 0x40, 0x80, 0x99] {
            assert_eq!(ImageHeaders::of(&image[..len]), None, "{len}");
        }
        image[PE_OFFSET_AT..][..4].fill(0xFF);
        assert_eq!(ImageHeaders::of(&image), None);
    }
}
