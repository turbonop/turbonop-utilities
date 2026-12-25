//! What an image's memory holds before it runs, by address: its sections'
//! bytes, and the addresses its loader writes into them.

use turbonop_core::{Error, ErrorKind, Result};
use turbonop_image::{AnyImage, Format, ImageView, PointerSlot, SectionFlags};

/// That the bytes at `address` aren't in the file.
pub(crate) fn unmapped(address: u64) -> Error {
    Error::new(
        ErrorKind::Truncated,
        address,
        "address with no bytes in the file",
    )
}

/// A section's bytes in the file.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Mapped<'d> {
    pub(crate) address: u64,
    pub(crate) bytes: &'d [u8],
    /// Its size in memory.
    pub(crate) size: u64,
    pub(crate) executable: bool,
}

/// An image's bytes, by address.
#[derive(Clone, Debug)]
pub(crate) struct Memory<'d> {
    /// By address.
    sections: Vec<Mapped<'d>>,
    /// The words its loader writes, by address, if the image's file doesn't
    /// hold the addresses themselves (ELF's and Mach-O's).
    slots: Option<Vec<PointerSlot>>,
    /// What a pointer in the file is more than its address.
    base: u64,
    pointer_size: u8,
}

impl<'d> Memory<'d> {
    /// That of `image`, if .NET has a compiler for its architecture.
    pub(crate) fn of(image: &AnyImage<'d>) -> Option<Self> {
        let pointer_size = image.arch().pointer_size().filter(|n| matches!(n, 4 | 8))?;
        if image.endian() != turbonop_core::Endian::Little {
            return None;
        }
        let mut sections: Vec<Mapped<'d>> = image
            .sections()
            .iter()
            .filter(|s| image.is_laid_out(s))
            .map(|s| Mapped {
                address: s.address,
                bytes: image.section_data(s).unwrap_or_default(),
                size: s.vm_size,
                executable: s.flags.contains(SectionFlags::CODE),
            })
            .collect();
        sections.sort_by_key(|s| s.address);
        Some(Self {
            sections,
            slots: None,
            base: image.pointer_base(),
            pointer_size,
        })
    }

    /// Reads what the loader of `image`, whose memory this is, writes.
    pub(crate) fn read_slots(&mut self, image: &AnyImage<'_>) {
        if image.format() == Format::Pe {
            return;
        }
        let slots = image.pointer_slots();
        if !image.holds_pointers_in_place(&slots) || !slots.is_empty() {
            self.slots = Some(slots);
        }
    }

    pub(crate) fn pointer_size(&self) -> u8 {
        self.pointer_size
    }

    pub(crate) fn sections(&self) -> &[Mapped<'d>] {
        &self.sections
    }

    /// The section `address` is in.
    pub(crate) fn section(&self, address: u64) -> Option<&Mapped<'d>> {
        let i = self.sections.partition_point(|s| s.address <= address);
        let s = self.sections.get(i.checked_sub(1)?)?;
        (address - s.address < s.size.max(s.bytes.len() as u64)).then_some(s)
    }

    /// The file's bytes from `address` to the end of its section's.
    pub(crate) fn rest(&self, address: u64) -> Option<&'d [u8]> {
        let s = self.section(address)?;
        s.bytes.get(usize::try_from(address - s.address).ok()?..)
    }

    /// `len` bytes at `address`.
    pub(crate) fn bytes(&self, address: u64, len: u64) -> Result<&'d [u8]> {
        usize::try_from(len)
            .ok()
            .and_then(|len| self.rest(address)?.get(..len))
            .ok_or_else(|| unmapped(address))
    }

    pub(crate) fn array<const N: usize>(&self, address: u64) -> Result<[u8; N]> {
        self.rest(address)
            .and_then(|r| r.first_chunk::<N>())
            .copied()
            .ok_or_else(|| unmapped(address))
    }

    /// Where the pointer at `at` points: `None` for a null one.
    pub(crate) fn pointer(&self, at: u64) -> Result<Option<u64>> {
        if let Some(slots) = &self.slots
            && let Ok(i) = slots.binary_search_by_key(&at, |s| s.address)
        {
            return Ok(slots[i].target);
        }
        let word = self.bytes(at, u64::from(self.pointer_size))?;
        Ok(self.address_of(word))
    }

    /// The address that the pointer whose bytes `word` is, in a file that
    /// holds them, points to: `None` for a null one.
    pub(crate) fn address_of(&self, word: &[u8]) -> Option<u64> {
        let value = match (word.first_chunk::<8>(), word.first_chunk::<4>()) {
            (Some(&w), _) if self.pointer_size == 8 => u64::from_le_bytes(w),
            (_, Some(&w)) => u64::from(u32::from_le_bytes(w)),
            _ => 0,
        };
        (value != 0).then(|| value.wrapping_sub(self.base))
    }

    /// The address that the word at `at` is as far from as it holds.
    pub(crate) fn relative(&self, at: u64) -> Result<u64> {
        Ok(relative(at, self.array(at)?))
    }
}

/// The address as far from `at` as `word` says.
pub(crate) fn relative(at: u64, word: [u8; 4]) -> u64 {
    at.wrapping_add_signed(i64::from(i32::from_le_bytes(word)))
}
