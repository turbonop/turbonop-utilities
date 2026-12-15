//! The TLS directory (`IMAGE_TLS_DIRECTORY32/64`).

use turbonop_core::{Rva, Va, u32_le_at, u64_le_at};

use crate::ImageFile;
use crate::directory;

/// The TLS directory. Addresses are VAs, as stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsDirectory {
    pub start_of_raw_data: Va,
    pub end_of_raw_data: Va,
    pub address_of_index: Va,
    pub address_of_callbacks: Va,
    pub size_of_zero_fill: u32,
    /// Bits 20–23 are the alignment, as in section characteristics.
    pub characteristics: u32,
}

/// The TLS directory's size: four addresses and two 32-bit fields.
pub const fn directory_size(is_64: bool) -> u32 {
    4 * (if is_64 { 8 } else { 4 }) + 8
}

impl<'data> ImageFile<'data> {
    /// The TLS directory.
    pub fn tls(&self) -> Option<TlsDirectory> {
        let dir = self.data_directory(directory::TLS)?;
        let is_64 = self.optional_header().is_64();
        let w = if is_64 { 8 } else { 4 };
        let b = self
            .bytes_at_rva(Rva(dir.virtual_address.get()), directory_size(is_64))
            .ok()?;
        // The four addresses, pointer-sized, then the two 32-bit fields.
        let address = |i: usize| {
            if is_64 {
                u64_le_at(b, i * 8).map(Va)
            } else {
                u32_le_at(b, i * 4).map(|v| Va(v.into()))
            }
        };
        let tail = 4 * w as usize;
        Some(TlsDirectory {
            start_of_raw_data: address(0)?,
            end_of_raw_data: address(1)?,
            address_of_index: address(2)?,
            address_of_callbacks: address(3)?,
            size_of_zero_fill: u32_le_at(b, tail)?,
            characteristics: u32_le_at(b, tail + 4)?,
        })
    }

    /// The TLS callbacks (VAs), up to the terminating zero.
    pub fn tls_callbacks(&self) -> impl Iterator<Item = Va> + 'data {
        let file = *self;
        let start = self
            .tls()
            .map(|t| t.address_of_callbacks)
            .filter(|v| v.get() != 0);
        let w: u64 = if self.optional_header().is_64() { 8 } else { 4 };
        (0u64..).map_while(move |i| {
            let va = Va(start?.get().checked_add(i * w)?);
            let v = file.thunk(file.va_to_rva(va)?)?;
            (v != 0).then_some(Va(v))
        })
    }
}
