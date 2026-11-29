//! ELF images, read in place: executables, shared objects, and core files
//! (anything but a relocatable object), of either class and byte order.
//!
//! [`ImageFile`] is what an image has beyond what every ELF file has
//! (`turbonop_elf::Elf`, which it holds): its program headers
//! ([`ImageFile::segments`]) and the mapping of virtual addresses to the
//! file they give, the dynamic section, relative relocations (`SHT_RELR`),
//! `.eh_frame`'s indirect pointers, symbol versions and the dynamic hash
//! tables ([`versions`]), and a core file's threads, memory, and mapped
//! files ([`coredump`]).
//!
//! Relocatable objects are `turbonop-elf-object`'s (`ObjectFile`);
//! `turbonop_elf::file_kind` tells which a file is.
//!
//! Everything is bounds-checked: a damaged file gives errors or fewer
//! entries, never a panic.

#![no_std]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod coredump;
mod file;
pub mod versions;

pub use file::{Dynamic, ImageFile, Segment};

use turbonop_core::Endian;

// Reads at file offsets (`u64`s, which may not fit the host).
fn read_u16(data: &[u8], offset: u64, endian: Endian) -> Option<u16> {
    turbonop_core::u16_at(data, usize::try_from(offset).ok()?, endian)
}

fn read_u32(data: &[u8], offset: u64, endian: Endian) -> Option<u32> {
    turbonop_core::u32_at(data, usize::try_from(offset).ok()?, endian)
}

fn read_u64(data: &[u8], offset: u64, endian: Endian) -> Option<u64> {
    turbonop_core::u64_at(data, usize::try_from(offset).ok()?, endian)
}

#[cfg(test)]
mod tests;
