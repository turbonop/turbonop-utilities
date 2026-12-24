//! ELF images, read in place: executables, shared objects, and core files
//! (anything but a relocatable object), of either class and byte order.
//!
//! [`ImageFile`] is what an image has beyond what every ELF file has
//! (`turbonop_elf::Elf`, which it holds): its program headers
//! ([`ImageFile::segments`]) and the mapping of virtual addresses to the
//! file they give, the dynamic section, relative relocations (`SHT_RELR`),
//! `.eh_frame`'s indirect pointers, its sections where their headers are
//! gone ([`ImageFile::with_sections_inferred`]), symbol versions and the dynamic hash
//! tables ([`versions`]), and a core file's threads, memory, and mapped
//! files ([`coredump`]).
//!
//! Relocatable objects are `turbonop-elf-object`'s (`ObjectFile`);
//! `turbonop_elf::file_kind` tells which a file is.
//!
//! Everything is bounds-checked: a damaged file gives errors or fewer
//! entries, never a panic.
//!
//! # Evidence
//!
//! Covers executables, shared objects, and core files of either class and
//! byte order, read in place. Leaves out: relocatable objects
//! (`turbonop-elf-object`'s), an editable model of an image (none yet),
//! DWARF (`turbonop-dwarf`'s), and what a dynamic relocation means (the
//! loader's).
//!
//! Its oracles, and how they're checked:
//!
//! - llvm-readobj (LLVM 24): `tests/readobj.rs` (CI) reads each of
//!   testdata/elf's images (clang and ld.lld: x86-64, i386, AArch64 in both
//!   byte orders, big-endian Arm) as its `<file>.readobj.txt` says (the
//!   file header, sections, program headers, symbols, dynamic symbols, the
//!   build ID: `matches_llvm_readobj`), its unwind tables and relocations
//!   as `.unwind.txt` and `.relocs.txt` say
//!   (`unwind_tables_and_relocations_match_llvm_readobj`), groups
//!   (`section_groups_match_llvm_readobj`), and symbol versions as
//!   `--version-info` says (`symbol_versions_and_hash_lookups`).
//!   hexcavator's `tests/it/readobj.rs` (CI, `elf_is_llvm_readobjs`) checks
//!   its ELF dump, read with this crate, against llvm-readobj line for
//!   line.
//! - Core files: no oracle test; `src/coredump_tests.rs` (CI) reads core
//!   files written in each architecture's layouts (AArch64, i386, Arm,
//!   x86-64's floating-point state).
//! - The reader's parts and damage: the unit tests (`src/tests.rs`: every
//!   class and byte order, extended numbering, damaged tables, hostile
//!   input).
//! - Damage: the `images` fuzz target (every table, read directly), and
//!   `elf` and `core` (through hexcavator and the debugger's core target),
//!   their fixed findings replayed by apps/fuzz's `regressions` test (CI).

#![no_std]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod coredump;
mod file;
mod inferred;
pub mod ld_cache;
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
