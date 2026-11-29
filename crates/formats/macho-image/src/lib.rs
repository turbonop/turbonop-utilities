//! Mach-O images, read in place: executables, dylibs, bundles, the dynamic
//! linker, kexts and file sets, dSYM companion files, and core files (any
//! thin Mach-O file but a relocatable object), 32- and 64-bit, either byte
//! order.
//!
//! [`ImageFile`] is what an image has beyond what every Mach-O file has
//! (`turbonop_macho::MachO`, which it holds): the libraries it links, its
//! install name, and its run paths ([`dylibs`]); what dyld does as it
//! loads it, its rebases and binds, from chained fixups or the dyld info
//! opcodes, the exports trie, and the entry point ([`fixups`]); the
//! function starts and the code signature ([`info`]); compact unwind
//! information ([`unwind_info`]); the debug map a linker leaves when the
//! DWARF stays in the objects ([`debugmap`]); Objective-C metadata
//! ([`objc`]); the mapping of preferred addresses to the file; and a core
//! file's threads, memory, and notes ([`coredump`]).
//!
//! Relocatable objects are `turbonop-macho-object`'s (`ObjectFile`);
//! `turbonop_macho::file_kind` tells which a file is, and universal files'
//! images are `turbonop_macho::fat_archs`'.
//!
//! Everything is bounds-checked: a damaged file gives errors or fewer
//! entries, never a panic.
//!
//! # Provenance
//!
//! [`library_short_name`] follows LLVM's
//! `MachOObjectFile::guessLibraryShortName`
//! (`llvm/lib/Object/MachOObjectFile.cpp`) step for step, as of LLVM 24
//! (llvm-project `c74b358f44c3`) (Apache License 2.0 with LLVM
//! Exceptions: see LICENSE-LLVM).

#![no_std]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod coredump;
pub mod debugmap;
pub mod dylibs;
mod file;
pub mod fixups;
pub mod info;
pub mod objc;
pub mod unwind_info;

pub use dylibs::{DyldInfo, Dylib, library_short_name};
pub use file::ImageFile;
pub use fixups::{Export, Fixup, FixupKind, PtrAuth, PtrAuthKey};

use turbonop_core::Endian;

/// The `n` (1 to 8) bytes of `data` at `at`, as a number of byte order
/// `endian`.
fn read(data: &[u8], at: u64, n: usize, endian: Endian) -> Option<u64> {
    let start = usize::try_from(at).ok()?;
    let b = data.get(start..start.checked_add(n)?)?;
    let mut v = 0u64;
    match endian {
        Endian::Little => {
            for &x in b.iter().rev() {
                v = (v << 8) | u64::from(x);
            }
        }
        Endian::Big => {
            for &x in b {
                v = (v << 8) | u64::from(x);
            }
        }
    }
    Some(v)
}

fn u32_at(data: &[u8], at: u64, endian: Endian) -> Option<u32> {
    read(data, at, 4, endian).and_then(|v| u32::try_from(v).ok())
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod unwind_info_tests;
