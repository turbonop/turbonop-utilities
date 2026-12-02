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
//! # Evidence
//!
//! Covers thin images of every file type but objects, read in place, and
//! the tables above. Leaves out: relocatable objects
//! (`turbonop-macho-object`'s), an editable model of an image (none yet),
//! DWARF (`turbonop-dwarf`'s), verifying the code signature
//! (`turbonop-signature`'s), and the dyld shared cache.
//!
//! Its oracles, and how they're checked:
//!
//! - llvm-objdump (LLVM 24), against its output beside testdata's
//!   fixtures (CI): `tests/it/fixups.rs` (chained fixups and the older
//!   opcodes, `*.fixups.txt`: `chained_fixups_and_opcodes_match_llvm_objdump`,
//!   `arm64e_fixups_and_their_signing_match_llvm_objdump`; function starts
//!   and compact unwind, `*.unwind.txt`: `function_starts_and_unwind_info`),
//!   `tests/it/unwind_info.rs` (`--unwind-info` of testdata/cfi's:
//!   `matches_llvm_objdump`), `tests/it/objc.rs` (`--objc-meta-data`:
//!   `objc_metadata_matches_llvm_objdump`, with one classified divergence,
//!   said there); hexcavator's `tests/it/readobj.rs`
//!   (`macho_fixups_are_llvm_objdumps`).
//! - llvm-nm (`-ap`): `tests/it/debugmap.rs` (CI,
//!   `objects_functions_and_variables`) reads testdata/macho/oso's debug
//!   maps as its STABS entries say.
//! - ld64.lld's output, read: the libraries, run paths, and install names
//!   of the dependency test's images (`tests/it/dylibs.rs`), its ad hoc
//!   code signatures (`ad_hoc_code_signatures`), and the mapping of
//!   preferred addresses (`tests/it/image_file.rs`) (CI).
//! - LLVM's `guessLibraryShortName`: `library_short_names_as_llvm_gives_them`
//!   (CI), with the unit tests' synthetic fixups (threaded binds,
//!   segmented chained fixups) and compact unwind (`src/unwind_info_tests.rs`).
//! - Core files: no oracle (no Mac to make real ones on yet); the
//!   debugger's target reads an ARM64 core made here (turbonop-target's
//!   `arm64_core`, CI).
//! - Damage: `damaged_fixups_do_not_panic`,
//!   `damaged_objc_metadata_does_not_panic`, `huge_counts_end_at_the_data`
//!   (CI), and the `images` (every table, read directly), `macho`,
//!   `macho-core`, and `debugmap` fuzz targets, their fixed findings
//!   replayed by apps/fuzz's `regressions` test (CI).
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
