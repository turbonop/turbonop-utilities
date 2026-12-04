//! Proving that turbonop-lib's output is equivalent to its input.
//!
//! For each format a peer, each with both checks:
//!
//! - [`coff`]: `turbonop-lib verify`, the static check ([`coff::library`]: a
//!   rewritten library against the original, from the two files alone),
//!   and `turbonop-lib compare-images`, the link check ([`coff::image`]: two
//!   programs, an image and its PDB each, linked from the original and the
//!   rewritten libraries, compared structurally, since folding changes
//!   addresses; [`coff::pdb`], the structural comparison of their PDBs);
//! - [`elf`]: both, for GNU and BSD archives and ELF programs;
//! - [`macho`]: both, for Darwin archives and Mach-O images.
//!
//! What they share: their [`Options`], and [`report`], what each found, by
//! category, in plain words.
//!
//! See `docs/turbonop-lib.md` ("Verification") for what each can and can't
//! prove.

// COFF, PE, and PDB sizes and offsets are 32-bit.
#![allow(clippy::cast_possible_truncation)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub(crate) mod bytes;
pub mod coff;
pub mod elf;
mod hash;
pub mod macho;
mod options;
pub mod report;
mod shard;

pub use options::{Depth, Fold, Options, Pull};
