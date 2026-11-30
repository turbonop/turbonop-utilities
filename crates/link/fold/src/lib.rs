//! turbolib's engine: finding what a static library's members duplicate,
//! and folding it, for each format a peer:
//!
//! - [`coff`]: COMDATs and, under `/Z7`, CodeView types (`lib.exe`'s
//!   libraries);
//! - [`elf`]: COMDAT groups, with their DWARF (`ar`'s);
//! - [`macho`]: weak definitions' atoms, with their DWARF (`libtool`'s and
//!   `llvm-ar`'s).
//!
//! See `docs/turbolib.md` for the plan.

// COFF and CodeView sizes and offsets are 32-bit.
#![allow(clippy::cast_possible_truncation)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod coff;
mod dwarf;
pub mod elf;
mod hash;
pub mod macho;
