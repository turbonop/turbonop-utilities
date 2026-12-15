//! turbonop-lib's engine: finding what a static library's members duplicate,
//! and folding it, for each format a peer:
//!
//! - [`coff`]: COMDATs and, under `/Z7`, CodeView types (`lib.exe`'s
//!   libraries);
//! - [`elf`]: COMDAT groups, with their DWARF (`ar`'s);
//! - [`macho`]: weak definitions' atoms, with their DWARF (`libtool`'s and
//!   `llvm-ar`'s).
//!
//! One driver runs them ([`fold`], over a format's [`Engine`]), with one
//! [`Input`] and one [`Options`] for all three.
//!
//! See `docs/turbonop-lib.md` for the plan.

// COFF and CodeView sizes and offsets are 32-bit.
#![allow(clippy::cast_possible_truncation)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod coff;
mod dwarf;
pub mod elf;
mod engine;
mod hash;
pub mod macho;
mod options;
pub mod sections;

/// What reading or rewriting a member's sections or debug information
/// gives: the value, or why it can't be done.
pub(crate) type Result<T, E = &'static str> = core::result::Result<T, E>;

pub use engine::{Coff, Elf, Engine, MachO, fold};
pub use options::{Fold, Input, Locals, MIN_SAVING, Options, PchFile, Pick, Pull};
pub use sections::{SectionDeclaration, SectionKind, Sections};
