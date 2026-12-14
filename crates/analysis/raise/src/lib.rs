//! Raising: a binary's sections, symbols, and relocations to a
//! [`Module`], where every address is a typed
//! [`Reference`](turbonop_isa::Reference); and lowering: a module back to
//! the format's bytes. See docs/raising.md.
//!
//! - [`Module`]: sections of code ([`turbonop_isa_code`]'s, through
//!   [`turbonop_isa_any`]) or of data with references
//!   ([`Data`](turbonop_isa_code::Data)), symbols bound to labels, and
//!   groups (COMDATs); what the module doesn't interpret is kept
//!   ([`FormatData`], [`SectionFormat`], [`SymbolFormat`]).
//! - [`relocation`]: the relocation maps, per format and machine: a
//!   relocation type ↔ an instruction set's field or a data width, a
//!   [`Relation`](turbonop_isa::Relation) and a
//!   [`Part`](turbonop_isa::Part), read in both directions.
//! - [`coff`]: COFF objects, raised ([`coff::raise`]) and lowered
//!   ([`coff::lower`]): a module raised and not changed lowers to the
//!   bytes it was raised from.
//! - [`pe`]: x64 and ARM64 PE images, raised from the image, its PDB, and the
//!   PDB's FIXUP stream ([`pe::raise`]) and lowered back ([`pe::lower`]):
//!   each section contribution a piece, every relocation the linker
//!   applied a reference; an image raised and not changed lowers to the
//!   same bytes.
//! - [`function`]: layer 3, a module's code as functions of basic blocks
//!   ([`function::raise`]), lowered with each function's blocks in any
//!   order ([`function::FunctionModule::lower`]), jumps added where
//!   control no longer falls through.
//!
//! # Evidence
//!
//! - The relocation maps: every mapping's fields hold its addend as the
//!   instruction set's `patch` writes it, and decoding asks the
//!   symbolizer at each field (`tests/it/relocation.rs`, CI).
//! - The object round trip: raise, then lower, gives the same bytes, for
//!   testdata's COFF objects (`tests/it/coff.rs`, CI) and, privately, the
//!   MSVC and UCRT libraries' members and the workspace's own Rust
//!   objects (`examples/roundtrip.rs`).
//! - Damage: the `raise` fuzz target (apps/fuzz): raising never panics,
//!   and what raises lowers to the same bytes.

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

mod code;
pub mod coff;
mod error;
pub mod function;
mod module;
pub mod pe;
pub mod relocation;

pub use error::{ImageProblem, LowerError, RaiseError, RelocationProblem, Unsupported};
pub use module::{
    Binding, Contents, Definition, FormatData, Group, Module, Section, SectionFormat, SectionKind,
    Selection, Symbol, SymbolFormat, Uninitialized,
};
