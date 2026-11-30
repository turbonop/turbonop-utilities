//! COFF, the format of PE images and of COFF objects: what the two kinds
//! of file share.
//!
//! - Its definitions, once each and complete: the [`Machine`], the
//!   [`file_characteristics`] and [`section_characteristics`] flags, the
//!   [`StorageClass`] of symbols, [`ComdatSelection`]s, [`symbol_type`],
//!   [`weak_search`], and the [`relocation`] types of each machine.
//! - Its on-disk structures ([`raw`]): the file header, the big-obj
//!   header, section headers, symbol records, relocations, and line
//!   numbers.
//! - Zero-copy reading of the parts both kinds have ([`Coff`]): the
//!   section table, the [`SymbolTable`] and [`StringTable`], and
//!   relocations.
//! - Which kind of file a file is ([`file_kind`]), from its signatures
//!   alone, for code that takes either an image or an object.
//! - ARM64EC's names ([`arm64ec`]): functions' mangled symbols, as
//!   `lib.exe` and LLVM make them.
//!
//! The readers of the family share one shape (as the other families'
//! do): `parse(data) -> Result<Self>` reads what every query needs and
//! fails on structure it can't read; the section table (and the segments
//! and load commands) is decoded once, at parse, and `sections()` is a
//! slice; `section_by_name` and `section_data` find a section and its
//! bytes; `symbols()` is the file's symbol table, `relocations(section)` a
//! section's relocations; an address maps to its file offset by
//! `address_to_offset` (a PE image's RVA by `rva_to_offset`). A lookup
//! gives `Option` for what is absent; a table read on demand gives the
//! entries before any damage.
//!
//! Images are read by `turbonop-pe-image` (`ImageFile`), objects by
//! `turbonop-coff-object` (`ObjectFile`, and the editable `Object`); both
//! build on this crate.
//!
//! The definitions are the PE format specification's (Microsoft's "PE
//! Format"), with the values `winnt.h` adds; the relocation names are
//! dumpbin's.
//!
//! # Provenance
//!
//! [`arm64ec`]'s LLVM manglings port LLVM 24's `Mangler.cpp` (see the
//! module; Apache License 2.0 with LLVM Exceptions: see LICENSE-LLVM).

#![no_std]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod arm64ec;
mod coff;
mod definitions;
mod kind;
mod machine;
pub mod raw;
pub mod relocation;
mod symbols;

pub use coff::Coff;
pub use definitions::{
    ComdatSelection, StorageClass, file_characteristics, section_characteristics, symbol_type,
    weak_search,
};
pub use kind::{BIGOBJ_CLASS_ID, FileKind, LTCG_CLASS_ID, file_kind};
pub use machine::Machine;
pub use symbols::{CoffSymbol, SectionDefinition, StringTable, SymbolTable};
