//! COFF objects (`.obj`): read in place, and as values to change and
//! write back.
//!
//! - [`ObjectFile`] reads an object in place, regular or big-obj: its
//!   headers and section table, and through `turbonop-coff`'s
//!   [`Coff`](turbonop_coff::Coff) its symbols, string table, and
//!   relocations, with its sections laid out as a linker would
//!   ([`ObjectFile::section_addresses`]).
//! - [`Object`] holds an object's headers, [`Section`]s (data,
//!   relocations, line numbers), and [`Symbol`]s, each with its auxiliary
//!   records in a typed form ([`Aux`]). Both headers are covered: regular
//!   (`IMAGE_FILE_HEADER`) and big-obj (`ANON_OBJECT_HEADER_BIGOBJ`), and
//!   an object can be converted from one to the other. Import objects and
//!   other anonymous objects (`/GL`) are recognized
//!   ([`turbonop_coff::file_kind`]) and passed through as they are
//!   ([`File`]).
//! - [`import_object`] reads and writes short import objects (the members
//!   of import libraries), and [`ltcg`] reads Visual C++'s link-time code
//!   generation objects (`cl /GL`).
//!
//! COFF's definitions (machines, storage classes, COMDAT selections, ...)
//! and what objects share with PE images are `turbonop-coff`'s; images are
//! `turbonop-pe-image`'s.
//!
//! Its oracles: every object of testdata, of the MSVC 14.52 libraries, and
//! of the turbolib corpus reads and writes back byte for byte
//! (`examples/roundtrip.rs`), and laid out afresh is what `cl.exe`,
//! `ml64.exe`, `armasm64.exe`, `lib.exe` (MSVC 14.52) and LLVM 24 wrote;
//! import objects are `lib /DEF`'s and `llvm-lib /DEF`'s; LTCG objects'
//! symbols are `lib.exe`'s index of them.
//!
//! An object read and written back unchanged is the same file, byte for
//! byte, whichever tool wrote it: the reader records the layout (where
//! each part was, any padding, the string table as it was) and the writer
//! follows it while every part keeps its size. Otherwise the writer lays
//! the object out afresh, as MSVC or LLVM would ([`Style`]).
//!
//! Edits ([`Object::retain`], [`Object::insert_symbol`], ...) renumber
//! every reference the model holds; see [`edit`] for what they don't
//! see.
//!
//! # Provenance
//!
//! A string table laid out afresh is in the order LLVM's
//! `StringTableBuilder` gives COFF's (`llvm/lib/MC/StringTableBuilder.cpp`:
//! names that share a suffix adjacent, longest first, and tail-merged;
//! built by turbonop-core's `string_table`), as of LLVM 24 (llvm-project `c74b358f44c3`) (Apache License 2.0 with
//! LLVM Exceptions: see LICENSE-LLVM).

#![no_std]
// COFF counts, sizes, and offsets are 32-bit, and the writer checks that
// an object's fit before it narrows them.
#![allow(clippy::cast_possible_truncation)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

mod auxiliary;
mod checksum;
pub mod edit;
mod file;
pub mod import_object;
mod layout;
pub mod ltcg;
mod object;
mod object_file;
mod read;
mod strings;
#[cfg(test)]
mod testutil;
mod view;
mod write;

pub use checksum::checksum;
pub use edit::{EditError, Renumbering};
pub use file::File;
pub use object::{
    Aux, BeginEnd, BigObjHeader, ClrToken, Format, FunctionDefinition, LineNumber, LineNumberRef,
    Name, Object, Relocation, Section, SectionData, SectionDefinition, SectionId, SectionNumber,
    Style, Symbol, SymbolId, WeakExternal,
};
pub use object_file::{OBJECT_BASE, ObjectFile};
pub use write::{Skeleton, parts as skeleton_parts};
