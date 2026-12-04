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
//! # Evidence
//!
//! Covers regular and big-obj objects, short import objects, and reading
//! LTCG objects. Leaves out: images (`turbonop-pe-image`'s), CodeView in
//! `.debug$S` and `.debug$T` (bytes to the model; turbonop-codeview's),
//! other anonymous objects (passed through), writing LTCG objects, and what
//! a relocation means (the linker's).
//!
//! Its oracles, and how they're checked:
//!
//! - The tools that wrote testdata/coff's objects (`cl.exe`, `ml64.exe`,
//!   `armasm64.exe`, `cvtres.exe`, `lib.exe`, MSVC 14.52; LLVM 24): the
//!   unit tests (CI) read each, write it back byte for byte, and lay it
//!   out afresh as its tool did (`msvc_compiler_objects`, `llvm_objects`,
//!   `assembler_objects`, `cvtres_objects`, `msvc_objects_round_trip`,
//!   `bigobj_round_trips`, `library_members_round_trip_or_pass_through`;
//!   `src/read/tests.rs`, `src/write/tests.rs`).
//! - Every object the tools wrote: `examples/roundtrip.rs` (private:
//!   testdata's and MSVC 14.52's libraries' 93,922 objects, see TODO.md's
//!   step 6; and turbonop-lib's corpus) writes each back byte for byte, lays it
//!   out afresh as its tool did, converts it to the other header and back,
//!   and checks its section definitions and COMDAT checksums.
//! - `lib /DEF` and `llvm-lib /DEF`: import objects are what they write,
//!   in moduledef's `tests/lib_exe.rs` and archive's `tests/write.rs`
//!   (`import_objects_of_every_kind`) (CI).
//! - `dumpbin` and `lib.exe` on LTCG objects: hexcavator's
//!   `tests/it/ltcg.rs` (CI) checks `hexcavator ltcg` against dumpbin's
//!   headers (`dump_headers_as_dumpbin`) and `lib.exe`'s index
//!   (`public_definitions_hold_libs_index`).
//! - The reader in place, [`ObjectFile`]: `tests/object_file.rs` (CI,
//!   synthetic objects), object-any's tests (CI) and the `object-view`
//!   fuzz target, which check the model's object view says what the
//!   file's says.
//! - Damage: `damaged_objects_never_panic` and
//!   `malformed_objects_are_errors` (CI), and the `coff-model` fuzz target
//!   (read, written back, as a skeleton, laid out afresh, converted; import
//!   objects read, written, and read back), `coff`, and `ltcg`, their fixed
//!   findings replayed by apps/fuzz's `regressions` test (CI).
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
pub use write::{Skeleton, skeleton_parts};
