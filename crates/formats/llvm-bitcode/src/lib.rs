//! LLVM bitcode: LLVM IR in its binary form, as `clang -flto` and
//! `-emit-llvm` write it, and as objects embed it (`.llvmbc`,
//! `__LLVM,__bitcode`) and archives of LTO objects hold it; this crate is
//! its container, and the IR in it is turbonop-llvm-module's.
//!
//! - [`bitstream`]: a generic reader of any LLVM bitstream (IR, clang's
//!   serialized diagnostics, optimization remarks): the bitcode wrapper,
//!   abbreviations of every kind, `BLOCKINFO`, nested blocks, records; and
//!   a [`Writer`](bitstream::Writer). [`dump`] writes a stream as
//!   `llvm-bcanalyzer` does.
//! - The top-level blocks that aren't IR: each module's
//!   [`Identification`], and the string and symbol tables (the
//!   [`Symtab`], `irsymtab`, LTO links with: [`read_symtab`]).
//! - [`tables`]: LLVM's block IDs and record codes, every one (the
//!   format's definitions: the dump names them, and turbonop-llvm-module reads
//!   by them).
//!
//! [`ObjectFile`] is bitcode as an object (its symbol table on
//! `turbonop-object`'s view), for what reads every object's symbols alike
//! (archivers' indexes). Finding bitcode embedded in objects, images, and
//! archives is `turbonop-llvm-bitcode-embedded`'s; [`split`] separates the
//! modules a section holds back to back.
//!
//! Malformed input gives an error or less, never a panic: every read is
//! bounds-checked.
//!
//! # Evidence
//!
//! Covers any LLVM bitstream (IR, serialized diagnostics, optimization
//! remarks), its wrapper, and bitcode's top-level tables. Leaves out: the
//! IR itself (`turbonop-llvm-module`'s), finding bitcode embedded elsewhere
//! (`turbonop-llvm-bitcode-embedded`'s), and IR as text (llvm-dis's).
//!
//! Its oracles, and how they're checked:
//!
//! - llvm-bcanalyzer (LLVM 24): `tests/dump.rs` (CI,
//!   `dumps_match_llvm_bcanalyzer`) dumps each of testdata/llvm-bitcode's
//!   bitstreams byte for byte as `<file>.dump.txt` (and `.stats.txt`,
//!   `.nonsymbolic.txt`, `.blockinfo.txt`, with the other options) says,
//!   which tools/llvm-bitcode/oracle.py wrote.
//! - llvm-lto2's `dump-symtab`: `tests/symtab.rs` (CI,
//!   `symtabs_match_llvm_lto2`) reads the fixtures' symbol tables as their
//!   `<file>.symtab.txt` says.
//! - The object view, [`ObjectFile`]: object-any's tests (CI,
//!   `every_object_in_testdata`) check its symbols against its [`Symtab`]'s
//!   entries and their flags.
//! - The bitstream's parts (bits, VBRs, abbreviations, `BLOCKINFO`,
//!   wrappers, the symbol table; truncated, corrupted, and deep input): the
//!   unit tests (`src/tests.rs`).
//! - Damage: the `bitcode` fuzz target (the dump with every option, and the
//!   IR of every module and embedded module) and `object-view`, their fixed
//!   findings replayed by apps/fuzz's `regressions` test (CI).
//!
//! # Provenance
//!
//! The record codes, names, and attribute spellings are generated from
//! LLVM's headers and sources (`tables`, by `tools/llvm-bitcode/tables.py`).
//! The reader follows LLVM's: the bitstream as `BitstreamReader.cpp`
//! reads it (the writer as `BitstreamWriter.h` writes it), and the symbol
//! table as `IRSymtab.cpp` lays it out; and `dump` writes
//! llvm-bcanalyzer's text. All as of LLVM 24 (llvm-project
//! `c74b358f44c3`) (Apache License 2.0 with LLVM Exceptions: see
//! LICENSE-LLVM).

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod bitstream;
pub mod dump;
mod object;
pub mod symtab;
pub mod tables;
mod top;

pub use bitstream::{Stream, StreamKind, Wrapper, is_bitcode, split};
pub use object::{ObjectFile, triple_arch};
pub use symtab::{Symtab, SymtabComdat, SymtabModule, SymtabSymbol};
pub use top::{Identification, read_symtab, top_level_blob};

#[cfg(test)]
mod tests;
