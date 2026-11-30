//! LLVM bitcode: LLVM IR in its binary form, as `clang -flto` and
//! `-emit-llvm` write it, and as objects embed it (`.llvmbc`,
//! `__LLVM,__bitcode`) and archives of LTO objects hold it.
//!
//! Two layers:
//!
//! - [`bitstream`]: the container, a generic reader of any LLVM bitstream
//!   (IR, clang's serialized diagnostics, optimization remarks): the
//!   bitcode wrapper, abbreviations of every kind, `BLOCKINFO`, nested
//!   blocks, records. [`dump`] writes a stream as `llvm-bcanalyzer`
//!   does.
//! - [`Bitcode`]: the IR. Each module's identification, triple, data
//!   layout, types, attributes, globals, functions, aliases, ifuncs,
//!   comdats, constants, metadata (with the debug information that names
//!   sources and functions), operand bundle tags and sync scopes; every
//!   function body's instructions, decoded (relative value IDs, forward
//!   references, types), with what each calls and refers to and the size
//!   of its block; and the string and symbol tables (the `irsymtab` LTO
//!   links with).
//!
//! [`ObjectFile`] is bitcode as an object (its symbol table on
//! `turbonop-object`'s view), for what reads every object's symbols alike
//! (archivers' indexes). Finding bitcode embedded in objects, images, and
//! archives is `turbonop-bitcode-embedded`'s; [`split`] separates the
//! modules a section holds back to back.
//!
//! Bitcode from other LLVM versions is read as LLVM reads it: records
//! and blocks this reader doesn't know are skipped (with their
//! abbreviations), and old records' layouts are understood. Malformed
//! input gives an error or less, never a panic: every read is
//! bounds-checked. Function bodies are decoded on every core.
//!
//! # Provenance
//!
//! The record codes, names, and attribute spellings are generated from
//! LLVM's headers and sources (`tables`, by `tools/bitcode/tables.py`).
//! The reader follows LLVM's: the bitstream as `BitstreamReader.cpp`
//! reads it, linkages as `BitcodeReader.cpp`'s `getDecodedLinkage`
//! decodes them, metadata numbered as `MetadataLoader.cpp` numbers it,
//! names as `AsmWriter.cpp` writes them, and the symbol table as
//! `IRSymtab.cpp` lays it out; and `dump` writes llvm-bcanalyzer's text.
//! All as of LLVM 24 (llvm-project `c74b358f44c3`) (Apache License 2.0
//! with LLVM Exceptions: see LICENSE-LLVM).

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod bitstream;
pub mod dump;
mod function;
mod ir;
mod metadata;
mod object;
pub mod symtab;
pub mod tables;
pub mod types;

pub use bitstream::{Stream, StreamKind, Wrapper, is_bitcode, split};
pub use function::{Call, Callee, FunctionBody, Instruction, Opcode, Operand};
pub use ir::{
    Alias, AliasKind, Attribute, AttributeGroup, Bitcode, Comdat, Constant, ConstantKind,
    DllStorage, Function, GlobalVar, Identification, Linkage, Module, ThreadLocal, UnnamedAddr,
    ValueRef, Visibility, read_symtab,
};
pub use metadata::{CompileUnit, DiFile, Metadata, MetadataNode, MetadataView, Subprogram};
pub use object::{ObjectFile, triple_arch};
pub use symtab::{Symtab, SymtabComdat, SymtabModule, SymtabSymbol};
pub use types::{Type, TypeTable};

#[cfg(test)]
mod tests;
