//! LLVM IR's modules, as bitcode holds them: decoded from the record stream that
//! turbonop-llvm-bitcode's bitstream reader walks.
//!
//! [`Bitcode`] is a bitcode file's IR: each module's identification,
//! triple, data layout, types, attributes, globals, functions, aliases,
//! ifuncs, comdats, constants, metadata (with the debug information that
//! names sources and functions), operand bundle tags and sync scopes,
//! and its summary for link-time optimization;
//! every function body's instructions, decoded (relative value IDs,
//! forward references, types), with what each calls and refers to and the
//! size of its block; and the file's symbol table (the `irsymtab` LTO
//! links with, turbonop-llvm-bitcode's).
//!
//! An instruction is a record read with its block's abbreviations, the
//! function's value numbering, and the module's types, so a body is
//! decoded whole ([`FunctionBody`]). The instructions as an instruction
//! set, in turbonop-isa's vocabulary, are turbonop-llvm-ir's.
//!
//! The container (the bitstream, the wrapper, the identification, string,
//! and symbol tables, bitcode as an object) is turbonop-llvm-bitcode's; finding
//! bitcode embedded in objects, images, and archives is
//! turbonop-llvm-bitcode-embedded's.
//!
//! Bitcode from other LLVM versions is read as LLVM reads it: records
//! and blocks this reader doesn't know are skipped, and old records'
//! layouts are understood. Malformed input gives an error or less, never
//! a panic: every read is bounds-checked. Function bodies are decoded on
//! every core.
//!
//! # Evidence
//!
//! Covers the IR of every module a bitcode file holds, as listed above.
//! Leaves out: the container (`turbonop-llvm-bitcode`'s), IR as text
//! (`turbonop-llvm-ir`'s), and writing bitcode.
//!
//! Its oracles, and how they're checked:
//!
//! - llvm-dis (LLVM 24): `tests/llvm.rs` (CI, `modules_match_llvm_dis`)
//!   checks every module of testdata/llvm-bitcode's fixtures against its
//!   `<file>.ll`: the triple, data layout, and source file; every global,
//!   function, alias, ifunc, and comdat with its properties; named
//!   structures' bodies; attribute sets; each body's instructions'
//!   opcodes, basic blocks, debug records, callees, and globals referred
//!   to; the debug information's compile units, files, and subprograms.
//! - llvm-bcanalyzer: `function_blocks_match_llvm_bcanalyzer` (CI) checks
//!   the function blocks' sizes against `<file>.dump.txt`.
//! - What each byte is for ([`layout`]): `tests/layout.rs` (CI) checks that
//!   every byte of the fixtures is one part's, and the types', symbol
//!   table's, summary's, and abbreviations' sizes against
//!   llvm-bcanalyzer's.
//! - Real bitcode, the reader against itself (private: everything it
//!   decodes of the 609 modules in 594 bitcode files clang made of LLVM's
//!   sources and embedded in testdata's, the same before and after the
//!   split from turbonop-llvm-bitcode; see #141).
//! - The unit tests (`src/tests.rs`, CI): names as LLVM writes them, types,
//!   constants, attribute groups, and metadata records of every kind,
//!   relative and absolute value IDs, short, truncated, and corrupted
//!   records, deep nesting, bodies on every core, and the fuzzer's
//!   findings (`fuzzer_finds`).
//! - Damage: the `llvm-bitcode` fuzz target (every module, type, function, body
//!   and instruction, and symbol table, of bitcode files and embedded
//!   bitcode), its fixed findings replayed by apps/fuzz's `regressions`
//!   test (CI).
//!
//! # Provenance
//!
//! The record codes are turbonop-llvm-bitcode's (generated from LLVM's
//! headers). The reader follows LLVM's: linkages as `BitcodeReader.cpp`'s
//! `getDecodedLinkage` decodes them, metadata numbered as
//! `MetadataLoader.cpp` numbers it, and names as `AsmWriter.cpp` writes
//! them. All as of LLVM 24 (llvm-project `c74b358f44c3`) (Apache License
//! 2.0 with LLVM Exceptions: see LICENSE-LLVM).

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

mod function;
mod ir;
pub mod layout;
mod metadata;
mod records;
mod summary;
pub mod types;

pub use function::{
    Call, Callee, DebugLoc, DebugRecord, DebugRecordKind, DebugValue, FunctionBody, Instruction,
    Local, LocalNames, Opcode, Operand,
};
pub use ir::{
    Alias, AliasKind, AssemblyFragment, Attribute, AttributeGroup, Bitcode, Comdat, Constant,
    ConstantKind, DllStorage, File, Function, GlobalVar, LibraryPart, Linkage, Module, ThreadLocal,
    UnnamedAddr, ValueRef, Visibility,
};
pub use metadata::{CompileUnit, DiFile, Metadata, MetadataNode, MetadataView, Subprogram};
pub use records::{FunctionRecords, Record};
pub use summary::{
    FUNCTION_FLAGS, Summary, SummaryCall, SummaryEntry, SummaryKind, TypeUses, VirtualCall,
    VtableType,
};
pub use types::{Type, TypeTable};

#[cfg(test)]
mod tests;
