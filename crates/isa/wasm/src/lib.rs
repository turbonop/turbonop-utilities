//! The WebAssembly instruction set, on [`turbonop_isa`]'s interface:
//!
//! - [`ops`]: every instruction (through GC, threads and relaxed SIMD),
//!   its [`Opcode`] and the kind of its immediates.
//! - [`code`]: a function body's locals and its instructions decoded
//!   ([`EncodedInstruction`]: a small `Copy` value holding its bytes, its
//!   immediates read from them when asked), and their text.
//! - [`Wasm`]: the decoder on turbonop-isa's interface: [`Isa`] (decoding,
//!   control flow, a `br_table`'s targets, from the function's
//!   [`Context`]), [`Format`] (the text format's plain instructions,
//!   indices named by the caller's [`Names`](turbonop_isa::Names)), and
//!   [`Encode`]: [`MachineInstruction`]s, instructions as values whose
//!   indices are references (`Referent::Function`, `Referent::Type`,
//!   ...), which encode back to their bytes exactly (each LEB128 at its
//!   width: an [`Encoding`] choice), or canonically (the fewest bytes; a
//!   reference left to resolve padded to 5, as relocatable objects pad).
//!
//! An instruction longer than [`code::MAX_LENGTH`] bytes (a long
//! `br_table`, `select`'s or `try_table`'s vector) holds its head; its
//! vector is in the [`Context`] (the scan of its function's code), as is
//! where each branch goes (a label is a block, whose end only the whole
//! function shows).
//!
//! Finding the function bodies in a module is `turbonop-wasm`'s job.
//! Malformed code gives errors, never a panic.
//!
//! # Evidence
//!
//! - llvm-objdump: `tests/it/objdump.rs` checks every instruction LLVM
//!   knows (testdata/wasm/ops.wasm) and compiled code's, their lengths
//!   and immediates.
//! - Round trips (`tests/it/encode.rs`): every opcode with representative
//!   immediates and every LEB128 width, exactly, canonically, and with its
//!   fixups; every instruction of testdata/wasm's modules and objects
//!   exactly, an object's relocations as references.
//! - wabt's `wat2wasm` (`examples/wat2wasm_check.rs`, by hand): canonical
//!   encodings against its.
//! - Damage: the `wasm-encode` fuzz target.

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

pub mod code;
mod encode;
mod isa;
mod machine;
pub mod ops;

pub use code::EncodedInstruction;
pub use encode::Field;
pub use isa::{Context, Syntax, Wasm};
pub use machine::{
    CatchClause, Encoding, MAX_OPERANDS, MachineInstruction, MachineOperand, MachineOperands,
};
pub use ops::Opcode;

#[cfg(doc)]
use turbonop_isa::{Encode, Format, Isa};
