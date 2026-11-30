//! CIL, the Common Intermediate Language: .NET's instruction set (ECMA-335
//! III), on [`turbonop_isa`]'s interface.
//!
//! - [`Opcode`]: every opcode (one byte, and two with the `0xFE` prefix),
//!   its mnemonic and its operand's kind ([`OperandKind`], as
//!   System.Reflection.Emit names them).
//! - [`decode`] and [`instructions`]: an instruction from bytes, and a
//!   method body's code instruction by instruction; an [`Instruction`] is
//!   a small `Copy` value, its [`Operand`] read from its bytes when asked.
//! - [`Cil`]: the decoder on turbonop-isa's interface: [`Isa`] (decoding,
//!   control flow, a `switch`'s table) and [`Format`] (IL text,
//!   `call void C::M()`, `br.s IL_0010`), metadata tokens named by the
//!   caller's [`Resolver`](turbonop_isa::Resolver) (with the `metadata`
//!   feature, [`MetadataNames`]: from a .NET assembly's metadata).
//!
//! A `switch` is longer than any other instruction (its table of targets
//! follows it): an `Instruction` holds its head, and the targets are in
//! the method's [`Context`] (the scan of its code, [`Isa::context`]).
//!
//! Finding method bodies (their headers, exception clauses) and what
//! tokens name is turbonop-clr's: it hands a body's code here. The decoder
//! needs no metadata: IL from anywhere (a dynamic method, a profiler, a
//! dump) decodes alike. Registers, memory, and operands in the common form
//! (`Registers`, `Memory`, `Operands`) aren't here: CIL computes on a
//! stack, with up to 65,535 arguments and locals.
//!
//! Malformed code gives errors, never a panic. The opcode table is checked
//! against System.Reflection.Emit's (turbonop-clr's oracle tests), the
//! text against System.Reflection.Metadata's disassembly
//! (tools/clr/ClrDump.cs).

#![no_std]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

mod decode;
mod isa;
#[cfg(feature = "metadata")]
mod metadata;
mod opcode;

pub use decode::{
    DecodeFailure, Error, Instruction, Instructions, MAX_HEAD, Operand, decode, instructions,
    label, switch_targets,
};
pub use isa::{Cil, Context, Syntax};
#[cfg(feature = "metadata")]
pub use metadata::MetadataNames;
pub use opcode::{OPCODE_COUNT, Opcode, OperandKind};

#[cfg(doc)]
use turbonop_isa::{Format, Isa};
