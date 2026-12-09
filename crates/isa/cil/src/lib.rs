//! CIL, the Common Intermediate Language: .NET's instruction set (ECMA-335
//! III), on [`turbonop_isa`]'s interface.
//!
//! - [`Opcode`]: every opcode (one byte, and two with the `0xFE` prefix),
//!   its mnemonic and its operand's kind ([`OperandKind`], as
//!   System.Reflection.Emit names them).
//! - [`decode`] and [`instructions`]: an instruction from bytes, and a
//!   method body's code instruction by instruction; an [`EncodedInstruction`] is
//!   a small `Copy` value, its [`Operand`] read from its bytes when asked.
//! - [`Cil`]: the decoder on turbonop-isa's interface: [`Isa`] (decoding,
//!   control flow, a `switch`'s table) and [`Format`] (IL text,
//!   `call void C::M()`, `br.s IL_0010`), metadata tokens named by the
//!   caller's [`Names`](turbonop_isa::Names) (with the `metadata`
//!   feature, [`MetadataNames`]: from a .NET assembly's metadata).
//!
//! A `switch` is longer than any other instruction (its table of targets
//! follows it): an `EncodedInstruction` holds its head, and the targets are in
//! the method's [`Context`] (the scan of its code, [`Isa::context`]).
//!
//! Finding method bodies (their headers, exception clauses) and what
//! tokens name is turbonop-clr's: it hands a body's code here. The decoder
//! needs no metadata: IL from anywhere (a dynamic method, a profiler, a
//! dump) decodes alike. Registers, memory, and operands in the common form
//! (`Registers`, `Memory`, `Operands`) aren't here: CIL computes on a
//! stack, with up to 65,535 arguments and locals.
//!
//! Malformed code gives errors, never a panic.
//!
//! # Evidence
//!
//! Covers every ECMA-335 opcode: decoding, control flow, and IL text.
//! Leaves out: method bodies' headers and exception clauses, and what
//! tokens name (turbonop-clr's), registers, memory, and operands in the
//! common form (above), and CIL in `turbonop-isa-any`.
//!
//! Its oracles, and how they're checked:
//!
//! - System.Reflection.Emit's `OpCodes`: `tests/reflection.rs` (CI,
//!   `opcodes_match_reflection_emit`) checks every opcode's value, name,
//!   and operand type against testdata/clr/opcodes.txt, which
//!   tools/clr/ClrDump.cs writes.
//! - System.Reflection.Metadata's disassembly, through ClrDump: turbonop-clr's
//!   `tests/oracle.rs` (CI) dumps testdata/clr's fixtures, every method's
//!   IL as this crate writes it, line for line against ClrDump's committed
//!   output (private: the IL of 4,420 managed files dumped the same before
//!   and after this crate was split from turbonop-clr; see TODO.md's step
//!   8).
//! - The unit tests (CI): operands, damage, IL text, flow and `switch`
//!   tables, and the table's consistency.
//! - Damage: the `clr` fuzz target (every method body's IL decoded and
//!   written), its fixed findings replayed by apps/fuzz's `regressions`
//!   test (CI).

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
    DecodeFailure, EncodedInstruction, Error, Instructions, MAX_HEAD, Operand, decode,
    instructions, label, switch_targets,
};
pub use isa::{Cil, Context, Syntax};
#[cfg(feature = "metadata")]
pub use metadata::MetadataNames;
pub use opcode::{OPCODE_COUNT, Opcode, OperandKind};

#[cfg(doc)]
use turbonop_isa::{Format, Isa};
