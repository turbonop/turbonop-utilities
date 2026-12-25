//! MSIL, .NET's instruction set, on [`turbonop_isa`]'s interface. ECMA-335
//! (partition III) calls it CIL, the Common Intermediate Language; not to be
//! confused with the Visual C++ compiler's own, in `.cil$` sections
//! (`turbonop_coff_object::ltcg`).
//!
//! - [`Opcode`]: every opcode (one byte, and two with the `0xFE` prefix),
//!   its mnemonic and its operand's kind ([`OperandKind`], as
//!   System.Reflection.Emit names them).
//! - [`decode`] and [`instructions`]: an instruction from bytes, and a
//!   method body's code instruction by instruction; an [`EncodedInstruction`] is
//!   a small `Copy` value, its [`Operand`] read from its bytes when asked.
//! - [`Msil`]: the decoder on turbonop-isa's interface: [`Isa`] (decoding,
//!   control flow, a `switch`'s table) and [`Format`] (IL text,
//!   `call void C::M()`, `br.s IL_0010`), metadata tokens named by the
//!   caller's [`Names`](turbonop_isa::Names) (with the `metadata`
//!   feature, [`MetadataNames`]: from a .NET assembly's metadata), and
//!   [`Encode`](turbonop_isa::Encode): [`MachineInstruction`]s, whose
//!   tokens, arguments and locals are references (`Referent::Token`,
//!   `Referent::Argument`, `Referent::Local`) and whose branches' targets
//!   are addresses or labels, encode back to bytes. `br.s` and `br` are
//!   distinct opcodes, each kept as decoded; a short branch whose target
//!   is out of a byte's reach encodes as its long form, so relaxation
//!   (turbonop-isa-code's) settles each branch's length. A `switch` holds
//!   its targets.
//!
//! A `switch` is longer than any other instruction (its table of targets
//! follows it): an `EncodedInstruction` holds its head, and the targets are in
//! the method's [`Context`] (the scan of its code, [`Isa::context`]).
//!
//! Finding method bodies (their headers, exception clauses) and what
//! tokens name is turbonop-clr's: it hands a body's code here. The decoder
//! needs no metadata: IL from anywhere (a dynamic method, a profiler, a
//! dump) decodes alike. Registers, memory, and operands in the common form
//! (`Registers`, `Memory`, `Operands`) aren't here: MSIL computes on a
//! stack, with up to 65,535 arguments and locals.
//!
//! Malformed code gives errors, never a panic.
//!
//! # Evidence
//!
//! Covers every ECMA-335 opcode: decoding, control flow, IL text, and encoding.
//! Leaves out: method bodies' headers and exception clauses, and what
//! tokens name (turbonop-clr's), registers, memory, and operands in the
//! common form (above), and MSIL in `turbonop-isa-any`.
//!
//! Its oracles, and how they're checked:
//!
//! - System.Reflection.Emit's `OpCodes`: `tests/it/reflection.rs` (CI,
//!   `opcodes_match_reflection_emit`) checks every opcode's value, name,
//!   and operand type against testdata/clr/opcodes.txt, which
//!   tools/clr/ClrDump.cs writes.
//! - System.Reflection.Metadata's disassembly, through ClrDump: turbonop-dump's
//!   `tests/it/dotnet.rs` (CI) dumps testdata/clr's fixtures, every method's
//!   IL as this crate writes it, line for line against ClrDump's committed
//!   output (private: the IL of 4,420 managed files dumped the same before
//!   and after this crate was split from turbonop-clr; see #141).
//! - The unit tests (CI): operands, damage, IL text, flow and `switch`
//!   tables, and the table's consistency.
//! - Round trips (`tests/it/encode.rs`, CI): every opcode with
//!   representative operands, exactly, canonically, moved, and with its
//!   fixups; short branches widened; every instruction of testdata/clr's
//!   assemblies, and of System.Private.CoreLib where .NET 10.0.15 is
//!   installed, exactly. turbonop-isa-code's tests disassemble and
//!   assemble testdata/clr's method bodies, and relax `br.s` to `br`.
//! - Damage: the `msil-encode` fuzz target (bytes decoded, encoded back,
//!   and built again); and the `clr` fuzz target (every method body's IL decoded and
//!   written), its fixed findings replayed by apps/fuzz's `regressions`
//!   test (CI).

#![no_std]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

mod decode;
mod encode;
mod isa;
mod machine;
#[cfg(feature = "metadata")]
mod metadata;
mod opcode;

pub use decode::{
    DecodeFailure, EncodedInstruction, Error, Instructions, MAX_HEAD, Operand, decode,
    instructions, label, switch_targets,
};
pub use encode::Field;
pub use isa::{Context, Msil, Syntax};
pub use machine::{MachineInstruction, MachineOperand};
#[cfg(feature = "metadata")]
pub use metadata::MetadataNames;
pub use opcode::{OPCODE_COUNT, Opcode, OperandKind};

#[cfg(doc)]
use turbonop_isa::{Format, Isa};
