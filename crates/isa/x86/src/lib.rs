//! An x86 and x86-64 instruction decoder and encoder.
//!
//! [`decode`] turns bytes into an [`EncodedInstruction`]: a compact, `Copy`
//! value (28 bytes) holding its bytes, the opcode table form it decoded
//! as, and what the parse found (where its opcode, ModRM, SIB, and
//! displacement are; its operand and address sizes; its prefixes'
//! fields). Its [`Operand`]s are read from its bytes when asked for
//! ([`EncodedInstruction::operands`], up to five, by value). Nothing is
//! allocated, and an instruction refers to nothing outside itself, so
//! callers can decode on demand and discard the results.
//!
//! [`X86`] implements [`turbonop_isa::Encode`]: an instruction as a
//! [`MachineInstruction`] (a [`Mnemonic`], typed [`MachineOperand`]s with
//! a [`Number`] (a constant or a [`turbonop_isa::Reference`]) wherever
//! the instruction holds one, decorations, and [`EncodingChoices`]), and
//! back to bytes: exactly as decoded (redundant prefixes, REX and REX2,
//! VEX's three bytes, bits no operand reads, displacement widths, the
//! form among equals), or canonically, as LLVM's assembler encodes it
//! (checked by `examples/llvm_encode.rs`, and against Intel XED where
//! they differ), in the configured mode for the configured CPU.
//! References a resolver doesn't know, and absolute ones, are
//! [`turbonop_isa::Fixup`]s of a [`Field`] (`Relative32`, `RipRelative`,
//! `Displacement`, `Immediate`, `MemoryOffset`, far pointers' parts).
//!
//! The opcode tables live in `tables/*.txt`, in a compact notation based on
//! the Intel SDM's opcode maps; `tools/isa-gen` compiles them.
//!
//! [`format`] renders instructions in the MASM-style syntax of Microsoft's
//! `dumpbin /disasm`.
//!
//! [`EncodedInstruction::accesses`] says what an instruction reads and writes: each
//! operand's [`Access`], its implicit operands (`rdx` for `mul`, the stack for
//! `push`), and its [`Flags`]; [`EncodedInstruction::written_registers`] is the
//! complete set of registers it may write, as a [`RegisterSet`]. The data comes
//! from `tables/access.rules` and is checked against Intel XED.
//!
//! # CPUs
//!
//! [`decode`] decodes for the default [`Features`]: every instruction of
//! the 16-, 32-, and 64-bit modes from the 8086 to APX, AVX10.2, AMX, and
//! AMD's (3DNow!, XOP, FMA4, TBM, SEV-SNP), as `dumpbin` decodes them,
//! and the ones `dumpbin` doesn't know (`ud0`, `ud1`, `salc`, `mcommit`,
//! Knights Landing's and Knights Mill's). [`decode_with`] decodes for an
//! [`X86`]: a mode and a CPU's [`Features`], from a [`CpuModel`] (the
//! 8086, 80186, 80286, 80386, 80486, Pentium, P6, Pentium 4, the x86-64
//! psABI's levels v1 to v4, and Intel XED's chip models) or named.
//! An instruction the CPU doesn't have is [`DecodeError::Unsupported`],
//! or what the same bytes are on it:
//!
//! - the 8086: `0F` is `pop cs`, `60`-`6F` are `70`-`7F`, `C0`/`C1` and
//!   `C8`/`C9` are `C2`/`C3` and `CA`/`CB`, `F1` is `lock`, and `64`-`67`
//!   aren't prefixes (Ken Shirriff's analysis of its microcode; NASM);
//! - the 80286's `loadall286` (`0F 05`) and the 80386's `loadall` (`0F
//!   07`), `umov` (`0F 10`-`13`, 80386 and 80486), the 80386 B0's `ibts`
//!   and `xbts`, the early 80486's `cmpxchg` at `0F A6`/`A7` (NASM's
//!   instruction table, BSD-licensed);
//! - `ud0` without a ModRM byte before the Pentium 4 and on Atom (XED);
//! - an F3 or F2 form the CPU lacks is the form without the prefix
//!   (`lzcnt` is `rep bsr`, `endbr64` a `nop`);
//! - VIA PadLock (XED) and Cyrix's system-management and debugging
//!   instructions (NASM), off by default: the default decodes their bytes
//!   as `ibts`/`xbts`, VMX, MMX, and the `0F 38`/`0F 3A` maps.
//!
//! Every form belongs to one of Intel XED's ISA sets ([`IsaSet`],
//! [`EncodedInstruction::isa_set`]), checked against XED's for every
//! sample of the tests; `tables/isa-sets.txt` says which features each
//! needs, from XED's CPUID data, and `tables/cpus.txt` which features each
//! model has, from XED's chip models (`tools/x86/xedisa.py` writes both).

#![no_std]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

mod access;
mod assignment;
mod cpu;
mod decode;
mod encode;
pub mod format;
mod instruction;
mod isa;
mod machine;
mod operand;
mod register;
#[allow(dead_code)]
mod spec;

#[allow(clippy::all)]
mod tables {
    use crate::spec::{AccessSpec, Entry, Imp, ImpKind, Loc, OpSpec, Size, Tuple, attr};
    include!("generated/tables.rs");

    impl Mnemonic {
        /// The mnemonic's name, in lowercase.
        pub fn name(self) -> &'static str {
            MNEMONIC_NAMES[self as usize]
        }
    }

    /// How many mnemonics there are.
    pub(crate) const MNEMONIC_COUNT: usize = MNEMONIC_NAMES.len();
}

pub use access::{Access, FlagAccess, Flags, OperandAccess, OperandAccesses, RegisterSet};
pub use cpu::{CpuModel, Feature, Features, IsaSet, UnknownName};
pub use decode::{DecodeError, MAX_LENGTH, Mode, decode, decode_with};
pub use encode::Field;
pub use instruction::{EncodedInstruction, Encoding, Operands, Rounding, prefix};
pub use isa::{Syntax, X86};
pub use machine::{
    EncodingChoices, ImmediateOperand, MAX_OPERANDS, MachineInstruction, MachineOperand,
    MachineOperands, MemoryOperand, Number,
};
pub use operand::{Immediate, Memory, MemorySize, Operand, Relative};
pub use register::{Register, RegisterClass};
pub use tables::Mnemonic;

/// The number of opcode table forms (for tests and table tools).
#[doc(hidden)]
pub fn form_count() -> usize {
    tables::ORIGINS.len()
}

/// Where opcode table form `form` came from: `file:line mnemonic operands`
/// (for tests and table tools).
#[doc(hidden)]
pub fn form_origin(form: u16) -> Option<&'static str> {
    tables::ORIGINS.get(usize::from(form)).copied()
}

/// Whether opcode table form `form` decodes with the default features (in
/// some variant of it; for tests and table tools).
#[doc(hidden)]
pub fn form_is_default(form: u16) -> bool {
    let default = Features::default();
    tables::ENTRIES.get(usize::from(form)).is_some_and(|e| {
        tables::ISA_ROWS[usize::from(e.isa & crate::spec::ISA_ROW)]
            .iter()
            .any(|&s| default.supports(IsaSet::from_index(s)))
    })
}
