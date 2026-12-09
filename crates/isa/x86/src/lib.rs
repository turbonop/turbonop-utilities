//! An x86 and x86-64 instruction decoder.
//!
//! [`decode`] turns bytes into an [`EncodedInstruction`]: a compact, `Copy` value
//! holding the mnemonic, up to five [`Operand`]s, and the prefixes and
//! EVEX decorations that matter. Nothing is allocated, and an instruction
//! refers to nothing outside itself, so callers can decode on demand and
//! discard the results.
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

#![no_std]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

mod access;
mod assignment;
mod cpu;
mod decode;
pub mod format;
mod instruction;
mod isa;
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
pub use instruction::{EncodedInstruction, Encoding, Rounding, prefix};
pub use isa::{Syntax, X86};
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
