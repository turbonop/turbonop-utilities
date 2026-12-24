//! The interface every instruction set's decoder implements, so that tools
//! (sweeps, control-flow graphs, cross-references, fingerprints, listings,
//! and later decompilers, lifters, and rewriters) are written once, over
//! any instruction set, rather than once per instruction set.
//!
//! # Shape
//!
//! [`Isa`] is the core every instruction set implements: decoding, an
//! instruction's length and [`Opcode`], how control leaves it
//! ([`ControlFlow`]), and its [`Attributes`]. A value of an `Isa` is a
//! *configured* decoder (its mode, features, byte order), built once and
//! asked about many instructions. Capabilities beyond the core are
//! separate traits, which an instruction set implements when they mean
//! something for it:
//!
//! - [`Registers`]: the registers each instruction reads and writes,
//!   explicitly and implicitly, as the instruction set's own typed
//!   [`Register`]s.
//! - [`Memory`]: the memory each instruction reads and writes, its
//!   address as base, index, displacement ([`MemoryAccess`]).
//! - [`Operands`]: its operands, in a common typed form ([`Operand`]),
//!   each instruction set's richer form staying its own crate's.
//! - [`Format`]: its text, as a stream of classified tokens
//!   ([`TokenSink`]), names supplied by the caller ([`Names`]).
//! - [`Assignments`]: what each instruction computes: each write's value,
//!   as an expression over the registers and memory before it
//!   ([`Assignment`]): constants and addresses followed through
//!   registers, the sources of what it writes.
//!
//! - [`Encode`]: instructions as machine instructions, values that can be built
//!   and changed, and back: each number that names something a
//!   [`Reference`] (see [Encoding](#encoding)).
//!
//! A tool asks for the capabilities it needs (`fn xrefs<I: Isa +
//! Memory>`), and works with every instruction set that has them.
//!
//! # Performance
//!
//! Everything here is monomorphized: generic tools are compiled once per
//! instruction set, with no dynamic dispatch per instruction. A caller
//! that picks the instruction set at run time does so once per buffer,
//! not per instruction. Nothing here allocates; per-instruction lists
//! (accesses, operands) are iterators. Opcodes, registers, and features
//! are numbers: no string is compared at run time; strings are made only
//! as text is formatted.
//!
//! # Instructions and addresses
//!
//! An instruction is a small `Copy` value that holds its bytes as they
//! were encoded, and reads its operands from them when asked: decoding
//! and re-encoding it gives the same bytes, and a caller may reinterpret
//! them. It doesn't hold its address: what depends on where it is (a
//! branch's target, a PC-relative address) is asked with the address.
//!
//! An instruction longer than [`Isa::MAX_LENGTH`] (MSIL's `switch`, its
//! table of targets after it) holds its head (its opcode and the table's
//! length): [`Isa::bytes`] are those, [`Isa::len`] is its whole length,
//! and what the rest says (the targets) is in the [`Isa::Context`], from
//! the scan of the function's code.
//!
//! # Encoding
//!
//! An [`Encode`] instruction set has *machine instructions*: an instruction as a
//! value (its opcode, its typed operands, its encoding choices), with no
//! bytes and no place. Where an instruction's number names something (a
//! branch's target, a PC-relative datum, an absolute address a
//! relocation covers, an index, a token), its machine instruction holds a
//! [`Reference`] instead: what it names ([`Referent`], strongly typed),
//! and which value of it ([`Relation`], [`Part`]). A [`Symbolizer`] says
//! what numbers name as instructions become machine instructions; a [`Resolver`]
//! gives references' values as machine instructions become instructions, and what
//! it can't is a [`Fixup`]. [`Numeric`] does both with addresses as
//! numbers. With the feature `testing` on, the module `testing` checks an
//! instruction set's round trips.
//!
//! # Context
//!
//! Some instruction sets decode differently by what precedes an
//! instruction: WebAssembly's branches name enclosing blocks, whose ends
//! are known only from the whole function; a Thumb IT block makes the
//! instructions after it conditional. [`Isa::Context`] is what a scan of
//! a function's code finds, made once ([`Isa::context`]) and passed to
//! each query. For an instruction set that needs none, it is `()`: free.

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

mod attributes;
mod encode;
mod error;
mod flow;
mod format;
mod memory;
mod operand;
mod reference;
mod register;
#[cfg(feature = "testing")]
pub mod testing;
mod value;

pub use attributes::Attributes;
pub use encode::{Encode, EncodeError, Fixup, Lengths, Numeric, Resolver, Symbolizer, Unresolved};
pub use error::DecodeError;
pub use flow::{ControlFlow, Delay, FlowKind, Target};
pub use format::{Names, Naming, TokenKind, TokenSink, Unnamed};
pub use memory::{Base, Extend, Index, MemoryAccess, Offset, Update};
pub use operand::{Immediate, Operand};
pub use reference::{
    ArgumentIndex, Certainty, ConstantIndex, DataId, DataSegmentIndex, ElementSegmentIndex,
    FieldIndex, FunctionIndex, GlobalIndex, ImportId, Label, LocalIndex, MemoryIndex,
    MetadataToken, Part, Reference, Referent, Relation, SectionId, StringIndex, SymbolId,
    TableIndex, TagIndex, TlsAccess, TypeIndex,
};
pub use register::{Access, BitSet, Bits, OtherBits, Register, RegisterAccess, RegisterSet};
pub use value::{Assignment, BinaryOperator, Destination, Term, Value};

use core::fmt::Debug;
use core::hash::Hash;

/// An instruction set's opcode: which instruction (and which encoding
/// of it) an instruction is. A number (an enum), never a string; its
/// [`mnemonic`](Opcode::mnemonic) is for text alone.
pub trait Opcode: Copy + Eq + Ord + Hash + Debug + Send + Sync + 'static {
    /// The number of opcodes ([`index`](Opcode::index) is less).
    const COUNT: u32;

    /// Its number: dense, from 0, for tables indexed by opcode.
    fn index(self) -> u32;

    /// Its name, as text shows it.
    fn mnemonic(self) -> &'static str;
}

/// An instruction set's decoder, configured (mode, features, byte order):
/// the core every instruction set implements.
pub trait Isa: Clone + Send + Sync + 'static {
    /// A decoded instruction: a small `Copy` value holding its bytes.
    type EncodedInstruction: Copy + Eq + Hash + Debug + Send + Sync + 'static;

    /// Which instruction an instruction is.
    type Opcode: Opcode;

    /// What a scan of a function finds that decoding needs (see the
    /// crate's documentation); `()` for most instruction sets.
    type Context: Clone + Debug + Default + Send + Sync;

    /// The fewest bytes an instruction has.
    const MIN_LENGTH: usize;

    /// The most bytes an instruction has (an instruction's head, for an
    /// instruction set with longer ones: see the crate's documentation).
    const MAX_LENGTH: usize;

    /// The alignment instructions start at: where to try next when bytes
    /// don't decode.
    const ALIGNMENT: usize;

    /// The context of the function whose code is `code`, at `address`:
    /// for an instruction set whose `Context` is `()`, nothing (and no
    /// work). A best effort: what doesn't decode is passed over.
    fn context(&self, code: &[u8], address: u64) -> Self::Context;

    /// The instruction at the start of `bytes` (more may follow), which is
    /// at `address`.
    ///
    /// # Errors
    ///
    /// [`DecodeError`]: `bytes` ends before the instruction does, or no
    /// instruction is encoded so (or one is, but not in this
    /// configuration).
    fn decode(
        &self,
        cx: &Self::Context,
        bytes: &[u8],
        address: u64,
    ) -> Result<Self::EncodedInstruction, DecodeError>;

    /// The instruction's bytes, as encoded (its head, for one longer than
    /// [`MAX_LENGTH`](Isa::MAX_LENGTH)).
    fn bytes(i: &Self::EncodedInstruction) -> &[u8];

    /// Its length in bytes (all of them, for one longer than
    /// [`MAX_LENGTH`](Isa::MAX_LENGTH)).
    #[inline]
    fn len(i: &Self::EncodedInstruction) -> usize {
        Self::bytes(i).len()
    }

    /// Which instruction it is.
    fn opcode(i: &Self::EncodedInstruction) -> Self::Opcode;

    /// How control leaves it, at `address`.
    fn flow(&self, cx: &Self::Context, i: &Self::EncodedInstruction, address: u64) -> ControlFlow;

    /// The targets of a multi-way jump ([`Target::Table`]: a `switch`, a
    /// `br_table`), each given to `f`; nothing for any other instruction.
    #[inline]
    fn table_targets(
        &self,
        _cx: &Self::Context,
        _i: &Self::EncodedInstruction,
        _address: u64,
        _f: &mut dyn FnMut(u64),
    ) {
    }

    /// Where the data at `address`, inside the code `cx` is of, ends, if
    /// that is known to be data and not an instruction (a literal pool's
    /// word, which code before it loads; a jump table): what goes through
    /// code in order goes on from there. `None` for most instruction sets,
    /// which keep no data in code.
    #[inline]
    fn data_end(&self, _cx: &Self::Context, _address: u64) -> Option<u64> {
        None
    }

    /// What it does beyond its registers, memory, and control flow.
    fn attributes(&self, i: &Self::EncodedInstruction) -> Attributes;
}

/// The registers instructions read and write.
pub trait Registers: Isa {
    /// A register, as the instruction set names it.
    type Register: Register;

    /// A set of registers, by storage: [`BitSet`] of enough words.
    type RegisterSet: RegisterSet<Self::Register>;

    /// Every register `i` (at `address`) reads or writes, explicit
    /// operands and implicit ones (flags, the stack pointer, a call's
    /// link register), each once.
    fn register_accesses(
        &self,
        cx: &Self::Context,
        i: &Self::EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = RegisterAccess<Self::Register>>;

    /// The registers `i` may read, and those it may write.
    #[inline]
    fn register_sets(
        &self,
        cx: &Self::Context,
        i: &Self::EncodedInstruction,
        address: u64,
    ) -> (Self::RegisterSet, Self::RegisterSet) {
        let mut reads = Self::RegisterSet::default();
        let mut writes = Self::RegisterSet::default();
        for a in self.register_accesses(cx, i, address) {
            if a.access.may_read() {
                reads.insert(a.register);
            }
            if a.access.may_write() {
                writes.insert(a.register);
            }
        }
        (reads, writes)
    }
}

/// The memory instructions read and write.
pub trait Memory: Registers {
    /// Every access to memory `i` (at `address`) makes: its operands' and
    /// its implicit ones (a push's, a call's, a string instruction's).
    fn memory_accesses(
        &self,
        cx: &Self::Context,
        i: &Self::EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = MemoryAccess<Self::Register>>;
}

/// Instructions' operands, in a form common to every instruction set.
pub trait Operands: Registers {
    /// `i`'s (at `address`) explicit operands, in the order the
    /// instruction set's manual gives them.
    fn operands(
        &self,
        cx: &Self::Context,
        i: &Self::EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = Operand<Self::Register>>;
}

/// What instructions compute.
pub trait Assignments: Memory {
    /// The writes of `i` (at `address`) whose values are known, each
    /// once, with its value as the instruction set defines it: only
    /// writes it makes whenever it runs (not a conditional move's, nor a
    /// predicated instruction's). A write it makes that isn't listed is of
    /// a value not modeled (unknown); a register a listed write is to is
    /// in its write set ([`Registers::register_sets`]).
    fn assignments(
        &self,
        cx: &Self::Context,
        i: &Self::EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = Assignment<Self::Register>>;

    /// [`assignments`](Assignments::assignments), and those a predicated
    /// instruction (32-bit ARM's, under a condition) makes when its
    /// condition holds: the values it may leave, for who looks for what
    /// code can refer to and not for what is always so.
    fn possible_assignments(
        &self,
        cx: &Self::Context,
        i: &Self::EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = Assignment<Self::Register>> {
        self.assignments(cx, i, address)
    }
}

/// Instructions as text.
pub trait Format: Isa {
    /// The syntaxes the text can be in (`Default`: the one most used, or
    /// most like the platform's own tools').
    type Syntax: Copy + Eq + Debug + Default + Send + Sync;

    /// Writes `i` (at `address`) to `out` in `syntax`: its mnemonic, then
    /// its operands; names (of addresses, of indices) from `names`.
    fn format<S: TokenSink + ?Sized, N: Names + ?Sized>(
        &self,
        cx: &Self::Context,
        i: &Self::EncodedInstruction,
        address: u64,
        syntax: Self::Syntax,
        names: &N,
        out: &mut S,
    );
}
