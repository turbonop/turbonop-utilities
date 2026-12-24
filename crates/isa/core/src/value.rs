//! What instructions compute: each write's value, as an expression over
//! what the registers and memory held before the instruction. The first
//! slice of the instruction sets' semantics: enough to follow constants
//! and addresses through registers (an address built in two instructions,
//! a register holding the image's base, a jump through a computed
//! register), and to say where each written value comes from.

use crate::memory::MemoryAccess;

/// One operand of a [`Value`]'s expression.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Term<R> {
    /// What a register held before the instruction.
    Register(R),
    /// A constant that isn't an address (an immediate; an upper part
    /// shifted into place, as `lui` has it).
    Constant(i64),
    /// An address computed from the instruction's own (`adr`'s, `pcaddi`'s,
    /// x86's `lea` from RIP): moving the instruction moves it.
    Address(u64),
    /// An address's upper part computed from the instruction's own, which
    /// the instructions after complete (`adrp`'s page; `auipc`'s, RISC-V's
    /// `%pcrel_hi`; `pcalau12i`'s): moving the instruction moves it, but
    /// it's no address of anything itself.
    UpperPart(u64),
}

/// A binary operator, of two [`Term`]s, in the destination's width. A
/// shift's amount is less than the width (instruction sets differ on
/// larger ones: none lists a shift whose amount may not be).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BinaryOperator {
    /// `a + b`.
    Add,
    /// `a - b`.
    Subtract,
    /// `a & b`.
    And,
    /// `a | b`.
    Or,
    /// `a ^ b`.
    Xor,
    /// `a << b`.
    ShiftLeft,
    /// `a >> b`, zeros shifted in.
    ShiftRightLogical,
    /// `a >> b`, the sign shifted in.
    ShiftRightArithmetic,
    /// `a * b`, its low bits.
    Multiply,
}

/// A value an instruction computes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Value<R> {
    /// A term, as it is (a move, a constant, an address).
    Term(Term<R>),
    /// A binary operator of two terms.
    Binary(BinaryOperator, Term<R>, Term<R>),
    /// `into`, but its `width` bits from bit `offset` replaced by `value`'s
    /// low ones (ARM64's `movk`, 32-bit ARM's `movt`).
    Insert {
        /// What the other bits are of.
        into: Term<R>,
        /// The bits put in.
        value: Term<R>,
        /// The first bit replaced.
        offset: u8,
        /// How many.
        width: u8,
    },
    /// A memory operand's address, not what's there (x86's `lea`).
    AddressOf(MemoryAccess<R>),
    /// What memory holds at a memory operand's address (a load): its
    /// size's worth, zero-extended to the destination unless the
    /// assignment says it's sign-extended.
    Load(MemoryAccess<R>),
}

/// Where an instruction writes a [`Value`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Destination<R> {
    /// A register.
    Register(R),
    /// Memory (a store: the value's low bytes, the access's size).
    Memory(MemoryAccess<R>),
    /// The program counter: an indirect jump's or call's target (where
    /// its [`ControlFlow`](crate::ControlFlow) says
    /// [`Target::Indirect`](crate::Target::Indirect)), before the
    /// instruction set aligns it (RISC-V's `jalr` clears its bit 0; ARM's
    /// selects Thumb by it).
    Pc,
}

/// One write of an instruction, and the value it writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Assignment<R> {
    /// Where it writes.
    pub destination: Destination<R>,
    /// What.
    pub value: Value<R>,
    /// The value is computed in this many bits, then sign-extended to the
    /// destination's width (RISC-V's `addiw`'s 32, MIPS's `addiu`'s on
    /// MIPS64); `None`, in the destination's.
    pub sign_extended_from: Option<u8>,
}

impl<R> Assignment<R> {
    /// `value` written to `destination`, in its width.
    pub const fn new(destination: Destination<R>, value: Value<R>) -> Self {
        Self {
            destination,
            value,
            sign_extended_from: None,
        }
    }

    /// The value computed in `bits` bits, sign-extended.
    #[must_use]
    pub const fn sign_extended_from(mut self, bits: u8) -> Self {
        self.sign_extended_from = Some(bits);
        self
    }
}
