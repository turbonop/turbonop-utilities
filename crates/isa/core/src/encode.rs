//! Encoding: machine instructions (instructions as values that can be
//! built and changed) back to encoded instructions and their bytes.

use core::fmt::{self, Debug};
use core::hash::Hash;

use crate::Isa;
use crate::reference::{Reference, Referent, Relation};

/// Instructions as values that can be built, changed, and encoded.
///
/// An encoded instruction ([`Isa::EncodedInstruction`]) is its bytes, at a
/// place. A [`MachineInstruction`](Encode::MachineInstruction) is what it
/// means: its opcode, its operands (the instruction set's own, typed; a
/// [`Reference`] wherever a number names something), and how it's encoded
/// where there is a choice. It has no bytes and no place: it encodes
/// anywhere.
///
/// - [`machine_instruction`](Encode::machine_instruction): an encoded
///   instruction, at a place, as a machine instruction; a [`Symbolizer`]
///   says what its numbers name.
/// - [`encode`](Encode::encode): a machine instruction, at a place, as an
///   encoded instruction; a [`Resolver`] gives its references' values,
///   and what it can't give is a [`Fixup`].
///
/// A decoded instruction's machine instruction, encoded at its place with
/// its references resolved as they were, gives its bytes exactly
/// (redundant prefixes, padded LEB128s, non-preferred forms, should-be
/// bits: its encoding choices keep them). One built by hand, its choices
/// left default, encodes canonically.
pub trait Encode: Isa {
    /// An instruction as a value: its opcode, operands, and encoding
    /// choices.
    type MachineInstruction: Clone + Eq + Hash + Debug + Send + Sync;

    /// Where in an instruction a reference's value goes, and how: the
    /// instruction set's own kinds (a branch's 26 bits, a page's 21, a
    /// RIP-relative displacement), which the format crates map to their
    /// relocation types.
    type Field: Copy + Eq + Hash + Debug + Send + Sync;

    /// `i`, at `place`, as a machine instruction: what its numbers name, `symbols`
    /// says (a relocation at a field, the referent at a target).
    fn machine_instruction<S: Symbolizer + ?Sized>(
        &self,
        cx: &Self::Context,
        i: &Self::EncodedInstruction,
        place: u64,
        symbols: &S,
    ) -> Self::MachineInstruction;

    /// `op` encoded at `place`, its bytes written to the start of `out`
    /// (all of them: MSIL's `switch` table too). A reference `resolver`
    /// gives a value encodes; one it doesn't is encoded as 0 and given to
    /// `fixups`, as is an absolute reference whatever its value (an image
    /// needs its base relocation).
    ///
    /// # Errors
    ///
    /// [`EncodeError`]: `out` is too short; no encoding of the opcode takes
    /// these operands; an operand doesn't fit its field, or isn't aligned
    /// as it requires; or the configuration (mode, features) lacks the
    /// instruction.
    fn encode<R: Resolver + ?Sized, F: FnMut(Fixup<Self::Field>)>(
        &self,
        cx: &Self::Context,
        op: &Self::MachineInstruction,
        place: u64,
        resolver: &R,
        out: &mut [u8],
        fixups: F,
    ) -> Result<Self::EncodedInstruction, EncodeError>;

    /// Writes `value` (what its reference's value turned out to be, as a
    /// [`Resolver`] gives it) into `fixup`'s field of the instruction at
    /// `place` whose bytes are `bytes`: as `encode` would have.
    ///
    /// # Errors
    ///
    /// [`EncodeError`]: the value doesn't fit the field, or isn't aligned
    /// as it requires; `bytes` is too short.
    fn patch(
        &self,
        fixup: &Fixup<Self::Field>,
        place: u64,
        value: i64,
        bytes: &mut [u8],
    ) -> Result<(), EncodeError>;

    /// Writes `out.len()` bytes that do nothing (the fewest instructions:
    /// multi-byte NOPs on x86, `nop`s on fixed-width sets).
    ///
    /// # Errors
    ///
    /// [`EncodeError::Unsupported`]: the length can't be padded so (not a
    /// multiple of the instruction size).
    fn padding(&self, cx: &Self::Context, out: &mut [u8]) -> Result<(), EncodeError>;

    /// The lengths `op` may encode to, as its references resolve (a
    /// `jmp`'s 2 to 5): for relaxation.
    fn lengths(&self, cx: &Self::Context, op: &Self::MachineInstruction) -> Lengths;
}

/// A reference an encoding couldn't resolve (or one an image must
/// relocate): where it is, and what.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Fixup<F> {
    /// Its field's first byte, from the instruction's start.
    pub offset: u32,
    /// Its field.
    pub field: F,
    /// Which of the machine instruction's operands it is.
    pub operand: u8,
    /// What it refers to.
    pub reference: Reference,
}

/// The lengths a machine instruction may encode to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Lengths {
    /// The fewest bytes.
    pub shortest: u32,
    /// The most.
    pub longest: u32,
}

impl Lengths {
    /// Always `n` bytes.
    #[inline]
    pub const fn exactly(n: u32) -> Self {
        Lengths {
            shortest: n,
            longest: n,
        }
    }
}

/// Why a machine instruction didn't encode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EncodeError {
    /// The output is shorter than the encoding: at least `needed` bytes.
    Truncated {
        /// How many bytes, at least.
        needed: u32,
    },
    /// No encoding of the opcode takes these operands (their kinds,
    /// widths, register classes, a combination the instruction set
    /// forbids, a reference whose relation or part the field can't hold).
    InvalidOperands,
    /// Operand `operand`'s value doesn't fit its field (a branch too far,
    /// an immediate too wide).
    OutOfRange {
        /// Which operand.
        operand: u8,
    },
    /// Operand `operand`'s value isn't aligned as its field requires.
    Misaligned {
        /// Which operand.
        operand: u8,
    },
    /// Encodable, but not in this configuration (a feature is off, the
    /// mode lacks it).
    Unsupported,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::Truncated { needed } => {
                write!(f, "output too short ({needed} bytes needed)")
            }
            EncodeError::InvalidOperands => f.write_str("no encoding takes these operands"),
            EncodeError::OutOfRange { operand } => write!(f, "operand {operand} out of range"),
            EncodeError::Misaligned { operand } => write!(f, "operand {operand} misaligned"),
            EncodeError::Unsupported => {
                f.write_str("instruction not supported in this configuration")
            }
        }
    }
}

impl core::error::Error for EncodeError {}

/// Says what a decoded instruction's numbers name: supplied by the layer
/// that has the container's relocations and symbols.
pub trait Symbolizer {
    /// The reference the number in a field holds, if it's one: `at` is the
    /// field's first byte's place, `value` what the field holds (an
    /// implicit addend, an address, a constant). A relocation there says
    /// so; failing one, the symbolizer may infer it
    /// ([`Certainty::Inferred`](crate::Certainty::Inferred)). `None`: a
    /// constant.
    fn number(&self, at: u64, value: i64) -> Option<Reference>;

    /// What an address an instruction computes from its own (a branch's
    /// target, a PC-relative datum's) refers to.
    fn address(&self, address: u64) -> Reference;
}

/// Gives references' values, where known.
pub trait Resolver {
    /// `reference`'s value: its referent's as its relation says, plus its
    /// addend (its part is the encoder's to take); `None` if not known
    /// yet. An address is in the space of the place a machine instruction is
    /// encoded at.
    fn value(&self, reference: &Reference) -> Option<i64>;
}

/// Addresses as numbers: the image at 0 and nothing else known. Every
/// address an instruction computes is the image's, plus it; no field's
/// number is a reference; and only the image's addresses resolve.
/// Decoding and encoding with it round-trips any instruction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Numeric;

impl Symbolizer for Numeric {
    #[inline]
    fn number(&self, _: u64, _: i64) -> Option<Reference> {
        None
    }

    #[inline]
    #[allow(clippy::cast_possible_wrap)] // An address's bits.
    fn address(&self, address: u64) -> Reference {
        Reference::address(Referent::Image, address as i64)
    }
}

impl Resolver for Numeric {
    #[inline]
    fn value(&self, reference: &Reference) -> Option<i64> {
        match (reference.referent, reference.relation) {
            (Referent::Image, Relation::Address | Relation::ImageRelative) => {
                Some(reference.addend)
            }
            _ => None,
        }
    }
}

/// Resolves nothing: every reference is a fixup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Unresolved;

impl Resolver for Unresolved {
    #[inline]
    fn value(&self, _: &Reference) -> Option<i64> {
        None
    }
}
