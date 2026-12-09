//! Machine instructions: A32 and T32 instructions as values that can be
//! built, changed, and encoded ([`turbonop_isa::Encode`]).
//!
//! A [`MachineInstruction`] is an [`Opcode`] (an encoding of Arm's
//! specification), its operands ([`MachineOperand`]s: typed, with a
//! [`Reference`] for a branch's or literal's target, and for MOVW's and
//! MOVT's 16 bits where a relocation fills them), and its [`Encoding`]:
//! what the operands leave open, as bits that differ from the canonical
//! encoding, and for T32, whether the 32-bit form is used where the
//! 16-bit one would do.
//!
//! T32's 16- and 32-bit forms of an instruction are one machine
//! instruction, of the 32-bit form's opcode: which is encoded is the
//! encoder's choice (the 16-bit one where it does the same in its place:
//! inside or outside an IT block, which changes whether some set the
//! flags; its label in reach). So are ADR's adding and subtracting forms:
//! one machine instruction, of the adding form's opcode.

use turbonop_isa::{EncodeError, Reference};

use crate::encode::{self, Source};
use crate::operand::{Register, RegisterList, RegisterRange, Shift, ShiftKind};
use crate::{Condition, EncodedInstruction, Opcode, opcodes, partner};

/// The most operands an instruction has.
pub const MAX_OPERANDS: usize = crate::tables::MAX_SPECS;

/// An operand of a [`MachineInstruction`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MachineOperand {
    /// A register.
    Register(Register),
    /// An immediate, as the architecture defines it (a modified
    /// immediate's value, unsigned; a bitfield's width; a scaled offset's
    /// bytes).
    Immediate(i64),
    /// A condition.
    Condition(Condition),
    /// A shift of the register before it by an amount.
    Shift(Shift),
    /// A shift of the register before it by a register's low byte.
    RegisterShift(ShiftKind, Register),
    /// A list of general-purpose registers.
    List(RegisterList),
    /// Consecutive floating-point registers.
    Registers(RegisterRange),
    /// Whether the base register is written back (`!`).
    Writeback(bool),
    /// Whether the index register is subtracted (`-`).
    Subtract(bool),
    /// An address the instruction computes from its own: a branch's
    /// target (a reference to T32 code carries the Thumb bit: its value is
    /// odd), a literal's, ADR's.
    Address(Reference),
    /// MOVW's or MOVT's 16 bits, a reference's value's low or high half
    /// (its part says which). Always a fixup: an image relocates it.
    Reference(Reference),
    /// An operand the encoding holds as bits (Advanced SIMD's data types,
    /// sizes, scalars, alignments; options; the bits no operand names).
    Field(u32),
}

impl From<Register> for MachineOperand {
    #[inline]
    fn from(r: Register) -> Self {
        MachineOperand::Register(r)
    }
}

impl From<i64> for MachineOperand {
    #[inline]
    fn from(v: i64) -> Self {
        MachineOperand::Immediate(v)
    }
}

impl From<Condition> for MachineOperand {
    #[inline]
    fn from(c: Condition) -> Self {
        MachineOperand::Condition(c)
    }
}

impl From<Shift> for MachineOperand {
    #[inline]
    fn from(s: Shift) -> Self {
        MachineOperand::Shift(s)
    }
}

impl From<RegisterList> for MachineOperand {
    #[inline]
    fn from(l: RegisterList) -> Self {
        MachineOperand::List(l)
    }
}

/// A blank operand slot.
pub(crate) const BLANK: MachineOperand = MachineOperand::Field(0);

/// How a machine instruction is encoded where its operands leave a choice.
/// `Default`: canonical (as LLVM's assembler encodes it).
///
/// A preference: where it no longer holds (an edit changed the operands
/// so that these bits change their meaning), the canonical encoding is
/// used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Encoding {
    /// The bits the word (of the form it is held in: see
    /// [`MachineInstruction::is_narrow`]) differs from the canonical
    /// encoding of its operands in.
    pub toggled: u32,
    /// T32: the 32-bit form, where the 16-bit one would do.
    pub wide: bool,
}

/// An A32 or T32 instruction as a value: its opcode, operands, and
/// encoding choices. See [`turbonop_isa::Encode`].
///
/// It holds an encoded form, not its operands: a T32 one's 16-bit form
/// where it has one, else its own; the field of its reference, if it has
/// one, holding 0 (a distance of 0, MOVW's and MOVT's 16 bits 0). Operands
/// are read from it when asked. At most one operand is a reference.
///
/// Two are equal when their opcodes, operands, and encoding choices are
/// (whichever form each holds).
#[derive(Clone, Copy)]
pub struct MachineInstruction {
    pub(crate) reference: Option<Reference>,
    /// The form held.
    pub(crate) instruction: EncodedInstruction,
    /// Which of its operands (of the form held) the reference is.
    pub(crate) referring: u8,
    /// [`IN_IT`], [`WIDE`].
    pub(crate) flags: u8,
}

const _: () = assert!(size_of::<MachineInstruction>() == 48);

/// The 16-bit form held is the one for inside an IT block (where it
/// differs: its flag-setting).
pub(crate) const IN_IT: u8 = 1;
/// The 32-bit form is chosen.
pub(crate) const WIDE: u8 = 2;

impl MachineInstruction {
    /// `opcode` with `operands` (in the order of its encoding's template;
    /// the bits no template operand names, its last, may be left out),
    /// encoded canonically: a T32 instruction in 16 bits where it can be
    /// (outside an IT block; else inside one), a reference with its field
    /// 0.
    ///
    /// # Errors
    ///
    /// [`EncodeError::InvalidOperands`]: the opcode takes no such operands
    /// (or they encode another's); [`EncodeError::OutOfRange`] and
    /// [`EncodeError::Misaligned`]: an operand that doesn't fit its field.
    pub fn new(opcode: Opcode, operands: &[MachineOperand]) -> Result<Self, EncodeError> {
        encode::canonical_form(opcode, operands, Encoding::default())
    }

    /// Its opcode: a T32 instruction's 32-bit form's, where it has one.
    #[inline]
    pub fn opcode(&self) -> Opcode {
        let held = self.instruction.opcode;
        let opcode = if held.is_narrow() {
            partner(held, self.flags & IN_IT != 0).map_or(held, |(wide, _)| wide)
        } else {
            held
        };
        match opcode {
            opcodes::ADR_A2 => opcodes::ADR_A1,
            opcodes::ADR_T2 => opcodes::ADR_T3,
            o => o,
        }
    }

    /// Whether the form it holds is a 16-bit T32 one.
    #[inline]
    pub fn is_narrow(&self) -> bool {
        self.instruction.opcode.is_narrow()
    }

    /// The form it holds (its reference's field 0).
    #[inline]
    pub fn held(&self) -> EncodedInstruction {
        self.instruction
    }

    /// The 16-bit form's map to the 32-bit one's operands, if it holds
    /// one that has a 32-bit form.
    #[inline]
    pub(crate) fn map(&self) -> Option<&'static [Source]> {
        let held = self.instruction.opcode;
        if !held.is_narrow() {
            return None;
        }
        partner(held, self.flags & IN_IT != 0).map(|(_, map)| map)
    }

    /// Its operands.
    pub fn operands(&self) -> MachineOperands {
        let held = encode::held_operands(self);
        match self.map() {
            Some(map) => encode::widened(&held, map),
            None => held,
        }
    }

    /// Operand `index`.
    #[inline]
    pub fn operand(&self, index: usize) -> Option<MachineOperand> {
        self.operands().get(index).copied()
    }

    /// Operand `index` set to `operand`: the operands encoded again, with
    /// its encoding choices where they still hold. Unchanged if they don't
    /// encode.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new)'s; [`EncodeError::InvalidOperands`] if it has
    /// no operand `index`.
    pub fn set_operand(
        &mut self,
        index: usize,
        operand: MachineOperand,
    ) -> Result<(), EncodeError> {
        let mut operands = self.operands();
        *operands
            .as_mut_slice()
            .get_mut(index)
            .ok_or(EncodeError::InvalidOperands)? = operand;
        self.set_operands(&operands)
    }

    /// Its operands replaced by `operands` (of the same opcode), as
    /// [`set_operand`](Self::set_operand).
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new)'s.
    pub fn set_operands(&mut self, operands: &[MachineOperand]) -> Result<(), EncodeError> {
        let encoding = self.encoding();
        *self = encode::canonical_form(self.opcode(), operands, encoding)
            .or_else(|_| encode::canonical_form(self.opcode(), operands, Encoding::default()))?;
        Ok(())
    }

    /// Its reference, if it has one, and which operand that is.
    #[inline]
    pub fn reference(&self) -> Option<(usize, Reference)> {
        let r = self.reference?;
        let held = usize::from(self.referring);
        let index = match self.map() {
            Some(map) => map
                .iter()
                .position(|s| *s == Source::Narrow(self.referring))
                .unwrap_or(held),
            None => held,
        };
        Some((index, r))
    }

    /// How it's encoded where there is a choice. (Found by encoding its
    /// operands: not free.)
    pub fn encoding(&self) -> Encoding {
        Encoding {
            toggled: encode::toggled(self),
            wide: self.flags & WIDE != 0,
        }
    }

    /// The same operands encoded with these choices, where they hold (the
    /// canonical encoding where they don't: [`Encoding::default`] makes it
    /// canonical).
    pub fn set_encoding(&mut self, encoding: Encoding) {
        let operands = self.operands();
        if let Ok(m) = encode::canonical_form(self.opcode(), &operands, encoding)
            .or_else(|_| encode::canonical_form(self.opcode(), &operands, Encoding::default()))
        {
            *self = m;
        }
    }
}

impl PartialEq for MachineInstruction {
    fn eq(&self, other: &Self) -> bool {
        if self.instruction == other.instruction
            && self.reference == other.reference
            && self.referring == other.referring
            && self.flags == other.flags
        {
            return true;
        }
        self.opcode() == other.opcode()
            && self.reference() == other.reference()
            && self.flags & WIDE == other.flags & WIDE
            && self.operands() == other.operands()
            && self.encoding() == other.encoding()
    }
}

impl Eq for MachineInstruction {}

impl core::hash::Hash for MachineInstruction {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.opcode().hash(state);
        self.reference.hash(state);
    }
}

impl core::fmt::Debug for MachineInstruction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MachineInstruction")
            .field("opcode", &self.opcode().name())
            .field("operands", &&*self.operands())
            .field("held", &self.instruction)
            .field("flags", &self.flags)
            .finish()
    }
}

/// A [`MachineInstruction`]'s operands: a slice (`Deref`), and a value of
/// its own.
#[derive(Clone, Copy)]
pub struct MachineOperands {
    pub(crate) operands: [MachineOperand; MAX_OPERANDS],
    pub(crate) len: u8,
}

impl MachineOperands {
    pub(crate) const EMPTY: MachineOperands = MachineOperands {
        operands: [BLANK; MAX_OPERANDS],
        len: 0,
    };

    /// The operands.
    #[inline]
    pub fn as_slice(&self) -> &[MachineOperand] {
        self.operands.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// The operands, to change (and give to
    /// [`MachineInstruction::set_operands`]).
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [MachineOperand] {
        self.operands
            .get_mut(..usize::from(self.len))
            .unwrap_or(&mut [])
    }

    /// `o` added at the end (if there's room).
    #[inline]
    pub(crate) fn push(&mut self, o: MachineOperand) {
        if let Some(slot) = self.operands.get_mut(usize::from(self.len)) {
            *slot = o;
            self.len += 1;
        }
    }
}

impl core::ops::Deref for MachineOperands {
    type Target = [MachineOperand];

    #[inline]
    fn deref(&self) -> &[MachineOperand] {
        self.as_slice()
    }
}

impl core::ops::DerefMut for MachineOperands {
    #[inline]
    fn deref_mut(&mut self) -> &mut [MachineOperand] {
        self.as_mut_slice()
    }
}

impl core::fmt::Debug for MachineOperands {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl PartialEq for MachineOperands {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for MachineOperands {}

impl PartialEq<[MachineOperand]> for MachineOperands {
    #[inline]
    fn eq(&self, other: &[MachineOperand]) -> bool {
        self.as_slice() == other
    }
}

impl<const N: usize> PartialEq<[MachineOperand; N]> for MachineOperands {
    #[inline]
    fn eq(&self, other: &[MachineOperand; N]) -> bool {
        self.as_slice() == other
    }
}
