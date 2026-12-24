//! Machine instructions: MSIL instructions as values that can be built,
//! changed, and encoded ([`turbonop_isa::Encode`]).
//!
//! A [`MachineInstruction`] is its [`EncodedInstruction`] (its opcode and
//! operand's bytes) and the references its bytes can't say: a branch's
//! target (an address, a label), or a token, argument or local given
//! otherwise than by its own number (a symbol's, for a linker to give).
//! A `switch` holds its targets, boxed: the only allocation.

use alloc::boxed::Box;
use alloc::vec::Vec;

use turbonop_isa::{ArgumentIndex, EncodeError, LocalIndex, MetadataToken, Reference, Referent};

use crate::decode::{EncodedInstruction, MAX_HEAD, Operand};
use crate::opcode::{Opcode, OperandKind};

/// The operand of a [`MachineInstruction`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MachineOperand {
    /// None.
    None,
    /// A metadata token (`Referent::Token`), an argument
    /// (`Referent::Argument`) or a local (`Referent::Local`), each its own
    /// number ([`Reference::index`]) or a reference to resolve; a branch's
    /// target (an address: a label's, the image's plus an offset).
    Reference(Reference),
    /// An integer (`ldc.i4.s`'s, `ldc.i4`'s, `ldc.i8`'s, `unaligned.`'s,
    /// `no.`'s).
    Immediate(i64),
    /// An `ldc.r4`'s bits.
    Float32(u32),
    /// An `ldc.r8`'s bits.
    Float64(u64),
    /// A `switch`'s number of targets (they are
    /// [`MachineInstruction::targets`]).
    Switch(u32),
}

impl From<Reference> for MachineOperand {
    #[inline]
    fn from(r: Reference) -> Self {
        MachineOperand::Reference(r)
    }
}

/// An index or token ([`Reference::index`]).
impl From<Referent> for MachineOperand {
    #[inline]
    fn from(r: Referent) -> Self {
        MachineOperand::Reference(Reference::index(r))
    }
}

/// An MSIL instruction as a value: its opcode and operand.
///
/// Its bytes are its head's as it encodes (a token, argument or local its
/// own number; a branch's offset 0, as it depends on where it's encoded),
/// its operand read from them when asked. Its reference is its operand's,
/// where the bytes can't say it all (a branch's target; a token given by a
/// symbol). A short branch (`br.s`) whose target is out of a byte's
/// reach encodes as its long form (`br`); a long one stays long. A
/// `switch` holds its targets; one decoded without its method's
/// [`Context`](crate::Context) doesn't know them, and doesn't encode.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MachineInstruction {
    pub(crate) instruction: EncodedInstruction,
    pub(crate) reference: Option<Reference>,
    /// A `switch`'s targets (`None`: not known).
    pub(crate) targets: Option<Box<[Reference]>>,
}

impl MachineInstruction {
    /// `opcode` with `operand`.
    ///
    /// # Errors
    ///
    /// [`EncodeError::InvalidOperands`]: an operand the opcode doesn't
    /// take (a reference of another kind: a local's for an argument's
    /// opcode; a `switch`, which [`switch`](Self::switch) builds);
    /// [`EncodeError::OutOfRange`]: one past its field (an `ldarg.s` of
    /// argument 256, an `ldc.i4.s` of 128).
    pub fn new(opcode: Opcode, operand: MachineOperand) -> Result<Self, EncodeError> {
        build(opcode, operand)
    }

    /// A `switch` to `targets`.
    pub fn switch(targets: &[Reference]) -> Self {
        let opcode = Opcode::SWITCH;
        let count = u32::try_from(targets.len()).unwrap_or(u32::MAX);
        let mut head = [0u8; 5];
        head[0] = 0x45;
        head[1..].copy_from_slice(&count.to_le_bytes());
        let len = 5u32.saturating_add(count.saturating_mul(4));
        MachineInstruction {
            instruction: EncodedInstruction::from_head(opcode, &head, len),
            reference: None,
            targets: Some(targets.into()),
        }
    }

    /// Its opcode.
    #[inline]
    pub fn opcode(&self) -> Opcode {
        self.instruction.opcode()
    }

    /// Its operand.
    pub fn operand(&self) -> MachineOperand {
        if let Some(r) = self.reference {
            return MachineOperand::Reference(r);
        }
        match self.instruction.operand() {
            Operand::None => MachineOperand::None,
            Operand::Var(n) => {
                MachineOperand::Reference(Reference::index(variable(self.opcode(), u32::from(n))))
            }
            Operand::Int(v) => MachineOperand::Immediate(v),
            Operand::Float32(v) => MachineOperand::Float32(v),
            Operand::Float64(v) => MachineOperand::Float64(v),
            // (A branch's target is always its reference.)
            Operand::Branch(_) => MachineOperand::None,
            Operand::Switch(n) => MachineOperand::Switch(n),
            Operand::Token(t) => {
                MachineOperand::Reference(Reference::index(Referent::Token(MetadataToken(t))))
            }
        }
    }

    /// A `switch`'s targets (none if it isn't one, or they aren't known).
    #[inline]
    pub fn targets(&self) -> &[Reference] {
        self.targets.as_deref().unwrap_or_default()
    }

    /// Its operand set to `operand`.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new)'s.
    pub fn set_operand(&mut self, operand: MachineOperand) -> Result<(), EncodeError> {
        *self = build(self.opcode(), operand)?;
        Ok(())
    }

    /// A `switch`'s targets set to `targets`.
    ///
    /// # Errors
    ///
    /// [`EncodeError::InvalidOperands`]: it isn't a `switch`.
    pub fn set_targets(&mut self, targets: &[Reference]) -> Result<(), EncodeError> {
        if self.opcode().operand() != OperandKind::Switch {
            return Err(EncodeError::InvalidOperands);
        }
        *self = Self::switch(targets);
        Ok(())
    }

    /// Its head's bytes as it encodes (a branch's offset 0).
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        self.instruction.bytes()
    }
}

impl core::fmt::Debug for MachineInstruction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut d = f.debug_struct("MachineInstruction");
        d.field("opcode", &self.opcode())
            .field("operand", &self.operand());
        if self.opcode().operand() == OperandKind::Switch {
            d.field("targets", &self.targets);
        }
        d.finish()
    }
}

/// An argument's or a local's referent, as `opcode` says.
pub(crate) fn variable(opcode: Opcode, n: u32) -> Referent {
    match opcode.value() {
        // ldloc.s, ldloca.s, stloc.s, ldloc, ldloca, stloc
        0x11..=0x13 | 0xFE0C..=0xFE0E => Referent::Local(LocalIndex(n)),
        _ => Referent::Argument(ArgumentIndex(n)),
    }
}

/// `r`'s own number, if it is one where `expected` is the referent such a
/// number would be (an index or token of the right kind, no addend).
fn own(r: &Reference, expected: impl Fn(u32) -> Referent) -> Result<Option<u32>, EncodeError> {
    match r.referent.number() {
        Some(n) if expected(n) != r.referent => Err(EncodeError::InvalidOperands),
        Some(n) if r.addend == 0 && r.own_value().is_some() => Ok(Some(n)),
        _ => Ok(None),
    }
}

fn build(opcode: Opcode, operand: MachineOperand) -> Result<MachineInstruction, EncodeError> {
    let kind = opcode.operand();
    let invalid = EncodeError::InvalidOperands;
    let out = EncodeError::OutOfRange { operand: 0 };
    let mut head = [0u8; MAX_HEAD];
    let value = opcode.value();
    let mut at = opcode.encoded_len();
    if at == 2 {
        head[0] = 0xFE;
    }
    #[allow(clippy::cast_possible_truncation)] // (Its last byte.)
    {
        head[at - 1] = value as u8;
    }
    let mut reference = None;
    let mut put = |bytes: &[u8]| {
        head[at..at + bytes.len()].copy_from_slice(bytes);
        at += bytes.len();
    };
    match (kind, operand) {
        (OperandKind::None, MachineOperand::None) => {}
        (OperandKind::ShortVar | OperandKind::Var, MachineOperand::Reference(r)) => {
            let n = own(&r, |n| variable(opcode, n))?;
            let n = match n {
                Some(n) => n,
                None => {
                    reference = Some(r);
                    0
                }
            };
            if kind == OperandKind::ShortVar {
                put(&[u8::try_from(n).map_err(|_| out)?]);
            } else {
                put(&u16::try_from(n).map_err(|_| out)?.to_le_bytes());
            }
        }
        (OperandKind::ShortI, MachineOperand::Immediate(v)) => {
            put(&i8::try_from(v).map_err(|_| out)?.to_le_bytes());
        }
        (OperandKind::I, MachineOperand::Immediate(v)) => {
            put(&i32::try_from(v).map_err(|_| out)?.to_le_bytes());
        }
        (OperandKind::I8, MachineOperand::Immediate(v)) => put(&v.to_le_bytes()),
        (OperandKind::ShortR, MachineOperand::Float32(v)) => put(&v.to_le_bytes()),
        (OperandKind::R, MachineOperand::Float64(v)) => put(&v.to_le_bytes()),
        (OperandKind::ShortBrTarget | OperandKind::BrTarget, MachineOperand::Reference(r)) => {
            // (Its offset is written as it encodes.)
            reference = Some(r);
            put(&[0; 4][..kind.size()]);
        }
        (k, MachineOperand::Reference(r)) if k.is_token() => {
            let t = own(&r, |n| Referent::Token(MetadataToken(n)))?;
            if t.is_none() {
                reference = Some(r);
            }
            put(&t.unwrap_or(0).to_le_bytes());
        }
        _ => return Err(invalid),
    }
    Ok(MachineInstruction {
        #[allow(clippy::cast_possible_truncation)] // (At most `MAX_HEAD`.)
        instruction: EncodedInstruction::from_head(opcode, &head[..at], at as u32),
        reference,
        targets: None,
    })
}

/// Its targets, collected (for a decoded `switch`).
pub(crate) fn targets(t: impl Iterator<Item = Reference>) -> Box<[Reference]> {
    t.collect::<Vec<_>>().into_boxed_slice()
}
