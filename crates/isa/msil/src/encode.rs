//! Encoding: machine instructions back to bytes ([`turbonop_isa::Encode`]).

use turbonop_isa::{Encode, EncodeError, Fixup, Lengths, Reference, Resolver, Symbolizer};

use crate::decode::{EncodedInstruction, MAX_HEAD};
use crate::isa::{Context, Msil};
use crate::machine::{MachineInstruction, targets};
use crate::opcode::OperandKind;

/// Where in an MSIL instruction a reference's value goes (a fixup's offset
/// says where it starts).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Field {
    /// A short branch's signed byte: its target's address less `next`
    /// bytes past the instruction's start (the next instruction's).
    Branch8 {
        /// Where the offset counts from, from the instruction's start.
        next: u32,
    },
    /// A long branch's (or a `switch` target's) 32-bit offset, likewise.
    Branch32 {
        /// Where the offset counts from, from the instruction's start.
        next: u32,
    },
    /// A metadata token's 4 bytes.
    Token,
    /// An argument's or local's number, one byte.
    Variable8,
    /// An argument's or local's number, two bytes.
    Variable16,
}

impl Field {
    /// Its bytes.
    #[inline]
    pub fn width(self) -> u32 {
        match self {
            Field::Branch8 { .. } | Field::Variable8 => 1,
            Field::Variable16 => 2,
            Field::Branch32 { .. } | Field::Token => 4,
        }
    }
}

/// Writes `value` (a target's address for a branch, from `place`) into
/// `field` at the start of `bytes`.
fn put(
    field: Field,
    place: u64,
    value: i64,
    bytes: &mut [u8],
    operand: u8,
) -> Result<(), EncodeError> {
    let out = EncodeError::OutOfRange { operand };
    let to = bytes
        .get_mut(..field.width() as usize)
        .ok_or(EncodeError::Truncated {
            needed: field.width(),
        })?;
    #[allow(clippy::cast_possible_wrap)] // An address's bits.
    let from = |next: u32| (place.wrapping_add(u64::from(next))) as i64;
    match field {
        Field::Branch8 { next } => {
            let d = i8::try_from(value.wrapping_sub(from(next))).map_err(|_| out)?;
            to.copy_from_slice(&d.to_le_bytes());
        }
        Field::Branch32 { next } => {
            let d = i32::try_from(value.wrapping_sub(from(next))).map_err(|_| out)?;
            to.copy_from_slice(&d.to_le_bytes());
        }
        Field::Token => to.copy_from_slice(&u32::try_from(value).map_err(|_| out)?.to_le_bytes()),
        Field::Variable8 => {
            to.copy_from_slice(&u8::try_from(value).map_err(|_| out)?.to_le_bytes());
        }
        Field::Variable16 => {
            to.copy_from_slice(&u16::try_from(value).map_err(|_| out)?.to_le_bytes());
        }
    }
    Ok(())
}

/// Whether a branch from `place` (its next instruction `next` bytes on)
/// reaches `target` in a byte.
#[allow(clippy::cast_possible_wrap)] // An address's bits.
fn reaches(place: u64, next: u32, target: i64) -> bool {
    i8::try_from(target.wrapping_sub(place.wrapping_add(u64::from(next)) as i64)).is_ok()
}

impl Encode for Msil {
    type MachineInstruction = MachineInstruction;
    type Field = Field;

    /// Its operand: a branch's target as `symbols.address` says; a
    /// token's as `symbols.number` says (at the token's first byte), else
    /// itself (`Referent::Token`); an argument or local by its number; a
    /// `switch`'s targets from `cx` (the scan of its method's code; with a
    /// context not of its code, it knows none, and doesn't encode).
    #[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)] // Addresses' bits.
    fn machine_instruction<S: Symbolizer + ?Sized>(
        &self,
        cx: &Context,
        i: &EncodedInstruction,
        place: u64,
        symbols: &S,
    ) -> MachineInstruction {
        let opcode = i.opcode();
        let kind = opcode.operand();
        let mut m = MachineInstruction {
            instruction: *i,
            reference: None,
            targets: None,
        };
        let at = opcode.encoded_len();
        match kind {
            OperandKind::ShortBrTarget | OperandKind::BrTarget => {
                let target = i.branch_target(place as i64).unwrap_or(0);
                m.reference = Some(symbols.address(target as u64));
                let mut head = [0u8; MAX_HEAD];
                head[..at].copy_from_slice(&i.bytes()[..at]);
                m.instruction =
                    EncodedInstruction::from_head(opcode, &head[..i.len() as usize], i.len());
            }
            OperandKind::Switch => {
                if let Some(t) = cx.switch_targets(place) {
                    m.targets = Some(targets(t.iter().map(|&a| symbols.address(a))));
                }
            }
            k if k.is_token() => {
                let Some(&token) = i.bytes().get(at..).and_then(|b| b.first_chunk::<4>()) else {
                    return m;
                };
                let value = u32::from_le_bytes(token);
                let own = Reference::index(turbonop_isa::Referent::Token(
                    turbonop_isa::MetadataToken(value),
                ));
                if let Some(r) = symbols.number(place.wrapping_add(at as u64), i64::from(value))
                    && r != own
                {
                    m.reference = Some(r);
                    let mut head = [0u8; MAX_HEAD];
                    head[..at].copy_from_slice(&i.bytes()[..at]);
                    m.instruction = EncodedInstruction::from_head(opcode, &head[..at + 4], i.len());
                }
            }
            _ => {}
        }
        m
    }

    #[allow(clippy::cast_possible_wrap)] // Addresses' bits.
    fn encode<R: Resolver + ?Sized, F: FnMut(Fixup<Field>)>(
        &self,
        _: &Context,
        m: &MachineInstruction,
        place: u64,
        resolver: &R,
        out: &mut [u8],
        mut fixups: F,
    ) -> Result<EncodedInstruction, EncodeError> {
        let mut opcode = m.opcode();
        let kind = opcode.operand();
        if kind == OperandKind::Switch {
            let Some(t) = &m.targets else {
                // Its targets not known.
                return Err(EncodeError::InvalidOperands);
            };
            let len = m.instruction.len();
            let to = out
                .get_mut(..len as usize)
                .ok_or(EncodeError::Truncated { needed: len })?;
            to[..5].copy_from_slice(m.bytes());
            let field = Field::Branch32 { next: len };
            for (k, r) in t.iter().enumerate() {
                #[allow(clippy::cast_possible_truncation)] // (Within `len`.)
                let offset = 5 + 4 * k as u32;
                let at = &mut to[offset as usize..];
                match resolver.value(r) {
                    Some(v) => put(field, place, v, at, 0)?,
                    None => {
                        at[..4].fill(0);
                        fixups(Fixup {
                            offset,
                            field,
                            operand: 0,
                            reference: *r,
                        });
                    }
                }
            }
            return Ok(m.instruction);
        }
        let Some(r) = m.reference else {
            let bytes = m.bytes();
            out.get_mut(..bytes.len())
                .ok_or(EncodeError::Truncated {
                    needed: m.instruction.len(),
                })?
                .copy_from_slice(bytes);
            return Ok(m.instruction);
        };
        let value = resolver.value(&r).or_else(|| r.own_value());
        let at = opcode.encoded_len();
        // (1 or 2.)
        let head = if at == 2 { 2u32 } else { 1 };
        let mut field = match kind {
            OperandKind::ShortBrTarget => Field::Branch8 { next: 2 },
            OperandKind::BrTarget => Field::Branch32 { next: 5 },
            OperandKind::ShortVar => Field::Variable8,
            OperandKind::Var => Field::Variable16,
            _ => Field::Token,
        };
        // A short branch out of reach: its long form.
        if let (Field::Branch8 { next }, Some(v)) = (field, value)
            && !reaches(place, next, v)
            && let Some(long) = opcode.long_form()
        {
            opcode = long;
            field = Field::Branch32 { next: 5 };
        }
        let len = head + field.width();
        let to = out
            .get_mut(..len as usize)
            .ok_or(EncodeError::Truncated { needed: len })?;
        to[..at].copy_from_slice(&m.bytes()[..at]);
        #[allow(clippy::cast_possible_truncation)] // (Its last byte.)
        {
            to[at - 1] = opcode.value() as u8;
        }
        match value {
            Some(v) => put(field, place, v, &mut to[at..], 0)?,
            None => {
                to[at..].fill(0);
                fixups(Fixup {
                    offset: head,
                    field,
                    operand: 0,
                    reference: r,
                });
            }
        }
        Ok(EncodedInstruction::from_head(opcode, to, len))
    }

    fn patch(
        &self,
        fixup: &Fixup<Field>,
        place: u64,
        value: i64,
        bytes: &mut [u8],
    ) -> Result<(), EncodeError> {
        let to = bytes
            .get_mut(fixup.offset as usize..)
            .ok_or(EncodeError::Truncated {
                needed: fixup.offset + fixup.field.width(),
            })?;
        put(fixup.field, place, value, to, fixup.operand)
    }

    /// `nop`s.
    fn padding(&self, _: &Context, out: &mut [u8]) -> Result<(), EncodeError> {
        out.fill(0x00);
        Ok(())
    }

    /// A short branch's 2 bytes, or its long form's 5; any other's own.
    fn lengths(&self, _: &Context, m: &MachineInstruction) -> Lengths {
        let len = m.instruction.len();
        if m.opcode().long_form().is_some() {
            Lengths {
                shortest: len,
                longest: 5,
            }
        } else {
            Lengths::exactly(len)
        }
    }
}
