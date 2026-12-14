//! A small instruction set with short and long jumps (so that assembling
//! relaxes), an absolute immediate (so that it relocates), and bytes that
//! don't decode: `90` nop; `C3` ret; `EB d8` jmp short; `E9 d32` jmp
//! near; `B8 i32` mov eax, imm32.

use turbonop_isa::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Op {
    Nop,
    Return,
    Jump,
    Move,
}

impl Opcode for Op {
    const COUNT: u32 = 4;
    fn index(self) -> u32 {
        self as u32
    }
    fn mnemonic(self) -> &'static str {
        ["nop", "ret", "jmp", "mov"][self as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Insn {
    bytes: [u8; 5],
    len: u8,
}

#[derive(Clone, Debug)]
pub(crate) struct Mini;

fn op(i: &Insn) -> Op {
    match i.bytes[0] {
        0x90 => Op::Nop,
        0xC3 => Op::Return,
        0xEB | 0xE9 => Op::Jump,
        _ => Op::Move,
    }
}

fn target(i: &Insn, address: u64) -> u64 {
    let next = address.wrapping_add(u64::from(i.len));
    let d = if i.bytes[0] == 0xEB {
        i64::from(i.bytes[1] as i8)
    } else {
        i64::from(i32::from_le_bytes([
            i.bytes[1], i.bytes[2], i.bytes[3], i.bytes[4],
        ]))
    };
    next.wrapping_add_signed(d)
}

impl Isa for Mini {
    type EncodedInstruction = Insn;
    type Opcode = Op;
    type Context = ();
    const MIN_LENGTH: usize = 1;
    const MAX_LENGTH: usize = 5;
    const ALIGNMENT: usize = 1;

    fn context(&self, _: &[u8], _: u64) {}

    fn decode(&self, _: &(), bytes: &[u8], _: u64) -> Result<Insn, DecodeError> {
        let first = *bytes.first().ok_or(DecodeError::Truncated { needed: 1 })?;
        let len: u8 = match first {
            0x90 | 0xC3 => 1,
            0xEB => 2,
            0xE9 | 0xB8 => 5,
            _ => return Err(DecodeError::Undefined),
        };
        let b = bytes
            .get(..usize::from(len))
            .ok_or(DecodeError::Truncated { needed: len })?;
        let mut i = Insn { bytes: [0; 5], len };
        i.bytes[..usize::from(len)].copy_from_slice(b);
        Ok(i)
    }

    fn bytes(i: &Insn) -> &[u8] {
        &i.bytes[..usize::from(i.len)]
    }

    fn opcode(i: &Insn) -> Op {
        op(i)
    }

    fn flow(&self, _: &(), i: &Insn, address: u64) -> ControlFlow {
        match op(i) {
            Op::Jump => ControlFlow::new(FlowKind::Jump, Target::Direct(target(i, address))),
            Op::Return => ControlFlow::RETURN,
            _ => ControlFlow::NEXT,
        }
    }

    fn attributes(&self, _: &Insn) -> Attributes {
        Attributes::NONE
    }
}

/// A constant, or a reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Value {
    Immediate(i32),
    Reference(Reference),
}

/// Mini's machine instructions. A jump's `long`: encoded near even if a
/// short one reaches (an encoding choice; default: the shortest that
/// does).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Machine {
    Nop,
    Return,
    Jump { target: Reference, long: bool },
    Move(Value),
}

impl Machine {
    pub(crate) fn jump(target: Reference) -> Self {
        Machine::Jump {
            target,
            long: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Field {
    Relative32,
    Absolute32,
}

impl Encode for Mini {
    type MachineInstruction = Machine;
    type Field = Field;

    fn machine_instruction<S: Symbolizer + ?Sized>(
        &self,
        _: &(),
        i: &Insn,
        place: u64,
        symbols: &S,
    ) -> Machine {
        match op(i) {
            Op::Nop => Machine::Nop,
            Op::Return => Machine::Return,
            Op::Jump => Machine::Jump {
                target: symbols.address(target(i, place)),
                long: i.bytes[0] == 0xE9,
            },
            Op::Move => {
                let v = i32::from_le_bytes([i.bytes[1], i.bytes[2], i.bytes[3], i.bytes[4]]);
                Machine::Move(match symbols.number(place + 1, i64::from(v)) {
                    Some(r) => Value::Reference(r),
                    None => Value::Immediate(v),
                })
            }
        }
    }

    fn encode<R: Resolver + ?Sized, F: FnMut(Fixup<Field>)>(
        &self,
        _: &(),
        m: &Machine,
        place: u64,
        resolver: &R,
        out: &mut [u8],
        mut fixups: F,
    ) -> Result<Insn, EncodeError> {
        let mut i = Insn {
            bytes: [0; 5],
            len: 1,
        };
        match m {
            Machine::Nop => i.bytes[0] = 0x90,
            Machine::Return => i.bytes[0] = 0xC3,
            Machine::Jump { target, long } => {
                if target.relation != Relation::Address || target.part != Part::Whole {
                    return Err(EncodeError::InvalidOperands);
                }
                let value = resolver.value(target);
                let short = value
                    .filter(|_| !long)
                    .and_then(|t| i8::try_from(t.wrapping_sub(place as i64 + 2)).ok());
                if let Some(d) = short {
                    i.bytes[..2].copy_from_slice(&[0xEB, d as u8]);
                    i.len = 2;
                } else {
                    i.bytes[0] = 0xE9;
                    i.len = 5;
                    let field = Fixup {
                        offset: 1,
                        field: Field::Relative32,
                        operand: 0,
                        reference: *target,
                    };
                    match value {
                        Some(t) => {
                            let d = i32::try_from(t.wrapping_sub(place as i64 + 5))
                                .map_err(|_| EncodeError::OutOfRange { operand: 0 })?;
                            i.bytes[1..5].copy_from_slice(&d.to_le_bytes());
                        }
                        None => fixups(field),
                    }
                }
            }
            Machine::Move(v) => {
                i.bytes[0] = 0xB8;
                i.len = 5;
                let n = match v {
                    Value::Immediate(n) => *n,
                    Value::Reference(r) => {
                        fixups(Fixup {
                            offset: 1,
                            field: Field::Absolute32,
                            operand: 0,
                            reference: *r,
                        });
                        match resolver.value(r) {
                            Some(n) => i32::try_from(n)
                                .map_err(|_| EncodeError::OutOfRange { operand: 0 })?,
                            None => 0,
                        }
                    }
                };
                i.bytes[1..5].copy_from_slice(&n.to_le_bytes());
            }
        }
        let n = usize::from(i.len);
        out.get_mut(..n)
            .ok_or(EncodeError::Truncated {
                needed: u32::from(i.len),
            })?
            .copy_from_slice(&i.bytes[..n]);
        Ok(i)
    }

    fn patch(
        &self,
        fixup: &Fixup<Field>,
        place: u64,
        value: i64,
        bytes: &mut [u8],
    ) -> Result<(), EncodeError> {
        let v = match fixup.field {
            Field::Relative32 => value.wrapping_sub(place as i64 + 5),
            Field::Absolute32 => value,
        };
        let v = i32::try_from(v).map_err(|_| EncodeError::OutOfRange { operand: 0 })?;
        bytes
            .get_mut(1..5)
            .ok_or(EncodeError::Truncated { needed: 5 })?
            .copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    fn padding(&self, _: &(), out: &mut [u8]) -> Result<(), EncodeError> {
        out.fill(0x90);
        Ok(())
    }

    fn lengths(&self, _: &(), m: &Machine) -> Lengths {
        match m {
            Machine::Nop | Machine::Return => Lengths::exactly(1),
            Machine::Jump { long: true, .. } | Machine::Move(_) => Lengths::exactly(5),
            Machine::Jump { long: false, .. } => Lengths {
                shortest: 2,
                longest: 5,
            },
        }
    }
}
