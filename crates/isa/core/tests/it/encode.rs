//! Encoding, through the toy instruction set: its machine instructions,
//! references, fixups, and every round-trip check `testing` has.

use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::*;

use crate::toy::{Insn, Toy};

/// A number a field holds: a constant, or a reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Value {
    Immediate(i64),
    Reference(Reference),
}

/// The toy's machine instructions. `ignored`: the bits of `add`'s and
/// `ld`'s register byte no register is in (an encoding choice: kept so the
/// round trip is exact).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Machine {
    Nop,
    Add {
        a: u8,
        b: u8,
        ignored: u8,
    },
    Jump(Reference),
    BranchZero(Reference),
    Return,
    Load {
        a: u8,
        b: u8,
        displacement: Value,
        ignored: u8,
    },
}

/// The toy's fields: a branch's 8-bit offset from the next instruction,
/// and a load's 8-bit displacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Field {
    Relative8,
    Displacement8,
}

fn fits_i8(v: i64) -> Option<u8> {
    i8::try_from(v).ok().map(|v| v as u8)
}

impl Toy {
    fn length(m: &Machine) -> u8 {
        match m {
            Machine::Nop | Machine::Return => 1,
            Machine::Add { .. } | Machine::Jump(_) | Machine::BranchZero(_) => 2,
            Machine::Load { .. } => 3,
        }
    }

    /// What `field` holds for `value` (a reference's value), in an
    /// instruction at `place`.
    fn field_value(field: Field, place: u64, value: i64, operand: u8) -> Result<u8, EncodeError> {
        let v = match field {
            Field::Relative8 => value.wrapping_sub(place.wrapping_add(2) as i64),
            Field::Displacement8 => value,
        };
        fits_i8(v).ok_or(EncodeError::OutOfRange { operand })
    }
}

impl Encode for Toy {
    type MachineInstruction = Machine;
    type Field = Field;

    fn machine_instruction<S: Symbolizer + ?Sized>(
        &self,
        cx: &(),
        i: &Insn,
        place: u64,
        symbols: &S,
    ) -> Machine {
        let b = i.bytes;
        let (a, r) = (b[1] >> 4 & 7, b[1] & 7);
        let ignored = b[1] & 0x88;
        match Toy::opcode(i) {
            crate::toy::Op::Nop => Machine::Nop,
            crate::toy::Op::Return => Machine::Return,
            crate::toy::Op::Add => Machine::Add { a, b: r, ignored },
            op @ (crate::toy::Op::Jump | crate::toy::Op::BranchZero) => {
                let target = self.flow(cx, i, place).direct_target().unwrap_or_default();
                let reference = symbols.address(target);
                if op == crate::toy::Op::Jump {
                    Machine::Jump(reference)
                } else {
                    Machine::BranchZero(reference)
                }
            }
            crate::toy::Op::Load => {
                let d = i64::from(b[2] as i8);
                let displacement = match symbols.number(place + 2, d) {
                    Some(r) => Value::Reference(r),
                    None => Value::Immediate(d),
                };
                Machine::Load {
                    a,
                    b: r,
                    displacement,
                    ignored,
                }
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
        let len = Toy::length(m);
        let mut bytes = [0u8; 3];
        let registers = |a: u8, b: u8, ignored: u8| {
            if a > 7 || b > 7 || ignored & !0x88 != 0 {
                return Err(EncodeError::InvalidOperands);
            }
            Ok(a << 4 | b | ignored)
        };
        // A reference: its field's value if it resolves, else a fixup (and
        // an absolute one is a fixup however it resolves).
        let mut reference = |r: &Reference, field: Field, offset: u32, operand: u8| {
            if r.part != Part::Whole {
                return Err(EncodeError::InvalidOperands);
            }
            let absolute = field == Field::Displacement8;
            if !absolute && r.relation != Relation::Address {
                return Err(EncodeError::InvalidOperands);
            }
            let value = resolver.value(r);
            if value.is_none() || absolute {
                fixups(Fixup {
                    offset,
                    field,
                    operand,
                    reference: *r,
                });
            }
            match value {
                Some(v) => Toy::field_value(field, place, v, operand),
                None => Ok(0),
            }
        };
        match m {
            Machine::Nop => bytes[0] = 0,
            Machine::Return => bytes[0] = 4,
            Machine::Add { a, b, ignored } => {
                bytes[0] = 1;
                bytes[1] = registers(*a, *b, *ignored)?;
            }
            Machine::Jump(r) | Machine::BranchZero(r) => {
                bytes[0] = if matches!(m, Machine::Jump(_)) { 2 } else { 3 };
                bytes[1] = reference(r, Field::Relative8, 1, 0)?;
            }
            Machine::Load {
                a,
                b,
                displacement,
                ignored,
            } => {
                bytes[0] = 5;
                bytes[1] = registers(*a, *b, *ignored)?;
                bytes[2] = match displacement {
                    Value::Immediate(d) => {
                        fits_i8(*d).ok_or(EncodeError::OutOfRange { operand: 1 })?
                    }
                    Value::Reference(r) => reference(r, Field::Displacement8, 2, 1)?,
                };
            }
        }
        let n = usize::from(len);
        out.get_mut(..n)
            .ok_or(EncodeError::Truncated {
                needed: u32::from(len),
            })?
            .copy_from_slice(&bytes[..n]);
        Ok(Insn { bytes, len })
    }

    fn patch(
        &self,
        fixup: &Fixup<Field>,
        place: u64,
        value: i64,
        bytes: &mut [u8],
    ) -> Result<(), EncodeError> {
        let v = Toy::field_value(fixup.field, place, value, fixup.operand)?;
        let at = fixup.offset as usize;
        *bytes.get_mut(at).ok_or(EncodeError::Truncated {
            needed: fixup.offset + 1,
        })? = v;
        Ok(())
    }

    fn padding(&self, _: &(), out: &mut [u8]) -> Result<(), EncodeError> {
        out.fill(0);
        Ok(())
    }

    fn lengths(&self, _: &(), m: &Machine) -> Lengths {
        Lengths::exactly(u32::from(Toy::length(m)))
    }
}

/// Every encoding of every opcode decodes and encodes back, exactly; and
/// moved 0x40 bytes on, still means the same where its target can reach.
#[test]
fn every_instruction_round_trips() {
    let mut checked = 0;
    for op in 0u8..6 {
        for b1 in 0..=255u8 {
            for b2 in 0..=255u8 {
                let bytes = [op, b1, b2];
                testing::exact(&Toy, &(), &bytes, 0x1000).unwrap();
                match testing::moved(&Toy, &(), &bytes, 0x1000, 0x1040) {
                    Ok(()) | Err(Mismatch::Encode(EncodeError::OutOfRange { .. })) => {}
                    Err(e) => panic!("{bytes:02x?}: {e}"),
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 6 * 65536);
}

/// Built by hand, machine instructions encode canonically and decode back.
#[test]
fn built_by_hand() {
    let near = Reference::address(Referent::Image, 0x1010);
    for m in [
        Machine::Nop,
        Machine::Return,
        Machine::Add {
            a: 1,
            b: 2,
            ignored: 0,
        },
        Machine::Jump(near),
        Machine::BranchZero(near),
        Machine::Load {
            a: 3,
            b: 1,
            displacement: Value::Immediate(-4),
            ignored: 0,
        },
    ] {
        testing::canonical(&Toy, &(), &m, 0x1000).unwrap();
        testing::fixups(&Toy, &(), &m, 0x1000).unwrap();
    }
}

/// What can't be encoded says why.
#[test]
fn errors_say_why() {
    let encode = |m: Machine, out: &mut [u8]| Toy.encode(&(), &m, 0x1000, &Numeric, out, |_| {});
    let mut out = [0u8; 3];
    let far = Reference::address(Referent::Image, 0x2000);
    assert_eq!(
        encode(Machine::Jump(far), &mut out),
        Err(EncodeError::OutOfRange { operand: 0 })
    );
    assert_eq!(
        encode(
            Machine::Add {
                a: 8,
                b: 0,
                ignored: 0
            },
            &mut out
        ),
        Err(EncodeError::InvalidOperands)
    );
    let rva = Reference::new(Referent::Image, 0x1010, Relation::ImageRelative);
    assert_eq!(
        encode(Machine::Jump(rva), &mut out),
        Err(EncodeError::InvalidOperands)
    );
    let page = Reference::address(Referent::Image, 0x1010).part(Part::Page);
    assert_eq!(
        encode(Machine::Jump(page), &mut out),
        Err(EncodeError::InvalidOperands)
    );
    assert_eq!(
        encode(
            Machine::Load {
                a: 0,
                b: 0,
                displacement: Value::Immediate(0),
                ignored: 0
            },
            &mut out[..2]
        ),
        Err(EncodeError::Truncated { needed: 3 })
    );
}

/// A label resolves where the resolver knows it; where it doesn't, it's a
/// fixup at its field, which patching completes.
#[test]
fn labels_and_fixups() {
    struct Labels;
    impl Resolver for Labels {
        fn value(&self, r: &Reference) -> Option<i64> {
            match r.referent {
                Referent::Label(Label(7)) => Some(0x1000 + r.addend),
                _ => None,
            }
        }
    }
    let known = Machine::Jump(Reference::to(Label(7)));
    let mut out = [0u8; 2];
    let mut fixups = Vec::new();
    Toy.encode(&(), &known, 0x1000, &Labels, &mut out, |f| fixups.push(f))
        .unwrap();
    assert_eq!(out, [0x02, 0xfe]); // jmp to itself
    assert!(fixups.is_empty());

    let unknown = Machine::Jump(Reference::to(Label(8)));
    Toy.encode(&(), &unknown, 0x1000, &Labels, &mut out, |f| fixups.push(f))
        .unwrap();
    assert_eq!(out, [0x02, 0x00]);
    assert_eq!(
        fixups,
        [Fixup {
            offset: 1,
            field: Field::Relative8,
            operand: 0,
            reference: Reference::to(Label(8))
        }]
    );
    Toy.patch(&fixups[0], 0x1000, 0x1012, &mut out).unwrap();
    assert_eq!(out, [0x02, 0x10]);

    // An absolute reference is a fixup even when it resolves.
    let data = Machine::Load {
        a: 0,
        b: 1,
        displacement: Value::Reference(Reference::address(Referent::Label(Label(7)), -0x1000 + 8)),
        ignored: 0,
    };
    let mut out = [0u8; 3];
    let mut fixups = Vec::new();
    Toy.encode(&(), &data, 0x1000, &Labels, &mut out, |f| fixups.push(f))
        .unwrap();
    assert_eq!(out, [0x05, 0x01, 0x08]);
    assert_eq!(fixups.len(), 1);
    assert_eq!(fixups[0].field, Field::Displacement8);
}

/// A symbolizer that knows a relocation makes the field's number a
/// reference; the machine instruction then holds it.
#[test]
fn symbolized() {
    struct Relocated;
    impl Symbolizer for Relocated {
        fn number(&self, at: u64, value: i64) -> Option<Reference> {
            (at == 0x1002).then(|| Reference::address(Referent::Data(DataId(3)), value))
        }
        fn address(&self, address: u64) -> Reference {
            Reference::to(Label(u32::try_from(address).unwrap_or(u32::MAX)))
        }
    }
    let ld = Toy.decode(&(), &[0x05, 0x31, 0xfc], 0x1000).unwrap();
    assert_eq!(
        Toy.machine_instruction(&(), &ld, 0x1000, &Relocated),
        Machine::Load {
            a: 3,
            b: 1,
            displacement: Value::Reference(Reference::address(Referent::Data(DataId(3)), -4)),
            ignored: 0
        }
    );
    let jmp = Toy.decode(&(), &[0x02, 0xfa], 0x1000).unwrap();
    assert_eq!(
        Toy.machine_instruction(&(), &jmp, 0x1000, &Relocated),
        Machine::Jump(Reference::to(Label(0xffc)))
    );
}

/// References are small enough to hold in an operand.
#[test]
fn sizes() {
    assert!(size_of::<Reference>() <= 40, "{}", size_of::<Reference>());
    assert_eq!(size_of::<Referent>(), 8);
}
