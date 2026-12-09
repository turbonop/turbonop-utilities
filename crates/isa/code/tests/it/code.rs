//! Disassembling and assembling code, through the mini instruction set.

use turbonop_isa::{Label, Numeric, Reference, Referent, Relation, Resolver, Unresolved};
use turbonop_isa_code::{AssembleError, Code, Item, assemble, disassemble};

use crate::mini::{Field, Machine, Mini, Value};

/// Disassembling then assembling gives the bytes back, exactly: long and
/// short jumps as they were, jumps within the code to labels, those out
/// of it to what the symbolizer says, and bytes that don't decode kept.
#[test]
fn round_trip() {
    let bytes = [
        0x90, // nop
        0xEB, 0x06, // jmp short +6 (to the ret)
        0xE9, 0x01, 0x00, 0x00, 0x00, // jmp near +1 (to the ret), a short one would do
        0xFF, // (doesn't decode)
        0xC3, // ret
        0xE9, 0x00, 0x10, 0x00, 0x00, // jmp near, out of the code
        0xB8, 0x78, 0x56, 0x34, 0x12, // mov eax, 0x12345678
    ];
    let code = disassemble(&Mini, &(), &bytes, 0x1000, 100, &Numeric);
    let labels: Vec<_> = code
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Label(l) => Some(*l),
            _ => None,
        })
        .collect();
    assert_eq!(labels, [Label(100)]);
    assert!(code.items.contains(&Item::Bytes(vec![0xFF])));
    assert!(code.items.contains(&Item::Instruction(Machine::Jump {
        target: Reference::to(Label(100)),
        long: true
    })));
    assert!(code.items.contains(&Item::Instruction(Machine::Jump {
        target: Reference::address(Referent::Image, 0x1000 + 15 + 0x1000),
        long: true
    })));
    assert_eq!(code.next_label(), 101);
    let section = assemble(&Mini, &(), &code, 0x1000, &Numeric).unwrap();
    assert_eq!(section.bytes, bytes);
    assert_eq!(section.labels, [(Label(100), 9)]);
    assert!(section.relocations.is_empty());
}

/// Moved elsewhere, the code still jumps where it did: within it, to its
/// labels; out of it, to the same addresses.
#[test]
fn moved() {
    let bytes = [0xEB, 0x00, 0xE9, 0xF9, 0x0F, 0x00, 0x00];
    let code = disassemble(&Mini, &(), &bytes, 0x1000, 0, &Numeric);
    let section = assemble(&Mini, &(), &code, 0x1800, &Numeric).unwrap();
    // The short jump to the next instruction is unchanged; the near jump
    // to 0x2000 is now 0x2000 - (0x1807).
    assert_eq!(section.bytes, [0xEB, 0x00, 0xE9, 0xF9, 0x07, 0x00, 0x00]);
}

fn label_offset(code: &[(Label, u64)], l: Label) -> u64 {
    code.iter().find(|(x, _)| *x == l).unwrap().1
}

/// Jumps are short where their targets reach, near where they don't;
/// lengths settle together (a jump grows, moving another's target out of
/// reach, which grows it too).
#[test]
fn relaxation() {
    let mut code: Code<Mini> = Code::new(0);
    let far = code.label();
    let near = code.label();
    code.push(Machine::jump(Reference::to(far)));
    code.push(Machine::jump(Reference::to(near)));
    code.bytes(&[0; 124]);
    code.bind(near);
    code.bytes(&[0; 4]);
    code.bind(far);
    code.push(Machine::Return);
    let s = assemble(&Mini, &(), &code, 0, &Numeric).unwrap();
    // Both short, the first's target is 2 + 124 + 4 = 130 past its end:
    // out of reach, so it's near (5), and its target 130 past its new end;
    // the second's is 124 past its end: short.
    assert_eq!(&s.bytes[..5], &[0xE9, 130, 0, 0, 0]);
    assert_eq!(&s.bytes[5..7], &[0xEB, 124]);
    assert_eq!(label_offset(&s.labels, near), 131);
    assert_eq!(label_offset(&s.labels, far), 135);
    assert_eq!(s.bytes.len(), 136);
}

/// A backward jump in reach is short.
#[test]
fn backward() {
    let mut code: Code<Mini> = Code::new(0);
    let top = code.label();
    code.bind(top);
    code.push(Machine::Nop);
    code.push(Machine::jump(Reference::to(top)));
    let s = assemble(&Mini, &(), &code, 0x4000, &Numeric).unwrap();
    assert_eq!(s.bytes, [0x90, 0xEB, 0xFD]);
}

/// What neither the code nor the resolver knows is a relocation, at its
/// field; an absolute reference is one even when it's known.
#[test]
fn relocations() {
    struct Known;
    impl Resolver for Known {
        fn value(&self, r: &turbonop_isa::Reference) -> Option<i64> {
            (r.referent == Referent::Label(Label(50))).then_some(0x10 + r.addend)
        }
    }
    let mut code: Code<Mini> = Code::new(0);
    code.push(Machine::Nop);
    code.push(Machine::jump(Reference::to(Label(99))));
    code.push(Machine::Move(Value::Reference(Reference::address(
        Referent::Label(Label(50)),
        4,
    ))));
    let s = assemble(&Mini, &(), &code, 0, &Known).unwrap();
    assert_eq!(s.bytes.len(), 1 + 5 + 5);
    assert_eq!(s.relocations.len(), 2);
    assert_eq!(s.relocations[0].offset, 1);
    assert_eq!(s.relocations[0].fixup.field, Field::Relative32);
    assert_eq!(s.relocations[0].fixup.reference, Reference::to(Label(99)));
    assert_eq!(s.relocations[1].offset, 6);
    assert_eq!(s.relocations[1].fixup.field, Field::Absolute32);
    // (Resolved: 0x10 + 4.)
    assert_eq!(&s.bytes[7..11], &[0x14, 0, 0, 0]);
    let none = assemble(&Mini, &(), &code, 0, &Unresolved).unwrap();
    assert_eq!(&none.bytes[7..11], &[0, 0, 0, 0]);
}

/// Alignment pads with the instruction set's padding, from the code's
/// place.
#[test]
fn alignment() {
    let mut code: Code<Mini> = Code::new(0);
    code.push(Machine::Return);
    code.align(8);
    let l = code.label();
    code.bind(l);
    code.push(Machine::Return);
    let s = assemble(&Mini, &(), &code, 0x1003, &Numeric).unwrap();
    // From 0x1004 to 0x1008: 4 bytes of nops.
    assert_eq!(s.bytes, [0xC3, 0x90, 0x90, 0x90, 0x90, 0xC3]);
    assert_eq!(label_offset(&s.labels, l), 5);
}

/// Errors say which item, and why.
#[test]
fn errors() {
    let mut code: Code<Mini> = Code::new(0);
    let l = code.label();
    code.bind(l);
    code.bind(l);
    assert_eq!(
        assemble(&Mini, &(), &code, 0, &Numeric),
        Err(AssembleError::Rebound(l))
    );
    let mut code: Code<Mini> = Code::new(0);
    code.align(0);
    assert_eq!(
        assemble(&Mini, &(), &code, 0, &Numeric),
        Err(AssembleError::Alignment { item: 0 })
    );
    let mut code: Code<Mini> = Code::new(0);
    code.push(Machine::Nop);
    code.push(Machine::jump(Reference::new(
        Referent::Image,
        0,
        Relation::ImageRelative,
    )));
    assert!(matches!(
        assemble(&Mini, &(), &code, 0, &Numeric),
        Err(AssembleError::Encode { item: 1, .. })
    ));
}
