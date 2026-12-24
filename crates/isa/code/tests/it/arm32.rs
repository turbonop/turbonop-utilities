//! Disassembling and assembling A32 and T32 code: branches and literals
//! within it become labels (a T32 branch's carries the Thumb bit), the
//! bytes come back, and branches whose 16-bit form no longer reaches grow.

use turbonop_arm32::{A32, Context, MachineInstruction, MachineOperand, Register, T32, opcodes};
use turbonop_isa::{Label, Numeric, Reference};
use turbonop_isa_code::{Code, Item, assemble, disassemble};

/// T32 code at 0x1000.
const THUMB: [u8; 16] = [
    0x02, 0xE0, // 1000: b.n 0x1008
    0x08, 0xB1, // 1002: cbz r0, 0x1008
    0x01, 0x49, // 1004: ldr r1, [pc, #4] (0x100c)
    0x00, 0xBF, // 1006: nop
    0xFF, 0xF7, 0xFA, 0xFF, // 1008: bl 0x1000
    0x70, 0x47, // 100c: bx lr
    0x00, 0xBF, // 100e: nop
];

fn instructions<I: turbonop_isa::Encode>(code: &Code<I>) -> Vec<&I::MachineInstruction> {
    code.items
        .iter()
        .filter_map(|i| match i {
            Item::Instruction(m) => Some(m),
            _ => None,
        })
        .collect()
}

#[test]
fn thumb_round_trip() {
    let cx = Context::new();
    let code = disassemble(&T32, &cx, &THUMB, 0x1000, 0, &Numeric);
    // Labels at 0x1000 (bl's), 0x1008 (b's and cbz's), 0x100c (the
    // literal's).
    let labels = code
        .items
        .iter()
        .filter(|i| matches!(i, Item::Label(_)))
        .count();
    assert_eq!(labels, 3);
    let ms = instructions(&code);
    // The branches' references carry the Thumb bit; the literal's doesn't.
    let (_, b) = ms[0].reference().unwrap();
    assert_eq!(b.addend, 1);
    assert!(matches!(b.referent, turbonop_isa::Referent::Label(_)));
    let (_, ldr) = ms[2].reference().unwrap();
    assert_eq!(ldr.addend, 0);
    let (_, bl) = ms[4].reference().unwrap();
    assert_eq!(bl.addend, 1);
    let section = assemble(&T32, &cx, &code, 0x1000, &Numeric).unwrap();
    assert_eq!(section.bytes, THUMB);
    assert!(section.relocations.is_empty());
    // Moved, the same: everything it refers to is in it.
    let moved = assemble(&T32, &cx, &code, 0x8_0000, &Numeric).unwrap();
    assert_eq!(moved.bytes, THUMB);
}

/// A branch built as B.W is held in its 16-bit form, and grows back to 32
/// bits where its target is out of that one's reach.
#[test]
fn thumb_relaxation() {
    let cx = Context::new();
    let mut code: Code<T32> = Code::new(0);
    let far = code.label();
    let b = MachineInstruction::new(
        opcodes::B_T4,
        &[MachineOperand::Address(Reference {
            addend: 1,
            ..Reference::to(far)
        })],
    )
    .unwrap();
    assert!(b.is_narrow(), "B.W built: its 16-bit form held");
    code.push(b);
    code.bytes(&[0; 2050]);
    code.bind(far);
    let bx = MachineInstruction::new(opcodes::BX_T1, &[MachineOperand::Register(Register::LR)]);
    code.push(bx.unwrap());
    let s = assemble(&T32, &cx, &code, 0, &Numeric).unwrap();
    // B (T2) reaches 2046 bytes past the PC (its address + 4): 2048 is too
    // far for it; B.W it is, 2050 on.
    let far_at = s.labels.iter().find(|(l, _)| *l == far).unwrap().1;
    assert_eq!(far_at, 4 + 2050);
    assert_eq!(&s.bytes[..4], &[0x00, 0xF0, 0x01, 0xBC]);
    assert_eq!(s.bytes.len(), 4 + 2050 + 2);
}

#[test]
fn arm_round_trip() {
    // 2000: bl 0x2008; 2004: ldr r0, [pc, #-4] (0x2008); 2008: bx lr.
    let bytes = [
        0x00, 0x00, 0x00, 0xEB, 0x04, 0x00, 0x1F, 0xE5, 0x1E, 0xFF, 0x2F, 0xE1,
    ];
    let code = disassemble(&A32, &Context::new(), &bytes, 0x2000, 7, &Numeric);
    let ms = instructions(&code);
    let (_, bl) = ms[0].reference().unwrap();
    assert_eq!(bl, Reference::to(Label(7)));
    let section = assemble(&A32, &Context::new(), &code, 0x2000, &Numeric).unwrap();
    assert_eq!(section.bytes, bytes);
    let moved = assemble(&A32, &Context::new(), &code, 0x10_0000, &Numeric).unwrap();
    assert_eq!(moved.bytes, bytes);
}
