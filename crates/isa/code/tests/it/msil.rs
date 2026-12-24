//! MSIL's code: method bodies disassembled and assembled back, and its
//! short branches relaxed (`br.s` where the target reaches, `br` where
//! it doesn't).

use std::path::Path;

use turbonop_isa::{Isa, Label, Numeric, Reference};
use turbonop_isa_code::{Code, Item, assemble, disassemble};
use turbonop_msil::{MachineInstruction, Msil, Opcode};

fn opcode(value: u16) -> Opcode {
    Opcode::from_value(value).unwrap()
}

fn branch(value: u16, to: Label) -> MachineInstruction {
    MachineInstruction::new(opcode(value), Reference::to(to).into()).unwrap()
}

fn nops(code: &mut Code<Msil>, n: usize) {
    for _ in 0..n {
        code.push(
            MachineInstruction::new(opcode(0x00), turbonop_msil::MachineOperand::None).unwrap(),
        );
    }
}

/// `br.s` and `br` as they were, branches within the code to labels, a
/// `switch`'s targets too.
#[test]
fn round_trip() {
    let bytes = [
        0x2B, 0x05, // 0: br.s 7
        0x38, 0x00, 0x00, 0x00, 0x00, // 2: br 7 (a short one would do)
        0x45, 0x02, 0x00, 0x00, 0x00, 0xF4, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00,
        0x00, // 7: switch (3, 20)
        0x2A, // 20: ret
    ];
    let base = 0x2050;
    let cx = Msil.context(&bytes, base);
    let code = disassemble(&Msil, &cx, &bytes, base, 0, &Numeric);
    let labels = code
        .items
        .iter()
        .filter(|i| matches!(i, Item::Label(_)))
        .count();
    // (IL_0003 is inside `br`: not an instruction's start, so an address.)
    assert_eq!(labels, 2);
    let s = assemble(&Msil, &cx, &code, base, &Numeric).unwrap();
    assert_eq!(s.bytes, bytes);
    assert!(s.relocations.is_empty());
}

/// A `br.s` whose target is out of reach is a `br`, and the code after
/// it moves; one in reach stays short.
#[test]
fn relaxation() {
    let mut code: Code<Msil> = Code::new(0);
    let far = code.label();
    let near = code.label();
    code.push(branch(0x2B, far));
    code.push(branch(0x2C, near));
    nops(&mut code, 124);
    code.bind(near);
    nops(&mut code, 4);
    code.bind(far);
    code.push(MachineInstruction::new(opcode(0x2A), turbonop_msil::MachineOperand::None).unwrap());
    let s = assemble(&Msil, &Default::default(), &code, 0, &Numeric).unwrap();
    // The first's target, past 2 + 124 + 4, is 130 on: out of reach, a
    // `br`; the second's 124 on: `brfalse.s`.
    assert_eq!(&s.bytes[..5], &[0x38, 130, 0, 0, 0]);
    assert_eq!(&s.bytes[5..7], &[0x2C, 124]);
    assert_eq!(s.bytes.len(), 5 + 2 + 128 + 1);
    // Backward, in reach: short.
    let mut code: Code<Msil> = Code::new(0);
    let top = code.label();
    code.bind(top);
    nops(&mut code, 1);
    code.push(branch(0xDE, top));
    let s = assemble(&Msil, &Default::default(), &code, 0x4000, &Numeric).unwrap();
    assert_eq!(s.bytes, [0x00, 0xDE, 0xFD]);
}

/// Every method body of testdata/clr's assemblies, disassembled and
/// assembled: its bytes, exactly.
#[test]
fn corpus() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/clr");
    let mut bodies = 0;
    for name in ["Hello.exe", "Sample.dll", "Sample.Extra.netmodule"] {
        let data = std::fs::read(root.join(name)).unwrap();
        let image = turbonop_clr::CliImage::parse_bytes(&data).unwrap().unwrap();
        for (_, body) in image.method_bodies() {
            let Ok(body) = body else { continue };
            let base = 0x1_0000;
            let cx = Msil.context(body.code, base);
            let code = disassemble(&Msil, &cx, body.code, base, 0, &Numeric);
            let s = assemble(&Msil, &cx, &code, base, &Numeric).unwrap();
            assert_eq!(s.bytes, body.code, "{name}");
            bodies += 1;
        }
    }
    assert!(bodies > 50);
}
