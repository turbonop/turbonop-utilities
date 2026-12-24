//! Round trips: every opcode with representative operands, short
//! branches widened, and every instruction of testdata/clr's assemblies
//! and System.Private.CoreLib's (where .NET is installed).

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "the tests' small numbers, and addresses' bits"
)]

use std::path::{Path, PathBuf};

use turbonop_isa::testing::{canonical, exact, fixups, moved};
use turbonop_isa::{
    ArgumentIndex, Encode, EncodeError, Isa, Label, LocalIndex, MetadataToken, Numeric, Reference,
    Referent, SymbolId, Symbolizer, Unresolved,
};
use turbonop_msil::{
    Context, Field, MachineInstruction, MachineOperand, Msil, Opcode, OperandKind,
};

fn opcode(value: u16) -> Opcode {
    Opcode::from_value(value).unwrap()
}

/// Representative operands' bytes for `kind`.
fn operands(kind: OperandKind) -> Vec<Vec<u8>> {
    let le = |v: &[u8]| v.to_vec();
    match kind {
        OperandKind::None => vec![vec![]],
        OperandKind::ShortVar => vec![vec![0], vec![7], vec![255]],
        OperandKind::Var => [0u16, 300, 65535]
            .iter()
            .map(|v| le(&v.to_le_bytes()))
            .collect(),
        OperandKind::ShortI => [0i8, -1, 127, -128]
            .iter()
            .map(|v| le(&v.to_le_bytes()))
            .collect(),
        OperandKind::I => [0i32, -5, i32::MIN, i32::MAX]
            .iter()
            .map(|v| le(&v.to_le_bytes()))
            .collect(),
        OperandKind::I8 => [0i64, -1, i64::MIN, i64::MAX]
            .iter()
            .map(|v| le(&v.to_le_bytes()))
            .collect(),
        OperandKind::ShortR => [2.5f32.to_bits(), 0x7FC0_0001]
            .iter()
            .map(|v| le(&v.to_le_bytes()))
            .collect(),
        OperandKind::R => [(-0.0f64).to_bits(), 0x7FF0_0000_0000_0002]
            .iter()
            .map(|v| le(&v.to_le_bytes()))
            .collect(),
        OperandKind::ShortBrTarget => [0i8, -2, 127, -128]
            .iter()
            .map(|v| le(&v.to_le_bytes()))
            .collect(),
        OperandKind::BrTarget => [0i32, -5, 1 << 20, i32::MIN, i32::MAX]
            .iter()
            .map(|v| le(&v.to_le_bytes()))
            .collect(),
        OperandKind::Switch => vec![
            vec![0, 0, 0, 0],
            vec![2, 0, 0, 0, 1, 0, 0, 0, 0xF0, 0xFF, 0xFF, 0xFF],
        ],
        _ => [0x0A00_0001u32, 0x7000_0123, 0x06FF_FFFF, 0]
            .iter()
            .map(|v| le(&v.to_le_bytes()))
            .collect(),
    }
}

/// Every opcode with each of its representative operands.
fn every_instruction() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for o in Opcode::all() {
        for operand in operands(o.operand()) {
            let v = o.value();
            let mut b = if v >> 8 == 0xFE {
                vec![0xFE, v as u8]
            } else {
                vec![v as u8]
            };
            b.extend_from_slice(&operand);
            out.push(b);
        }
    }
    out
}

#[test]
fn sizes() {
    assert_eq!(size_of::<turbonop_msil::EncodedInstruction>(), 16);
    assert_eq!(size_of::<MachineInstruction>(), 72);
    assert_eq!(size_of::<Field>(), 8);
}

#[test]
fn every_opcode_round_trips() {
    let place = 0x1_0000_0000u64;
    let mut count = 0;
    for bytes in every_instruction() {
        let cx = Msil.context(&bytes, place);
        let i = Msil.decode(&cx, &bytes, place).unwrap();
        assert_eq!(i.len() as usize, bytes.len(), "{bytes:02x?}");
        exact(&Msil, &cx, &bytes, place).unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
        let m = Msil.machine_instruction(&cx, &i, place, &Numeric);
        // Moved a little: a short branch still reaches.
        let o = i.opcode().operand();
        if o != OperandKind::Switch {
            // (A branch's offset may be at its field's end already.)
            let near = if matches!(o, OperandKind::ShortBrTarget | OperandKind::BrTarget) {
                0
            } else {
                0x9000
            };
            moved(&Msil, &cx, &bytes, place, place + near)
                .unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
        }
        // Built again from its operand: the same.
        let c = if o == OperandKind::Switch {
            MachineInstruction::switch(m.targets())
        } else {
            MachineInstruction::new(m.opcode(), m.operand())
                .unwrap_or_else(|e| panic!("{bytes:02x?}: {m:?}: {e}"))
        };
        assert_eq!(c, m, "{bytes:02x?}");
        if o != OperandKind::Switch {
            canonical(&Msil, &cx, &c, place).unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
        }
        fixups(&Msil, &cx, &c, place).unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
        count += 1;
    }
    println!("{} opcodes, {count} instructions", Opcode::all().count());
    assert!(count > 250);
}

#[test]
fn operands_are_typed() {
    let cx = Context::default();
    let operand = |b: &[u8]| {
        let i = Msil.decode(&cx, b, 0x100).unwrap();
        Msil.machine_instruction(&cx, &i, 0x100, &Numeric).operand()
    };
    let r = |r: Referent| MachineOperand::from(r);
    assert_eq!(operand(&[0x0E, 3]), r(Referent::Argument(ArgumentIndex(3))));
    assert_eq!(operand(&[0x11, 3]), r(Referent::Local(LocalIndex(3))));
    assert_eq!(
        operand(&[0xFE, 0x0B, 0x2C, 0x01]),
        r(Referent::Argument(ArgumentIndex(300)))
    );
    assert_eq!(
        operand(&[0xFE, 0x0D, 0x2C, 0x01]),
        r(Referent::Local(LocalIndex(300)))
    );
    assert_eq!(
        operand(&[0x28, 1, 0, 0, 0x0A]),
        r(Referent::Token(MetadataToken(0x0A00_0001)))
    );
    assert_eq!(operand(&[0x1F, 0xFB]), MachineOperand::Immediate(-5));
    assert_eq!(
        operand(&[0x2B, 0xFE]),
        MachineOperand::Reference(Reference::address(Referent::Image, 0x100))
    );
    // A local for an argument's opcode, a number past its field.
    assert_eq!(
        MachineInstruction::new(opcode(0x0E), r(Referent::Local(LocalIndex(1)))),
        Err(EncodeError::InvalidOperands)
    );
    assert_eq!(
        MachineInstruction::new(opcode(0x0E), r(Referent::Argument(ArgumentIndex(256)))),
        Err(EncodeError::OutOfRange { operand: 0 })
    );
    assert_eq!(
        MachineInstruction::new(opcode(0x1F), MachineOperand::Immediate(128)),
        Err(EncodeError::OutOfRange { operand: 0 })
    );
    assert_eq!(
        MachineInstruction::new(opcode(0x28), r(Referent::Local(LocalIndex(1)))),
        Err(EncodeError::InvalidOperands)
    );
    assert_eq!(
        MachineInstruction::new(opcode(0x45), MachineOperand::Switch(0)),
        Err(EncodeError::InvalidOperands)
    );
}

#[test]
fn short_branches_widen() {
    let cx = Context::default();
    let far = Reference::address(Referent::Image, 0x2000);
    let near = Reference::address(Referent::Image, 0x1010);
    for (short, long) in [(0x2B, 0x38), (0x2C, 0x39), (0x37, 0x44), (0xDE, 0xDD)] {
        assert_eq!(opcode(short).long_form(), Some(opcode(long)));
        assert_eq!(opcode(long).short_form(), Some(opcode(short)));
        let m = MachineInstruction::new(opcode(short), far.into()).unwrap();
        let lengths = Msil.lengths(&cx, &m);
        assert_eq!((lengths.shortest, lengths.longest), (2, 5));
        let mut out = [0; 5];
        // Near: short.
        let i = Msil
            .encode(&cx, &m, 0x2010, &Numeric, &mut out, |_| panic!())
            .unwrap();
        assert_eq!(i.opcode(), opcode(short));
        assert_eq!(i.len(), 2);
        assert_eq!(out[1], (-0x12i8) as u8);
        let mut out = [0; 5];
        let m = MachineInstruction::new(opcode(short), far.into()).unwrap();
        let i = Msil
            .encode(&cx, &m, 0x1F81, &Numeric, &mut out, |_| panic!())
            .unwrap();
        assert_eq!((i.opcode(), out[1]), (opcode(short), 0x7D));
        let i = Msil
            .encode(&cx, &m, 0x1F7E, &Numeric, &mut out, |_| panic!())
            .unwrap();
        assert_eq!(i.opcode(), opcode(long));
        // Far: long.
        let i = Msil
            .encode(&cx, &m, 0x1000 - 0x200, &Numeric, &mut out, |_| panic!())
            .unwrap();
        assert_eq!(i.opcode(), opcode(long));
        assert_eq!(i.len(), 5);
        assert_eq!(out[1..5], (0x2000i32 - 0xE05).to_le_bytes());
        let decoded = Msil.decode(&cx, &out, 0xE00).unwrap();
        assert_eq!(decoded.opcode(), opcode(long));
        // A long branch stays long, however near.
        let m = MachineInstruction::new(opcode(long), near.into()).unwrap();
        let i = Msil
            .encode(&cx, &m, 0x1000, &Numeric, &mut out, |_| panic!())
            .unwrap();
        assert_eq!((i.opcode(), i.len()), (opcode(long), 5));
        // Unresolved: its field, a fixup.
        let label = Reference::to(Label(4));
        let m = MachineInstruction::new(opcode(short), label.into()).unwrap();
        let mut fx = Vec::new();
        Msil.encode(&cx, &m, 0x1000, &Unresolved, &mut out, |f| fx.push(f))
            .unwrap();
        assert_eq!(fx.len(), 1);
        assert_eq!((fx[0].offset, fx[0].field), (1, Field::Branch8 { next: 2 }));
        Msil.patch(&fx[0], 0x1000, 0x1050, &mut out).unwrap();
        assert_eq!(out[1], 0x4E);
        assert_eq!(
            Msil.patch(&fx[0], 0x1000, 0x2000, &mut out),
            Err(EncodeError::OutOfRange { operand: 0 })
        );
    }
}

#[test]
fn switch_holds_its_targets() {
    let code = [
        0x45, 2, 0, 0, 0, 4, 0, 0, 0, 0xF3, 0xFF, 0xFF, 0xFF, // switch (+4, -13)
        0x00, 0x00, 0x00, 0x00, // nops
        0x2A, // ret
    ];
    let base = 0x4000;
    let cx = Msil.context(&code, base);
    let i = Msil.decode(&cx, &code, base).unwrap();
    let m = Msil.machine_instruction(&cx, &i, base, &Numeric);
    assert_eq!(
        m.targets(),
        [
            Reference::address(Referent::Image, 0x4000 + 13 + 4),
            Reference::address(Referent::Image, 0x4000)
        ]
    );
    exact(&Msil, &cx, &code, base).unwrap();
    // Moved: the same targets, from there.
    let to = base + 0x10_0000;
    let mut out = [0; 13];
    Msil.encode(&cx, &m, to, &Numeric, &mut out, |_| panic!())
        .unwrap();
    let there = Msil.context(&out, to);
    let j = Msil.decode(&there, &out, to).unwrap();
    assert_eq!(Msil.machine_instruction(&there, &j, to, &Numeric), m);
    // Unresolved: a fixup for each target.
    let labels = [
        Reference::to(Label(1)),
        Reference::to(Label(2)),
        Reference::to(Label(3)),
    ];
    let s = MachineInstruction::switch(&labels);
    assert_eq!(Msil.lengths(&cx, &s).shortest, 17);
    let mut out = [0; 17];
    let mut fx = Vec::new();
    Msil.encode(&cx, &s, 0, &Unresolved, &mut out, |f| fx.push(f))
        .unwrap();
    assert_eq!(
        fx.iter().map(|f| (f.offset, f.field)).collect::<Vec<_>>(),
        [5, 9, 13].map(|o| (o, Field::Branch32 { next: 17 }))
    );
    // Without its method's context: its targets unknown, it doesn't encode.
    let none = Context::default();
    let head = Msil.machine_instruction(&none, &i, base, &Numeric);
    assert!(head.targets().is_empty());
    assert_eq!(
        Msil.encode(&none, &head, base, &Numeric, &mut out, |_| {}),
        Err(EncodeError::InvalidOperands)
    );
}

/// Each token a symbol (a relocation's, say).
struct Tokens;

impl Symbolizer for Tokens {
    fn number(&self, _: u64, value: i64) -> Option<Reference> {
        Some(Reference::address(
            Referent::Symbol(SymbolId(value as u32)),
            0,
        ))
    }

    fn address(&self, address: u64) -> Reference {
        Numeric.address(address)
    }
}

#[test]
fn tokens_as_symbols() {
    let cx = Context::default();
    let bytes = [0x28, 1, 0, 0, 0x0A];
    let i = Msil.decode(&cx, &bytes, 0).unwrap();
    let m = Msil.machine_instruction(&cx, &i, 0, &Tokens);
    let symbol = Reference::address(Referent::Symbol(SymbolId(0x0A00_0001)), 0);
    assert_eq!(m.operand(), MachineOperand::Reference(symbol));
    assert_eq!(m.bytes(), [0x28, 0, 0, 0, 0]);
    let mut out = [0; 5];
    let mut fx = Vec::new();
    Msil.encode(&cx, &m, 0, &Numeric, &mut out, |f| fx.push(f))
        .unwrap();
    assert_eq!(fx.len(), 1);
    assert_eq!(
        (fx[0].offset, fx[0].field, fx[0].reference),
        (1, Field::Token, symbol)
    );
    Msil.patch(&fx[0], 0, 0x0A00_0001, &mut out).unwrap();
    assert_eq!(out, bytes);
}

fn assemblies() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/clr");
    let mut paths = vec![
        root.join("Hello.exe"),
        root.join("Sample.dll"),
        root.join("Sample.Extra.netmodule"),
    ];
    // (The .NET runtime's own, where it's installed.)
    let corelib = Path::new(
        "C:/Program Files/dotnet/shared/Microsoft.NETCore.App/10.0.15/System.Private.CoreLib.dll",
    );
    if corelib.exists() {
        paths.push(corelib.to_path_buf());
    }
    paths
}

/// Every method body's every instruction: exactly, and built again from
/// its operand to the same machine instruction.
#[test]
fn corpus() {
    let mut bodies = 0;
    let mut count = 0usize;
    let mut branches = 0usize;
    for path in assemblies() {
        let data = std::fs::read(&path).unwrap();
        let image = turbonop_clr::CliImage::parse_bytes(&data).unwrap().unwrap();
        for (_, body) in image.method_bodies() {
            let Ok(body) = body else { continue };
            let code = body.code;
            bodies += 1;
            let base = 0x1000;
            let cx = Msil.context(code, base);
            let mut at = 0;
            let mut out = vec![0; 64];
            while at < code.len() {
                let place = base + at as u64;
                let Ok(i) = Msil.decode(&cx, &code[at..], place) else {
                    break;
                };
                let len = i.len() as usize;
                let m = Msil.machine_instruction(&cx, &i, place, &Numeric);
                if out.len() < len {
                    out.resize(len, 0);
                }
                let e = Msil
                    .encode(&cx, &m, place, &Numeric, &mut out, |f| panic!("{f:?}"))
                    .unwrap();
                assert_eq!(
                    &out[..len],
                    &code[at..at + len],
                    "{}: {m:?}",
                    path.display()
                );
                assert_eq!(e, i);
                let o = i.opcode().operand();
                if o == OperandKind::Switch {
                    assert_eq!(MachineInstruction::switch(m.targets()), m);
                } else {
                    assert_eq!(MachineInstruction::new(m.opcode(), m.operand()), Ok(m));
                }
                if matches!(o, OperandKind::ShortBrTarget | OperandKind::BrTarget) {
                    branches += 1;
                }
                count += 1;
                at += len;
            }
        }
    }
    println!("{bodies} bodies, {count} instructions ({branches} branches) round-tripped");
    // (testdata/clr alone has 785; the runtime's, where it's installed, many more.)
    assert!(count >= 785);
}
