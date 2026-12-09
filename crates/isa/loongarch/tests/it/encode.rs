//! The encoder: round trips over a sample of the words (LA32 and LA64),
//! machine instructions built by hand (each kind of operand), references
//! and their fixups, and errors. (`examples/roundtrip_all.rs` checks every
//! word.)

use std::collections::BTreeMap;

use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::{
    Encode, EncodeError, Fixup, Isa, Lengths, Numeric, Part, Reference, Referent, Resolver,
    SymbolId, Unresolved,
};
use turbonop_loongarch::{
    F, FCC, Features, Field, LoongArch, MachineInstruction, MachineOperand as M, Opcode, Reg, VR,
    opcodes, r,
};

/// Where words are decoded, and where `moved` moves them (a multiple of
/// 4 KiB on: `pcalau12i`'s pages stay exact).
const PLACE: u64 = 0x1000_0000;
const MOVED: u64 = PLACE + 0x10_0000;

fn la(la64: bool) -> LoongArch {
    LoongArch {
        features: Features::standard(la64),
    }
}

/// `m` without its choices encodes, and decodes back to it (but for
/// choices the encoder had to make: bits no operand reads that keep it from
/// decoding as another instruction).
fn canonical(isa: &LoongArch, m: &MachineInstruction) -> Result<(), Mismatch> {
    let m = m.canonical();
    let mut out = [0u8; 8];
    let e = isa
        .encode(&(), &m, PLACE, &Numeric, &mut out, |_| {})
        .map_err(Mismatch::Encode)?;
    let back = isa
        .machine_instruction(&(), &e, PLACE, &Numeric)
        .canonical();
    if back == m {
        Ok(())
    } else {
        Err(Mismatch::MachineInstruction {
            expected: format!("{m:?}"),
            actual: format!("{back:?}"),
        })
    }
}

/// Round trips of `words`: how many decoded, and the failures by kind and
/// opcode (a few words of each).
fn round_trips(
    isa: &LoongArch,
    words: impl Iterator<Item = u32>,
) -> (u64, BTreeMap<String, Vec<u32>>) {
    let mut decoded = 0;
    let mut failures: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for w in words {
        let bytes = w.to_le_bytes();
        let Ok(i) = isa.decode(&(), &bytes, PLACE) else {
            continue;
        };
        decoded += 1;
        if !turbonop_loongarch::redecodes_faithfully(&i) {
            failures
                .entry(format!("redecode {}", i.opcode().name()))
                .or_default()
                .push(w);
        }
        let exact = testing::exact(isa, &(), &bytes, PLACE)
            .err()
            .map(|e| ("exact", e));
        let moved = match testing::moved(isa, &(), &bytes, PLACE, MOVED) {
            Err(Mismatch::Encode(EncodeError::OutOfRange { .. })) | Ok(()) => None,
            Err(e) => Some(("moved", e)),
        };
        let m = isa.machine_instruction(&(), &i, PLACE, &Numeric);
        let canonical = canonical(isa, &m).err().map(|e| ("canonical", e));
        for (kind, e) in exact.into_iter().chain(moved).chain(canonical) {
            let key = format!("{kind} {} ({e})", i.opcode().name());
            let v = failures.entry(key).or_default();
            if v.len() < 3 {
                v.push(w);
            }
        }
    }
    (decoded, failures)
}

fn check(name: &str, isa: &LoongArch, words: impl Iterator<Item = u32>, at_least: u64) {
    let (decoded, failures) = round_trips(isa, words);
    assert!(
        failures.is_empty(),
        "{name}: {} kinds of failure:\n{}",
        failures.len(),
        failures
            .iter()
            .map(|(k, v)| format!("  {k}: {v:08x?}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(decoded >= at_least, "{name}: only {decoded} decoded");
}

/// A sample of the words: every 4099th, then pseudo-random ones.
#[test]
fn sampled_words() {
    for la64 in [false, true] {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let random = (0..400_000).map(move |_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            #[allow(clippy::cast_possible_truncation)]
            let w = x as u32;
            w
        });
        let strided = (0..=u32::MAX / 4099).map(|k| k * 4099);
        check(
            if la64 { "la64" } else { "la32" },
            &la(la64),
            strided.chain(random),
            10_000,
        );
    }
}

/// Where hand-built instructions are encoded.
const AT: u64 = 0x40_1000;

fn m(opcode: Opcode, operands: &[M]) -> MachineInstruction {
    MachineInstruction::new(opcode, operands).unwrap_or_else(|e| panic!("{}: {e}", opcode.name()))
}

fn g(n: u8) -> M {
    M::Register(r(n))
}

fn image(address: u64) -> Reference {
    Reference::address(Referent::Image, address.cast_signed())
}

fn encode_with<R: Resolver>(
    isa: &LoongArch,
    i: &MachineInstruction,
    resolver: &R,
) -> Result<(u32, Vec<Fixup<Field>>), EncodeError> {
    let mut out = [0u8; 4];
    let mut fixups = Vec::new();
    isa.encode(&(), i, AT, resolver, &mut out, |f| fixups.push(f))?;
    Ok((u32::from_le_bytes(out), fixups))
}

/// Built by hand, each kind of operand: encodes as llvm-mc encodes it
/// (`-mattr=+d,+lsx`), decodes back to itself, and its fixups say where its
/// references' bits are.
#[test]
fn built_by_hand() {
    let isa = la(true);
    let page = image((AT & !0xFFF) + 0x3000).part(Part::Page);
    let cases: Vec<(MachineInstruction, u32)> = vec![
        (m(opcodes::ADD_D, &[g(4), g(5), g(6)]), 0x0010_98a4),
        (
            m(opcodes::ADDI_D, &[g(4), g(5), M::Immediate(-1)]),
            0x02ff_fca4,
        ),
        (
            m(opcodes::LU12I_W, &[g(4), M::Immediate(0x12345)]),
            0x1424_68a4,
        ),
        (
            m(opcodes::ORI, &[g(4), g(5), M::Immediate(0xFFF)]),
            0x03bf_fca4,
        ),
        (
            m(opcodes::LD_D, &[g(4), g(5), M::Immediate(8)]),
            0x28c0_20a4,
        ),
        (
            m(opcodes::BEQ, &[g(4), g(5), M::Reference(image(AT + 16))]),
            0x5800_1085,
        ),
        (
            m(opcodes::BEQZ, &[g(4), M::Reference(image(AT - 8))]),
            0x43ff_f89f,
        ),
        (
            m(opcodes::B, &[M::Reference(image(AT + 0x100))]),
            0x5001_0000,
        ),
        (
            m(opcodes::BL, &[M::Reference(image(AT + 0x100))]),
            0x5401_0000,
        ),
        (
            m(opcodes::PCADDI, &[g(4), M::Reference(image(AT + 16))]),
            0x1800_0084,
        ),
        (
            m(opcodes::PCALAU12I, &[g(4), M::Reference(page)]),
            0x1a00_0064,
        ),
        (
            m(
                opcodes::PCADDU18I,
                &[g(1), M::Reference(image(AT + (1 << 18)))],
            ),
            0x1e00_0021,
        ),
        (
            m(opcodes::JIRL, &[g(0), g(1), M::Immediate(0)]),
            0x4c00_0020,
        ),
        (
            m(opcodes::LU32I_D, &[g(4), g(4), M::Immediate(-1)]),
            0x17ff_ffe4,
        ),
        (
            m(opcodes::LU52I_D, &[g(4), g(4), M::Immediate(0x123)]),
            0x0304_8c84,
        ),
        (
            m(
                opcodes::BCEQZ,
                &[M::Register(Reg::new(FCC, 1)), M::Reference(image(AT + 8))],
            ),
            0x4800_0820,
        ),
        (
            m(
                opcodes::VADD_B,
                &[
                    M::Register(Reg::new(VR, 0)),
                    M::Register(Reg::new(VR, 1)),
                    M::Register(Reg::new(VR, 2)),
                ],
            ),
            0x700a_0820,
        ),
        (
            m(
                opcodes::FADD_D,
                &[
                    M::Register(Reg::new(F, 0)),
                    M::Register(Reg::new(F, 1)),
                    M::Register(Reg::new(F, 2)),
                ],
            ),
            0x0101_0820,
        ),
    ];
    for (i, word) in &cases {
        let (encoded, _) = encode_with(&isa, i, &Numeric).unwrap_or_else(|e| panic!("{i:?}: {e}"));
        assert_eq!(encoded, *word, "{i:?}: {encoded:08x}");
        testing::canonical(&isa, &(), i, AT).unwrap_or_else(|e| panic!("{i:?}: {e}"));
        testing::fixups(&isa, &(), i, AT).unwrap_or_else(|e| panic!("{i:?}: {e}"));
    }
}

/// The fields references go to: `%pc_hi20`/`%pc_lo12`, `%abs_hi20`/
/// `%abs_lo12`, branches'; and what can't hold them.
#[test]
fn references() {
    let isa = la(true);
    let symbol = Reference::address(Referent::Symbol(SymbolId(3)), 0);
    let field = |i: MachineInstruction| encode_with(&isa, &i, &Unresolved).unwrap().1[0].field;
    assert_eq!(
        field(m(
            opcodes::PCALAU12I,
            &[g(4), M::Reference(symbol.part(Part::Page))]
        )),
        Field::PcPage20
    );
    assert_eq!(
        field(m(
            opcodes::ADDI_D,
            &[g(4), g(4), M::Reference(symbol.part(Part::PageOffset))]
        )),
        Field::Immediate12
    );
    let hi20 = Part::Bits {
        shift: 12,
        width: 20,
        adjusted: false,
        checked: false,
    };
    assert_eq!(
        field(m(
            opcodes::LU12I_W,
            &[g(4), M::Reference(symbol.part(hi20))]
        )),
        Field::Immediate20
    );
    let lo12 = Part::Bits {
        shift: 0,
        width: 12,
        adjusted: false,
        checked: false,
    };
    assert_eq!(
        field(m(
            opcodes::ORI,
            &[g(4), g(4), M::Reference(symbol.part(lo12))]
        )),
        Field::Unsigned12
    );
    assert_eq!(
        field(m(opcodes::BL, &[M::Reference(symbol)])),
        Field::Branch26
    );
    assert_eq!(
        field(m(opcodes::BEQZ, &[g(4), M::Reference(symbol)])),
        Field::Branch21
    );
    assert_eq!(
        field(m(opcodes::BEQ, &[g(4), g(5), M::Reference(symbol)])),
        Field::Branch16
    );
    // `pcalau12i` holds a page, not an address.
    let whole = m(
        opcodes::PCALAU12I,
        &[g(4), M::Reference(image(AT + 0x3000))],
    );
    assert_eq!(
        encode_with(&isa, &whole, &Numeric).map(|e| e.0),
        Ok(0x1a00_0064)
    );
    let bad = m(
        opcodes::PCALAU12I,
        &[g(4), M::Reference(image(AT + 0x3004))],
    );
    assert_eq!(
        encode_with(&isa, &bad, &Numeric).err(),
        Some(EncodeError::Misaligned { operand: 1 })
    );
    // A page offset, resolved: its low 12 bits, sign-extended for `addi.d`.
    struct Known;
    impl Resolver for Known {
        fn value(&self, r: &Reference) -> Option<i64> {
            match r.referent {
                Referent::Symbol(_) => Some(0x1234_5FF8 + r.addend),
                _ => Some(r.addend),
            }
        }
    }
    let addi = m(
        opcodes::ADDI_D,
        &[g(4), g(4), M::Reference(symbol.part(Part::PageOffset))],
    );
    let want = m(opcodes::ADDI_D, &[g(4), g(4), M::Immediate(-8)]);
    assert_eq!(
        encode_with(&isa, &addi, &Known).unwrap().0,
        encode_with(&isa, &want, &Numeric).unwrap().0
    );
}

/// What can't be built or encoded, said so.
#[test]
fn errors() {
    let isa = la(true);
    let la32 = la(false);
    let new = MachineInstruction::new;
    assert_eq!(
        new(opcodes::ADDI_D, &[g(4), g(5), M::Immediate(2048)]).err(),
        Some(EncodeError::OutOfRange { operand: 2 })
    );
    assert_eq!(
        new(opcodes::BEQ, &[g(4), g(5), M::Immediate(2)]).err(),
        Some(EncodeError::Misaligned { operand: 2 })
    );
    assert_eq!(
        new(opcodes::ADD_D, &[g(4), g(5)]).err(),
        Some(EncodeError::InvalidOperands)
    );
    let far = m(
        opcodes::BEQ,
        &[g(4), g(5), M::Reference(image(AT + 0x4_0000))],
    );
    assert_eq!(
        encode_with(&isa, &far, &Numeric).err(),
        Some(EncodeError::OutOfRange { operand: 2 })
    );
    let ld = m(opcodes::LD_D, &[g(4), g(5), M::Immediate(8)]);
    assert_eq!(
        encode_with(&la32, &ld, &Numeric).err(),
        Some(EncodeError::Unsupported)
    );
    let mut pad = [0u8; 8];
    isa.padding(&(), &mut pad).unwrap();
    assert_eq!(pad, [0, 0, 0x40, 0x03, 0, 0, 0x40, 0x03]);
    assert!(isa.padding(&(), &mut [0u8; 2]).is_err());
    assert_eq!(isa.lengths(&(), &ld), Lengths::exactly(4));
}

/// No machine instruction panics the encoder.
#[test]
fn no_panic() {
    let isa = la(true);
    let kinds = [
        g(0),
        g(31),
        M::Register(Reg::new(F, 3)),
        M::Register(Reg::new(VR, 3)),
        M::Register(Reg::NONE),
        M::Immediate(0),
        M::Immediate(-1),
        M::Immediate(i64::MIN),
        M::Immediate(i64::MAX),
        M::Reference(image(AT + 4)),
        M::Reference(image(0).part(Part::Page)),
    ];
    let mut built = 0;
    for opcode in 0..u16::MAX {
        let Some(o) = Opcode::from_index(opcode) else {
            break;
        };
        for n in 0..=4usize {
            for seed in 0..kinds.len() {
                let ops: Vec<M> = (0..n)
                    .map(|k| kinds[(seed + k * 3) % kinds.len()])
                    .collect();
                if let Ok(i) = MachineInstruction::new(o, &ops) {
                    built += 1;
                    let mut out = [0u8; 4];
                    let _ = isa.encode(&(), &i, AT, &Numeric, &mut out, |_| {});
                    let _ = isa.encode(&(), &i, AT, &Unresolved, &mut out, |_| {});
                    let _ = i.with_operand(0, M::Immediate(7));
                }
            }
        }
    }
    assert!(built > 100);
}
