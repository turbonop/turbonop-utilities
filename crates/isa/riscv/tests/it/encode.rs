//! The encoder: round trips over every 16-bit word and a sample of the
//! 32-bit ones (RV32 and RV64, every standard extension), machine
//! instructions built by hand (each kind of operand), references and their
//! fixups, compression, and errors. (`examples/roundtrip_all.rs` checks
//! every 32-bit word.)

use std::collections::BTreeMap;

use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::{
    Encode, EncodeError, Fixup, Isa, Label, Lengths, Numeric, Part, Reference, Referent, Resolver,
    SymbolId, Unresolved,
};
use turbonop_riscv::{
    Features, Field, MachineInstruction, MachineOperand as M, Opcode, RiscV, opcodes, x,
};

/// Where words are decoded, and where `moved` moves them (a multiple of
/// 4 KiB on: `auipc`'s addresses stay exact).
const PLACE: u64 = 0x1000_0000;
const MOVED: u64 = PLACE + 0x10_0000;

fn rv(rv64: bool) -> RiscV {
    RiscV {
        features: Features::standard(rv64),
    }
}

/// `m` without its choices encodes, and decodes back to it (but for
/// choices the encoder had to make: bits no operand reads that keep it from
/// decoding as another instruction).
fn canonical(isa: &RiscV, m: &MachineInstruction) -> Result<(), Mismatch> {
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

/// Round trips of `words` (each little-endian, its size by its low bits):
/// how many decoded, and the failures by kind and opcode (a few words of
/// each).
fn round_trips(isa: &RiscV, words: impl Iterator<Item = u32>) -> (u64, BTreeMap<String, Vec<u32>>) {
    let mut decoded = 0;
    let mut failures: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for w in words {
        let bytes = w.to_le_bytes();
        let Ok(i) = isa.decode(&(), &bytes, PLACE) else {
            continue;
        };
        decoded += 1;
        if !turbonop_riscv::redecodes_faithfully(&i) {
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
            let key = format!("{kind} {} ({})", i.opcode().name(), short(&e));
            let v = failures.entry(key).or_default();
            if v.len() < 3 {
                v.push(w & if i.size() == 2 { 0xFFFF } else { u32::MAX });
            }
        }
    }
    (decoded, failures)
}

fn short(e: &Mismatch) -> String {
    match e {
        Mismatch::Bytes { .. } => "other bytes".into(),
        Mismatch::MachineInstruction { .. } => "other machine instruction".into(),
        e => e.to_string(),
    }
}

fn check(name: &str, isa: &RiscV, words: impl Iterator<Item = u32>, at_least: u64) {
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

/// Every 16-bit word (the compressed instructions), RV32 and RV64.
#[test]
fn every_compressed_word() {
    for rv64 in [false, true] {
        check(
            if rv64 { "rv64c" } else { "rv32c" },
            &rv(rv64),
            (0..=0xFFFFu32).filter(|w| w & 3 != 3),
            20_000,
        );
    }
}

/// A sample of the 32-bit words: every 4099th, then pseudo-random ones.
#[test]
fn sampled_words() {
    for rv64 in [false, true] {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let random = (0..400_000).map(move |_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            #[allow(clippy::cast_possible_truncation)]
            let w = x as u32;
            w | 3
        });
        let strided = (0..=u32::MAX / 4099).map(|k| (k * 4099) | 3);
        check(
            if rv64 { "rv64" } else { "rv32" },
            &rv(rv64),
            strided.chain(random),
            100_000,
        );
    }
}

/// Where hand-built instructions are encoded.
const AT: u64 = 0x40_1000;

fn m(opcode: Opcode, operands: &[M]) -> MachineInstruction {
    MachineInstruction::new(opcode, operands).unwrap_or_else(|e| panic!("{}: {e}", opcode.name()))
}

fn r(n: u8) -> M {
    M::Register(x(n))
}

fn f(n: u8) -> M {
    M::Register(turbonop_riscv::f(n))
}

fn v(n: u8) -> M {
    M::Register(turbonop_riscv::v(n))
}

/// An address in the image (as [`Numeric`] symbolizes and resolves them).
fn image(address: u64) -> Reference {
    Reference::address(Referent::Image, address.cast_signed())
}

/// `i` encoded at [`AT`] by `resolver`: its bytes, and its fixups.
fn encode_with<R: Resolver>(
    isa: &RiscV,
    i: &MachineInstruction,
    resolver: &R,
) -> Result<(Vec<u8>, Vec<Fixup<Field>>), EncodeError> {
    let mut out = [0u8; 4];
    let mut fixups = Vec::new();
    let e = isa.encode(&(), i, AT, resolver, &mut out, |f| fixups.push(f))?;
    Ok((e.bytes().to_vec(), fixups))
}

/// Built by hand, each kind of operand: encodes as llvm-mc encodes it
/// (`-mattr=+c,+v,+d`, compression off where the form is 32-bit), decodes
/// back to itself, and its fixups say where its references' bits are.
#[test]
fn built_by_hand() {
    let isa = rv(true);
    let cases: Vec<(MachineInstruction, &[u8])> = vec![
        (
            m(opcodes::ADD, &[r(10), r(11), r(12)]),
            &[0x33, 0x85, 0xc5, 0x00],
        ),
        (
            m(opcodes::ADDI, &[r(10), r(11), M::Immediate(-1)]),
            &[0x13, 0x85, 0xf5, 0xff],
        ),
        (
            m(opcodes::LUI, &[r(10), M::Immediate(0x12345)]),
            &[0x37, 0x55, 0x34, 0x12],
        ),
        (
            m(opcodes::SW, &[r(11), r(10), M::Immediate(8)]),
            &[0x23, 0x24, 0xb5, 0x00],
        ),
        (
            m(opcodes::BEQ, &[r(10), r(11), M::Reference(image(AT + 16))]),
            &[0x63, 0x08, 0xb5, 0x00],
        ),
        (
            m(opcodes::JAL, &[r(1), M::Reference(image(AT + 0x100))]),
            &[0xef, 0x00, 0x00, 0x10],
        ),
        (
            m(opcodes::AUIPC, &[r(10), M::Reference(image(AT + 0x3000))]),
            &[0x17, 0x35, 0x00, 0x00],
        ),
        (
            m(opcodes::C_ADDI, &[r(10), r(10), M::Immediate(1)]),
            &[0x05, 0x05],
        ),
        (
            m(opcodes::C_J, &[M::Reference(image(AT + 8))]),
            &[0x21, 0xa0],
        ),
        (
            m(opcodes::C_BEQZ, &[r(10), M::Reference(image(AT - 4))]),
            &[0x75, 0xdd],
        ),
        (
            m(
                opcodes::VADD_VV,
                &[v(1), v(2), v(3), M::Register(turbonop_riscv::Reg::NONE)],
            ),
            &[0xd7, 0x80, 0x21, 0x02],
        ),
        (
            m(opcodes::VADD_VV, &[v(1), v(2), v(3), v(0)]),
            &[0xd7, 0x80, 0x21, 0x00],
        ),
        (
            m(opcodes::CSRRW, &[r(10), M::Immediate(0x300), r(11)]),
            &[0x73, 0x95, 0x05, 0x30],
        ),
        (
            m(opcodes::FADD_D, &[f(10), f(11), f(12), M::Immediate(1)]),
            &[0x53, 0x95, 0xc5, 0x02],
        ),
        (
            m(opcodes::SLLI, &[r(10), r(11), M::Immediate(63)]),
            &[0x13, 0x95, 0xf5, 0x03],
        ),
        (
            m(opcodes::C_LUI, &[r(10), M::Immediate(0xfffe1)]),
            &[0x05, 0x75],
        ),
        (
            m(opcodes::C_ADDI16SP, &[r(2), r(2), M::Immediate(-64)]),
            &[0x39, 0x71],
        ),
    ];
    for (i, bytes) in &cases {
        let (encoded, _) = encode_with(&isa, i, &Numeric).unwrap_or_else(|e| panic!("{i:?}: {e}"));
        assert_eq!(&encoded, bytes, "{i:?}");
        testing::canonical(&isa, &(), i, AT).unwrap_or_else(|e| panic!("{i:?}: {e}"));
        testing::fixups(&isa, &(), i, AT).unwrap_or_else(|e| panic!("{i:?}: {e}"));
    }
}

/// The fields references go to, and their parts: `%hi`/`%lo` pairs, a
/// `%pcrel_lo` of an `auipc` at a label, and what can't hold them.
#[test]
fn references() {
    let isa = rv(true);
    let symbol = Reference::address(Referent::Symbol(SymbolId(7)), 0x10);
    let hi = symbol.part(Part::Bits {
        shift: 12,
        width: 20,
        adjusted: true,
        checked: false,
    });
    let lo = symbol.part(Part::Bits {
        shift: 0,
        width: 12,
        adjusted: false,
        checked: false,
    });
    // Unresolved: fixups, the fields 0.
    let lui = m(opcodes::LUI, &[r(10), M::Reference(hi)]);
    let (bytes, fixups) = encode_with(&isa, &lui, &Unresolved).unwrap();
    assert_eq!(bytes, [0x37, 0x05, 0x00, 0x00]);
    assert_eq!(
        fixups,
        [Fixup {
            offset: 0,
            field: Field::Upper,
            operand: 1,
            reference: hi
        }]
    );
    let addi = m(opcodes::ADDI, &[r(10), r(10), M::Reference(lo)]);
    let (_, fixups) = encode_with(&isa, &addi, &Unresolved).unwrap();
    assert_eq!(fixups[0].field, Field::LowI);
    let sw = m(opcodes::SW, &[r(11), r(10), M::Reference(lo)]);
    assert_eq!(
        encode_with(&isa, &sw, &Unresolved).unwrap().1[0].field,
        Field::LowS
    );
    let beq = m(opcodes::BEQ, &[r(10), r(11), M::Reference(symbol)]);
    assert_eq!(
        encode_with(&isa, &beq, &Unresolved).unwrap().1[0].field,
        Field::Branch
    );
    let c_j = m(opcodes::C_J, &[M::Reference(symbol)]);
    assert_eq!(
        encode_with(&isa, &c_j, &Unresolved).unwrap().1[0].field,
        Field::CompressedJump
    );

    // Resolved, by a resolver that knows the symbol at 0x12345_FF0 (and
    // the `auipc` at a label): `%hi` rounds up for `%lo`'s sign.
    struct Known;
    impl Resolver for Known {
        fn value(&self, r: &Reference) -> Option<i64> {
            match r.referent {
                Referent::Symbol(SymbolId(7)) => Some(0x1234_5FF0 + r.addend),
                Referent::Label(Label(1)) => Some(AT.cast_signed() - 8),
                Referent::Image => Some(r.addend),
                _ => None,
            }
        }
    }
    let (bytes, fixups) = encode_with(&isa, &lui, &Known).unwrap();
    // (0x1234_6000: lui a0, 0x12346.)
    assert_eq!(u32::from_le_bytes(bytes.try_into().unwrap()), 0x1234_6537);
    // (An absolute reference is a fixup even resolved: an image
    // relocates it.)
    assert_eq!(fixups.len(), 1);
    let (bytes, _) = encode_with(&isa, &addi, &Known).unwrap();
    // (0x000: addi a0, a0, 0.)
    assert_eq!(u32::from_le_bytes(bytes.try_into().unwrap()), 0x0005_0513);
    // A branch resolved: no fixup.
    let near = m(opcodes::BEQ, &[r(10), r(11), M::Reference(image(AT + 16))]);
    assert!(encode_with(&isa, &near, &Known).unwrap().1.is_empty());
    // `%pcrel_lo` of the `auipc` 8 bytes before: the symbol less it.
    let pcrel_lo = symbol.part(Part::PcRelativeLow(Label(1)));
    let addi = m(opcodes::ADDI, &[r(10), r(10), M::Reference(pcrel_lo)]);
    let (bytes, fixups) = encode_with(&isa, &addi, &Known).unwrap();
    let low = (0x1234_6000i64 - (AT.cast_signed() - 8)) & 0xFFF;
    let low = if low >= 0x800 { low - 0x1000 } else { low };
    let want = MachineInstruction::new(opcodes::ADDI, &[r(10), r(10), M::Immediate(low)]).unwrap();
    assert_eq!(bytes, encode_with(&isa, &want, &Numeric).unwrap().0);
    assert_eq!(fixups.len(), 1);
    // Patched: as encoded.
    let (mut bytes, fixups) = encode_with(&isa, &addi, &Unresolved).unwrap();
    isa.patch(
        &fixups[0],
        AT,
        0x1234_6000 - (AT.cast_signed() - 8),
        &mut bytes,
    )
    .unwrap();
    assert_eq!(bytes, encode_with(&isa, &want, &Numeric).unwrap().0);

    // `auipc` with `%pcrel_hi` (its 20 bits, rounded) and exactly.
    let auipc = m(opcodes::AUIPC, &[r(10), M::Reference(hi)]);
    let (bytes, _) = encode_with(&isa, &auipc, &Known).unwrap();
    let want = ((0x1234_6000 - AT.cast_signed()) >> 12) & 0xFFFFF;
    assert_eq!(
        u32::from_le_bytes(bytes.try_into().unwrap()) >> 12,
        u32::try_from(want).unwrap()
    );
    let exact = m(opcodes::AUIPC, &[r(10), M::Reference(image(AT + 0x123))]);
    assert_eq!(
        encode_with(&isa, &exact, &Numeric),
        Err(EncodeError::Misaligned { operand: 1 })
    );
}

/// A branch's target given as a number is its distance; decoded, it is the
/// address that reaches, which encodes to the same bytes.
#[test]
fn a_distance_decodes_as_the_address_it_reaches() {
    let isa = rv(true);
    let cases: [(_, &[M]); 4] = [
        (opcodes::BEQ, &[r(10), r(11), M::Immediate(36)]),
        (opcodes::JAL, &[r(1), M::Immediate(-36)]),
        (opcodes::C_BNEZ, &[r(10), M::Immediate(36)]),
        (opcodes::C_J, &[M::Immediate(-36)]),
    ];
    for (opcode, ops) in cases {
        let (last, rest) = ops.split_last().unwrap();
        let &M::Immediate(distance) = last else {
            unreachable!()
        };
        let mut out = [0u8; 4];
        let e = isa
            .encode(&(), &m(opcode, ops), AT, &Numeric, &mut out, |_| {})
            .unwrap();
        let back = isa.machine_instruction(&(), &e, AT, &Numeric);
        let mut want = rest.to_vec();
        want.push(M::Reference(image(AT.wrapping_add_signed(distance))));
        assert_eq!(back, m(opcode, &want));
        let mut again = [0u8; 4];
        isa.encode(&(), &back, AT, &Numeric, &mut again, |_| {})
            .unwrap();
        assert_eq!(again, out, "{back:?}");
    }
}

/// What can't be built or encoded, said so.
#[test]
fn errors() {
    let isa = rv(true);
    let rv32 = rv(false);
    let new = MachineInstruction::new;
    // Out of range, misaligned, the wrong kind or class, too many
    // references, a tied operand that differs.
    assert_eq!(
        new(opcodes::ADDI, &[r(10), r(11), M::Immediate(2048)]).err(),
        Some(EncodeError::OutOfRange { operand: 2 })
    );
    assert_eq!(
        new(opcodes::BEQ, &[r(10), r(11), M::Immediate(3)]).err(),
        Some(EncodeError::Misaligned { operand: 2 })
    );
    assert_eq!(
        new(opcodes::ADD, &[r(10), r(11), M::Immediate(1)]).err(),
        Some(EncodeError::InvalidOperands)
    );
    assert_eq!(
        new(opcodes::ADD, &[r(10), f(11), r(12)]).err(),
        Some(EncodeError::InvalidOperands)
    );
    assert_eq!(
        new(opcodes::ADD, &[r(10), r(11)]).err(),
        Some(EncodeError::InvalidOperands)
    );
    assert_eq!(
        new(opcodes::C_ADDI, &[r(10), r(11), M::Immediate(1)]).err(),
        Some(EncodeError::InvalidOperands)
    );
    assert_eq!(
        new(
            opcodes::ADDI,
            &[r(10), M::Reference(image(0)), M::Reference(image(0))]
        )
        .err(),
        Some(EncodeError::InvalidOperands)
    );
    // A branch out of reach.
    let far = m(
        opcodes::BEQ,
        &[r(10), r(11), M::Reference(image(AT + 0x10_0000))],
    );
    assert_eq!(
        encode_with(&isa, &far, &Numeric).err(),
        Some(EncodeError::OutOfRange { operand: 2 })
    );
    // Not in RV32: a 6-bit shift; RV64's `ld`.
    let shift = m(opcodes::SLLI, &[r(10), r(11), M::Immediate(63)]);
    assert!(encode_with(&rv32, &shift, &Numeric).is_err());
    let ld = m(opcodes::LD, &[r(10), r(11), M::Immediate(0)]);
    assert_eq!(
        encode_with(&rv32, &ld, &Numeric).err(),
        Some(EncodeError::Unsupported)
    );
    // Decoded as another: `c.addi x0, 0` is `c.nop`'s encoding... and
    // `c.nop` itself encodes.
    assert!(encode_with(&isa, &m(opcodes::C_NOP, &[]), &Numeric).is_ok());
    // Too little room.
    let mut out = [0u8; 2];
    assert_eq!(
        isa.encode(
            &(),
            &m(opcodes::ADD, &[r(1), r(2), r(3)]),
            AT,
            &Numeric,
            &mut out,
            |_| {}
        )
        .err(),
        Some(EncodeError::Truncated { needed: 4 })
    );
    // Padding and lengths.
    let mut pad = [0u8; 6];
    isa.padding(&(), &mut pad).unwrap();
    assert_eq!(pad, [0x13, 0, 0, 0, 0x01, 0]);
    assert!(isa.padding(&(), &mut [0u8; 3]).is_err());
    assert_eq!(
        isa.lengths(&(), &m(opcodes::C_NOP, &[])),
        Lengths::exactly(2)
    );
}

/// `compress` inverts the uncompress table: each full form whose operands
/// a compressed one holds, its first; none where they don't fit.
#[test]
fn compress() {
    let isa = rv(true);
    let c = |i: MachineInstruction| isa.compress(&i).map(|c| c.opcode());
    assert_eq!(
        c(m(opcodes::ADDI, &[r(10), r(10), M::Immediate(1)])),
        Some(opcodes::C_ADDI)
    );
    assert_eq!(
        c(m(opcodes::ADDI, &[r(10), r(0), M::Immediate(5)])),
        Some(opcodes::C_LI)
    );
    assert_eq!(c(m(opcodes::ADDI, &[r(10), r(11), M::Immediate(1)])), None);
    assert_eq!(
        c(m(opcodes::ADD, &[r(10), r(10), r(11)])),
        Some(opcodes::C_ADD)
    );
    assert_eq!(
        c(m(opcodes::ADDI, &[r(10), r(11), M::Immediate(0)])),
        Some(opcodes::C_MV)
    );
    assert_eq!(
        c(m(opcodes::JAL, &[r(0), M::Reference(image(AT + 8))])),
        Some(opcodes::C_J)
    );
    assert_eq!(
        c(m(opcodes::LW, &[r(10), r(11), M::Immediate(8)])),
        Some(opcodes::C_LW)
    );
    assert_eq!(c(m(opcodes::LW, &[r(10), r(11), M::Immediate(2)])), None);
    assert_eq!(
        c(m(opcodes::C_ADDI, &[r(10), r(10), M::Immediate(1)])),
        None
    );
    // Every compressed instruction's full form compresses back to it (or
    // to another that uncompresses to the same).
    for w in (0..=0xFFFFu32).filter(|w| w & 3 != 3) {
        let Ok(i) = isa.decode(&(), &w.to_le_bytes(), AT) else {
            continue;
        };
        let Some(full) = turbonop_riscv::uncompress(&i, &isa.features) else {
            continue;
        };
        let mut out = [0u8; 4];
        let full_m = {
            // (The full form's machine instruction: built from its
            // operands, a branch's target its address.)
            let d = full.decoded();
            let ops: Vec<M> = d
                .operands()
                .iter()
                .enumerate()
                .map(|(k, o)| match *o {
                    turbonop_riscv::Operand::Reg(r) => M::Register(r),
                    turbonop_riscv::Operand::Imm(v) => {
                        let target = d.target().kinds[usize::from(d.inst().ops[k].kind)].target;
                        if target {
                            M::Reference(image(AT.wrapping_add_signed(v)))
                        } else {
                            M::Immediate(v)
                        }
                    }
                })
                .collect();
            m(full.opcode(), &ops)
        };
        let c = isa
            .compress(&full_m)
            .unwrap_or_else(|| panic!("{w:04x}: {full_m:?}"));
        let e = isa.encode(&(), &c, AT, &Numeric, &mut out, |_| {}).unwrap();
        let back = turbonop_riscv::uncompress(&e, &isa.features).unwrap();
        assert_eq!(back.opcode(), full.opcode(), "{w:04x}");
        assert_eq!(
            back.decoded().operands(),
            full.decoded().operands(),
            "{w:04x}"
        );
    }
}

/// No machine instruction panics the encoder: every opcode with operands
/// of every kind, and their machine instructions' edits.
#[test]
fn no_panic() {
    let isa = rv(true);
    let kinds = [
        r(0),
        r(31),
        f(5),
        v(8),
        M::Register(turbonop_riscv::Reg::NONE),
        M::Immediate(0),
        M::Immediate(-1),
        M::Immediate(i64::MIN),
        M::Immediate(i64::MAX),
        M::Reference(image(AT + 4)),
        M::Reference(image(0).part(Part::Page)),
    ];
    let mut built = 0;
    for opcode in 0..1500u16 {
        let Some(o) = turbonop_riscv::Opcode::from_index(opcode) else {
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
