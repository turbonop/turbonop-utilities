//! The encoder: round trips over a sample of the words (MIPS32 Release 2
//! and 6, MIPS64, Octeon; big- and little-endian) and every microMIPS
//! halfword, a sample of microMIPS's 32-bit instructions, machine
//! instructions built by hand (each kind of operand), references and their
//! fixups, and errors. (`examples/roundtrip_all.rs` checks every word.)

use std::collections::BTreeMap;

use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::{
    Encode, EncodeError, Fixup, Isa, Lengths, Numeric, Part, Reference, Referent, Resolver,
    SymbolId, Unresolved,
};
use turbonop_mips::{
    Features, Field, MachineInstruction, MachineOperand as M, Mips, Opcode, Reg, opcodes, r,
};

/// Where words are decoded, and where `moved` moves them (in the same
/// 256 MiB region: jumps stay in reach).
const PLACE: u64 = 0x1000_0000;
const MOVED: u64 = PLACE + 0x10_0000;

/// The configurations: MIPS32 R2 and R6, MIPS64 R2, Octeon, microMIPS R2
/// and R6 (as ELF flags say them).
const CONFIGURATIONS: [(&str, u32, bool); 6] = [
    ("mips32r2", 0x7000_0000, false),
    ("mips32r6", 0x9000_0000, false),
    ("mips64r2", 0x8000_0000, true),
    ("octeon", 0x808B_0000, true),
    ("micromips", 0x7200_0000, false),
    ("micromipsr6", 0x9200_0000, false),
];

fn mips(flags: u32, mips64: bool, big_endian: bool) -> Mips {
    Mips {
        features: Features::from_elf(flags, mips64),
        big_endian,
    }
}

/// `m` without its choices encodes, and decodes back to it (but for
/// choices the encoder had to make).
fn canonical(isa: &Mips, m: &MachineInstruction) -> Result<(), Mismatch> {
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

/// The bytes of `w` (a word, or microMIPS's halfwords, the high first).
fn bytes(isa: &Mips, w: u32) -> [u8; 4] {
    #[allow(clippy::cast_possible_truncation)]
    let (high, low) = ((w >> 16) as u16, w as u16);
    let half = |h: u16| {
        if isa.big_endian {
            h.to_be_bytes()
        } else {
            h.to_le_bytes()
        }
    };
    let (a, b) = (half(high), half(low));
    [a[0], a[1], b[0], b[1]]
}

/// Round trips of `words`: how many decoded, and the failures by kind and
/// opcode (a few words of each).
fn round_trips(isa: &Mips, words: impl Iterator<Item = u32>) -> (u64, BTreeMap<String, Vec<u32>>) {
    let mut decoded = 0;
    let mut failures: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for w in words {
        let bytes = bytes(isa, w);
        let Ok(i) = isa.decode(&(), &bytes, PLACE) else {
            continue;
        };
        decoded += 1;
        if !turbonop_mips::redecodes_faithfully(&i) {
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
                v.push(if i.size() == 2 { w >> 16 } else { w });
            }
        }
    }
    (decoded, failures)
}

fn check(name: &str, isa: &Mips, words: impl Iterator<Item = u32>, at_least: u64) {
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

/// A sample of the words, every 4099th and pseudo-random ones, in each
/// configuration and byte order (microMIPS's: 32-bit instructions, or a
/// 16-bit one and what follows).
#[test]
fn sampled_words() {
    for (name, flags, mips64) in CONFIGURATIONS {
        for big in [true, false] {
            let mut x = 0x2545_F491_4F6C_DD1Du64;
            let random = (0..200_000).map(move |_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                #[allow(clippy::cast_possible_truncation)]
                let w = x as u32;
                w
            });
            let strided = (0..=u32::MAX / 4099).map(|k| k * 4099);
            check(
                &format!("{name} {}", if big { "be" } else { "le" }),
                &mips(flags, mips64, big),
                strided.chain(random),
                100_000,
            );
        }
    }
}

/// Every microMIPS halfword (a 16-bit instruction, or a 32-bit one's
/// first half, with a few second halves), R2 and R6.
#[test]
fn every_micromips_halfword() {
    for (name, flags) in [("micromips", 0x7200_0000), ("micromipsr6", 0x9200_0000)] {
        for big in [true, false] {
            let words =
                (0..=0xFFFFu32).flat_map(|h| [0u32, 0x1234, 0xFFFF, 0x8001].map(|l| h << 16 | l));
            check(
                &format!("{name} {}", if big { "be" } else { "le" }),
                &mips(flags, false, big),
                words,
                100_000,
            );
        }
    }
}

/// Where hand-built instructions are encoded.
const AT: u64 = 0x40_1000;

/// Each of `cases` (llvm-mc's encodings, big-endian, at [`AT`]: `asm |
/// bytes`) built by hand from its operands encodes so, decodes back to
/// itself, and its fixups say where its references' bits are.
fn built(isa: &Mips, cases: &[&[u8]]) {
    for bytes in cases {
        let i = isa
            .decode(&(), bytes, AT)
            .unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
        let decoded = isa.machine_instruction(&(), &i, AT, &Numeric);
        let ops = decoded.operands();
        let hand = MachineInstruction::new(decoded.opcode(), &ops)
            .unwrap_or_else(|e| panic!("{decoded:?}: {e}"));
        assert_eq!(hand, decoded.canonical(), "{bytes:02x?}");
        let mut out = [0u8; 4];
        let e = isa
            .encode(&(), &hand, AT, &Numeric, &mut out, |_| {})
            .unwrap();
        assert_eq!(e.bytes(), *bytes, "{hand:?}");
        testing::canonical(isa, &(), &hand, AT).unwrap_or_else(|e| panic!("{hand:?}: {e}"));
        testing::fixups(isa, &(), &hand, AT).unwrap_or_else(|e| panic!("{hand:?}: {e}"));
    }
}

/// Built by hand, each kind of operand (`dext` and `dins` and microMIPS's
/// compact branches by hand; register lists, pairs, microMIPS's tables of
/// immediates): llvm-mc's encodings.
#[test]
fn built_by_hand() {
    built(
        &mips(0x7000_0000, false, true),
        &[
            &[0x00, 0x64, 0x10, 0x21],
            &[0x24, 0x62, 0xff, 0xff],
            &[0x3c, 0x02, 0x12, 0x34],
            &[0x8f, 0xa2, 0x00, 0x08],
            &[0x10, 0x43, 0x00, 0x04],
            &[0x08, 0x10, 0x04, 0x40],
            &[0x0c, 0x10, 0x04, 0x40],
            &[0x03, 0x20, 0xf8, 0x09],
            &[0x40, 0x02, 0x60, 0x01],
        ],
    );
    built(
        &mips(0x8000_0000, true, true),
        &[
            &[0x7c, 0x62, 0x39, 0x03],
            &[0x7c, 0x62, 0x39, 0x01],
            &[0x7c, 0x62, 0x39, 0x02],
            &[0x7c, 0x62, 0x59, 0x07],
            &[0x7c, 0x62, 0x59, 0x06],
            &[0x7c, 0x62, 0x59, 0x05],
        ],
    );
    built(
        &mips(0x9000_0000, false, true),
        &[
            &[0x20, 0x62, 0x00, 0x04],
            &[0x20, 0x03, 0x00, 0x04],
            &[0xc8, 0x00, 0x00, 0x40],
            &[0xec, 0x48, 0x00, 0x04],
            &[0xec, 0x5e, 0x12, 0x34],
            &[0xd8, 0x40, 0x00, 0x10],
        ],
    );
    built(
        &mips(0x7200_0000, false, true),
        &[
            &[0x30, 0x43, 0xff, 0xff],
            &[0x48, 0x42],
            &[0x8d, 0x04],
            &[0xcc, 0x08],
            &[0x69, 0x41],
            &[0xf4, 0x20, 0x08, 0x80],
            &[0x94, 0x62, 0x00, 0x08],
            &[0x0c, 0x00],
            &[0x45, 0x12],
            &[0x4f, 0xf9],
            &[0x2d, 0x3d],
            &[0x84, 0x34],
            &[0xed, 0x7f],
        ],
    );
    built(
        &mips(0x9200_0000, false, true),
        &[
            &[0x74, 0x43, 0x00, 0x08],
            &[0x74, 0x60, 0x00, 0x08],
            &[0xd4, 0x40, 0x00, 0x04],
            &[0xd4, 0x62, 0x00, 0x04],
            &[0x94, 0x00, 0x00, 0x80],
            &[0x78, 0x40, 0x00, 0x04],
        ],
    );
}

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
    isa: &Mips,
    i: &MachineInstruction,
    resolver: &R,
) -> Result<(Vec<u8>, Vec<Fixup<Field>>), EncodeError> {
    let mut out = [0u8; 4];
    let mut fixups = Vec::new();
    let e = isa.encode(&(), i, AT, resolver, &mut out, |f| fixups.push(f))?;
    Ok((e.bytes().to_vec(), fixups))
}

/// The fields references go to (`%hi`/`%lo`, branches', jumps' regions),
/// and what can't hold them.
#[test]
fn references() {
    let isa = mips(0x7000_0000, false, false);
    let symbol = Reference::address(Referent::Symbol(SymbolId(9)), 0);
    let hi = symbol.part(Part::Bits {
        shift: 16,
        width: 16,
        adjusted: true,
        checked: false,
    });
    let lo = symbol.part(Part::Bits {
        shift: 0,
        width: 16,
        adjusted: false,
        checked: false,
    });
    let field = |i: MachineInstruction| encode_with(&isa, &i, &Unresolved).unwrap().1[0].field;
    assert_eq!(
        field(m(opcodes::LUI, &[g(2), M::Reference(hi)])),
        Field::Upper16
    );
    assert_eq!(
        field(m(opcodes::ADDIU, &[g(2), g(2), M::Reference(lo)])),
        Field::Low16
    );
    assert_eq!(
        field(m(opcodes::JAL, &[M::Reference(symbol)])),
        Field::Jump26
    );
    assert_eq!(
        field(m(opcodes::BEQ, &[g(2), g(3), M::Reference(symbol)])),
        Field::Branch16
    );
    // A jump out of its delay slot's region.
    let far = m(opcodes::J, &[M::Reference(image(0x2000_0000))]);
    assert_eq!(
        encode_with(&isa, &far, &Numeric).err(),
        Some(EncodeError::OutOfRange { operand: 0 })
    );
    // `%hi` resolved: rounded for `%lo`'s sign.
    struct Known;
    impl Resolver for Known {
        fn value(&self, r: &Reference) -> Option<i64> {
            match r.referent {
                Referent::Symbol(_) => Some(0x1234_8010 + r.addend),
                _ => Some(r.addend),
            }
        }
    }
    let (bytes, _) =
        encode_with(&isa, &m(opcodes::LUI, &[g(2), M::Reference(hi)]), &Known).unwrap();
    assert_eq!(bytes, [0x35, 0x12, 0x02, 0x3c]);
}

/// What can't be built or encoded, said so.
#[test]
fn errors() {
    let isa = mips(0x7000_0000, false, true);
    let new = MachineInstruction::new;
    assert_eq!(
        new(opcodes::ADDIU, &[g(2), g(3), M::Immediate(0x8000)]).err(),
        Some(EncodeError::OutOfRange { operand: 2 })
    );
    assert_eq!(
        new(
            opcodes::DEXT,
            &[g(2), g(3), M::Immediate(40), M::Immediate(40)]
        )
        .err(),
        Some(EncodeError::OutOfRange { operand: 2 })
    );
    // microMIPS's in MIPS code, and the reverse; Release 6's removed
    // instructions.
    let micro = m(opcodes::micromips::ADDIU_MM, &[g(2), g(3), M::Immediate(1)]);
    assert_eq!(
        encode_with(&isa, &micro, &Numeric).err(),
        Some(EncodeError::Unsupported)
    );
    let r6 = mips(0x9000_0000, false, true);
    let bovc = m(opcodes::BOVC, &[g(3), g(2), M::Reference(image(AT + 20))]);
    assert_eq!(
        encode_with(&isa, &bovc, &Numeric).err(),
        Some(EncodeError::Unsupported)
    );
    assert!(encode_with(&r6, &bovc, &Numeric).is_ok());
    // `bovc` with rs below rt is `beqc`'s encoding.
    let not_bovc = m(opcodes::BOVC, &[g(2), g(3), M::Reference(image(AT + 20))]);
    assert_eq!(
        encode_with(&r6, &not_bovc, &Numeric).err(),
        Some(EncodeError::InvalidOperands)
    );
    let mut pad = [0u8; 6];
    mips(0x7200_0000, false, true)
        .padding(&(), &mut pad)
        .unwrap();
    assert_eq!(pad, [0, 0, 0, 0, 0x0c, 0x00]);
    assert!(isa.padding(&(), &mut [0u8; 2]).is_err());
    assert_eq!(isa.lengths(&(), &bovc), Lengths::exactly(4));
}

/// No machine instruction panics the encoder (MIPS's and microMIPS's).
#[test]
fn no_panic() {
    let kinds = [
        g(0),
        g(31),
        M::Register(Reg::new(turbonop_mips::files::FPR, 3)),
        M::Register(Reg::NONE),
        M::Immediate(0),
        M::Immediate(4),
        M::Immediate(-1),
        M::Immediate(i64::MIN),
        M::Immediate(i64::MAX),
        M::Reference(image(AT + 4)),
        M::Reference(image(0).part(Part::Page)),
    ];
    let mut built = 0;
    for (isa, first) in [
        (mips(0x9000_0000, true, true), 0u16),
        (mips(0x9200_0000, false, false), 0x8000),
    ] {
        for opcode in first..u16::MAX {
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
    }
    assert!(built > 100);
}
