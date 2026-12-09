//! The encoder: round trips over a sample of the words and of the prefixed
//! instructions (32- and 64-bit, big- and little-endian), machine
//! instructions built by hand (each kind of operand), references and their
//! fixups, and errors. (`examples/roundtrip_all.rs` checks every word.)

use std::collections::BTreeMap;

use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::{
    Encode, EncodeError, Fixup, Isa, Lengths, Numeric, Part, Reference, Referent, Resolver,
    SymbolId, Unresolved,
};
use turbonop_powerpc::{
    Features, Field, MachineInstruction, MachineOperand as M, Opcode, PowerPc, Reg, ZERO, files,
    opcodes, r,
};

/// Where instructions are decoded, and where `moved` moves them.
const PLACE: u64 = 0x1000_0000;
const MOVED: u64 = PLACE + 0x10_0000;

fn ppc(ppc64: bool, big_endian: bool) -> PowerPc {
    PowerPc {
        features: Features::standard(ppc64),
        big_endian,
    }
}

/// `m` without its choices encodes, and decodes back to it (but for
/// choices the encoder had to make: bits no operand reads that keep it from
/// decoding as another instruction).
fn canonical(isa: &PowerPc, m: &MachineInstruction) -> Result<(), Mismatch> {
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

/// Round trips of `words` (each a word, or a prefixed instruction's two:
/// the prefix the high one): how many decoded, and the failures by kind and
/// opcode (a few of each).
fn round_trips(
    isa: &PowerPc,
    words: impl Iterator<Item = u64>,
) -> (u64, BTreeMap<String, Vec<u64>>) {
    let mut decoded = 0;
    let mut failures: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for w in words {
        #[allow(clippy::cast_possible_truncation)]
        let halves = [(w >> 32) as u32, w as u32];
        let mut bytes = Vec::new();
        for h in halves {
            bytes.extend(if isa.big_endian {
                h.to_be_bytes()
            } else {
                h.to_le_bytes()
            });
        }
        let Ok(i) = isa.decode(&(), &bytes, PLACE) else {
            continue;
        };
        decoded += 1;
        if !turbonop_powerpc::redecodes_faithfully(&i) {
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
                v.push(if i.size() == 8 { w } else { w >> 32 });
            }
        }
    }
    (decoded, failures)
}

fn check(name: &str, isa: &PowerPc, words: impl Iterator<Item = u64>, at_least: u64) {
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

/// A sample of the words (every 4099th, then pseudo-random ones), and of
/// the prefixed instructions, in each configuration.
#[test]
fn sampled_words() {
    for (ppc64, big) in [(true, false), (true, true), (false, true), (false, false)] {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let mut random = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut words: Vec<u64> = (0..=u32::MAX / 4099)
            .map(|k| u64::from(k * 4099) << 32)
            .collect();
        words.extend((0..200_000).map(|_| random() & 0xFFFF_FFFF_0000_0000));
        // (Prefixes: primary opcode 1.)
        words
            .extend((0..300_000).map(|_| random() & 0x03FF_FFFF_FFFF_FFFF | 0x0400_0000_0000_0000));
        check(
            &format!(
                "ppc{} {}",
                if ppc64 { 64 } else { 32 },
                if big { "be" } else { "le" }
            ),
            &ppc(ppc64, big),
            words.into_iter(),
            100_000,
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

fn vs(n: u8) -> M {
    M::Register(Reg::new(files::VS, n))
}

fn image(address: u64) -> Reference {
    Reference::address(Referent::Image, address.cast_signed())
}

/// `i` encoded at [`AT`]: its words (a prefixed one's prefix the high),
/// and its fixups.
fn encode_with<R: Resolver>(
    isa: &PowerPc,
    i: &MachineInstruction,
    resolver: &R,
) -> Result<(u64, Vec<Fixup<Field>>), EncodeError> {
    let mut out = [0u8; 8];
    let mut fixups = Vec::new();
    let e = isa.encode(&(), i, AT, resolver, &mut out, |f| fixups.push(f))?;
    let word = |b: &[u8]| -> u64 {
        let b = [b[0], b[1], b[2], b[3]];
        u64::from(if isa.big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let bytes = e.bytes();
    Ok((
        if bytes.len() == 8 {
            word(&bytes[..4]) << 32 | word(&bytes[4..])
        } else {
            word(bytes)
        },
        fixups,
    ))
}

/// Built by hand, each kind of operand: encodes as llvm-mc encodes it
/// (`-mattr=+prefix-instrs,+vsx`), decodes back to itself, and its fixups
/// say where its references' bits are; little- and big-endian.
#[test]
fn built_by_hand() {
    let cases: Vec<(MachineInstruction, u64)> = vec![
        (m(opcodes::ADD4, &[g(3), g(4), g(5)]), 0x7c64_2a14),
        (
            m(opcodes::ADDI, &[g(3), g(4), M::Immediate(-1)]),
            0x3864_ffff,
        ),
        (
            m(opcodes::ADDIS, &[g(3), g(4), M::Immediate(0x1234)]),
            0x3c64_1234,
        ),
        (
            m(opcodes::ORI, &[g(3), g(4), M::Immediate(0xFFFF)]),
            0x6083_ffff,
        ),
        (m(opcodes::LD, &[g(3), M::Immediate(8), g(4)]), 0xe864_0008),
        (
            m(opcodes::LWZ, &[g(3), M::Immediate(-4), g(1)]),
            0x8061_fffc,
        ),
        (m(opcodes::B, &[M::Reference(image(AT + 16))]), 0x4800_0010),
        (
            m(opcodes::BL, &[M::Reference(image(AT + 0x100))]),
            0x4800_0101,
        ),
        (m(opcodes::BA, &[M::Reference(image(0x100))]), 0x4800_0102),
        (
            m(
                opcodes::GBC,
                &[
                    M::Immediate(12),
                    M::Register(Reg::new(files::CRBIT, 2)),
                    M::Reference(image(AT + 8)),
                ],
            ),
            0x4182_0008,
        ),
        (
            m(
                opcodes::PLDPC,
                &[g(3), M::Reference(image(AT)), M::Immediate(0)],
            ),
            0x0410_0000_e460_0000,
        ),
        (
            m(opcodes::PADDI, &[g(3), g(4), M::Immediate(0x1234_5678)]),
            0x0600_1234_3864_5678,
        ),
        (
            m(opcodes::LXV, &[vs(34), M::Immediate(16), g(4)]),
            0xf444_0019,
        ),
        (
            m(
                opcodes::MTOCRF,
                &[M::Register(Reg::new(files::CR, 0)), g(3)],
            ),
            0x7c78_0120,
        ),
        (m(opcodes::FADD, &[vs(1), vs(2), vs(3)]), 0xfc22_182a),
    ];
    for big in [false, true] {
        let isa = ppc(true, big);
        for (i, word) in &cases {
            let (encoded, _) =
                encode_with(&isa, i, &Numeric).unwrap_or_else(|e| panic!("{i:?}: {e}"));
            assert_eq!(encoded, *word, "{i:?}: {encoded:08x}");
            testing::canonical(&isa, &(), i, AT).unwrap_or_else(|e| panic!("{i:?}: {e}"));
            testing::fixups(&isa, &(), i, AT).unwrap_or_else(|e| panic!("{i:?}: {e}"));
        }
    }
}

/// The fields references go to (`@ha`/`@l`, the TOC's, branches', PC-relative
/// 34 bits), their offsets by byte order, and what can't hold them.
#[test]
fn references() {
    let symbol = Reference::address(Referent::Symbol(SymbolId(5)), 0);
    let ha = symbol.part(Part::Bits {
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
    for big in [false, true] {
        let isa = ppc(true, big);
        let fixup = |i: MachineInstruction| encode_with(&isa, &i, &Unresolved).unwrap().1[0];
        let addis = fixup(m(opcodes::ADDIS, &[g(3), g(2), M::Reference(ha)]));
        assert_eq!(
            (addis.field, addis.offset),
            (Field::Immediate16, if big { 2 } else { 0 })
        );
        assert_eq!(
            fixup(m(opcodes::LD, &[g(3), M::Reference(lo), g(3)])).field,
            Field::Ds14
        );
        assert_eq!(
            fixup(m(opcodes::BL, &[M::Reference(symbol)])).field,
            Field::Branch24
        );
        let pld = fixup(m(
            opcodes::PLDPC,
            &[g(3), M::Reference(symbol), M::Immediate(0)],
        ));
        assert_eq!((pld.field, pld.offset), (Field::PcRelative34, 0));
        // `@ha` resolved: rounded for `@l`'s sign.
        struct Known;
        impl Resolver for Known {
            fn value(&self, r: &Reference) -> Option<i64> {
                match r.referent {
                    Referent::Symbol(_) => Some(0x1234_8010 + r.addend),
                    _ => Some(r.addend),
                }
            }
        }
        let (word, _) = encode_with(
            &isa,
            &m(opcodes::ADDIS, &[g(3), g(2), M::Reference(ha)]),
            &Known,
        )
        .unwrap();
        assert_eq!(word & 0xFFFF, 0x1235);
        let (word, _) = encode_with(
            &isa,
            &m(opcodes::ADDI, &[g(3), g(3), M::Reference(lo)]),
            &Known,
        )
        .unwrap();
        assert_eq!(word & 0xFFFF, 0x8010);
    }
    // 32-bit code: an absolute branch's high addresses (wrapping at 32
    // bits) are its negative values.
    let isa = ppc(false, true);
    let ba = m(opcodes::BA, &[M::Reference(image(0xFFFF_FF00))]);
    assert_eq!(encode_with(&isa, &ba, &Numeric).unwrap().0, 0x4BFF_FF02);
}

/// What can't be built or encoded, said so.
#[test]
fn errors() {
    let isa = ppc(true, false);
    let new = MachineInstruction::new;
    assert_eq!(
        new(opcodes::ADDI, &[g(3), g(4), M::Immediate(0x8000)]).err(),
        Some(EncodeError::OutOfRange { operand: 2 })
    );
    assert_eq!(
        new(opcodes::LD, &[g(3), M::Immediate(6), g(4)]).err(),
        Some(EncodeError::Misaligned { operand: 1 })
    );
    // `addi`'s RA 0 is ZERO (read as 0), not r0.
    assert_eq!(
        new(opcodes::ADDI, &[g(3), g(0), M::Immediate(1)]).err(),
        Some(EncodeError::InvalidOperands)
    );
    assert!(
        new(
            opcodes::ADDI,
            &[g(3), M::Register(Reg::new(files::R, ZERO)), M::Immediate(1)]
        )
        .is_ok()
    );
    let far = m(
        opcodes::GBC,
        &[
            M::Immediate(12),
            M::Register(Reg::new(files::CRBIT, 2)),
            M::Reference(image(AT + 0x10000)),
        ],
    );
    assert_eq!(
        encode_with(&isa, &far, &Numeric).err(),
        Some(EncodeError::OutOfRange { operand: 2 })
    );
    // Prefixed instructions need ISA 3.1's.
    let old = PowerPc {
        features: Features::of(&["64bit"], true),
        big_endian: false,
    };
    let paddi = m(opcodes::PADDI, &[g(3), g(4), M::Immediate(1)]);
    assert_eq!(
        encode_with(&old, &paddi, &Numeric).err(),
        Some(EncodeError::Unsupported)
    );
    assert_eq!(isa.lengths(&(), &paddi), Lengths::exactly(8));
    let mut pad = [0u8; 8];
    ppc(true, true).padding(&(), &mut pad).unwrap();
    assert_eq!(pad, [0x60, 0, 0, 0, 0x60, 0, 0, 0]);
    // `mbar 0` is `eieio`'s encoding: `mbar` takes a bit no operand reads.
    let mbar = m(opcodes::MBAR, &[M::Immediate(0)]);
    let (word, _) = encode_with(&isa, &mbar, &Numeric).unwrap();
    assert_ne!(word, 0x7c00_06ac);
}

/// No machine instruction panics the encoder.
#[test]
fn no_panic() {
    let isa = ppc(true, true);
    let kinds = [
        g(0),
        g(31),
        M::Register(Reg::new(files::R, ZERO)),
        vs(40),
        M::Register(Reg::new(files::CR, 7)),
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
                    let mut out = [0u8; 8];
                    let _ = isa.encode(&(), &i, AT, &Numeric, &mut out, |_| {});
                    let _ = isa.encode(&(), &i, AT, &Unresolved, &mut out, |_| {});
                    let _ = i.with_operand(0, M::Immediate(7));
                }
            }
        }
    }
    assert!(built > 100);
}
