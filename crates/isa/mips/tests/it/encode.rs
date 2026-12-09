//! The encoder: round trips over a sample of the words (MIPS32 Release 2
//! and 6, MIPS64, Octeon; big- and little-endian) and every microMIPS
//! halfword, a sample of microMIPS's 32-bit instructions, machine
//! instructions built by hand (each kind of operand), references and their
//! fixups, and errors. (`examples/roundtrip_all.rs` checks every word.)

use std::collections::BTreeMap;

use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::{Encode, EncodeError, Isa, Numeric};
use turbonop_mips::{Features, MachineInstruction, Mips};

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
    let back = isa.machine_instruction(&(), &e, PLACE, &Numeric).canonical();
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
    let half = |h: u16| if isa.big_endian { h.to_be_bytes() } else { h.to_le_bytes() };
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
        let exact = testing::exact(isa, &(), &bytes, PLACE).err().map(|e| ("exact", e));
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
            let words = (0..=0xFFFFu32).flat_map(|h| [0u32, 0x1234, 0xFFFF, 0x8001].map(|l| h << 16 | l));
            check(
                &format!("{name} {}", if big { "be" } else { "le" }),
                &mips(flags, false, big),
                words,
                100_000,
            );
        }
    }
}
