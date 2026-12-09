//! The encoder: round trips over a sample of the words and of the prefixed
//! instructions (32- and 64-bit, big- and little-endian), machine
//! instructions built by hand (each kind of operand), references and their
//! fixups, and errors. (`examples/roundtrip_all.rs` checks every word.)

use std::collections::BTreeMap;

use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::{Encode, EncodeError, Isa, Numeric};
use turbonop_powerpc::{Features, MachineInstruction, PowerPc};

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

/// Round trips of `words` (each a word, or a prefixed instruction's two:
/// the prefix the high one): how many decoded, and the failures by kind and
/// opcode (a few of each).
fn round_trips(isa: &PowerPc, words: impl Iterator<Item = u64>) -> (u64, BTreeMap<String, Vec<u64>>) {
    let mut decoded = 0;
    let mut failures: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for w in words {
        #[allow(clippy::cast_possible_truncation)]
        let halves = [(w >> 32) as u32, w as u32];
        let mut bytes = Vec::new();
        for h in halves {
            bytes.extend(if isa.big_endian { h.to_be_bytes() } else { h.to_le_bytes() });
        }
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
        let mut words: Vec<u64> = (0..=u32::MAX / 4099).map(|k| u64::from(k * 4099) << 32).collect();
        words.extend((0..200_000).map(|_| random() & 0xFFFF_FFFF_0000_0000));
        // (Prefixes: primary opcode 1.)
        words.extend((0..300_000).map(|_| random() & 0x03FF_FFFF_FFFF_FFFF | 0x0400_0000_0000_0000));
        check(
            &format!("ppc{} {}", if ppc64 { 64 } else { 32 }, if big { "be" } else { "le" }),
            &ppc(ppc64, big),
            words.into_iter(),
            100_000,
        );
    }
}
