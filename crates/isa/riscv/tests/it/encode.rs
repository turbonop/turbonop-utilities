//! The encoder: round trips over every 16-bit word and a sample of the
//! 32-bit ones (RV32 and RV64, every standard extension), machine
//! instructions built by hand (each kind of operand), references and their
//! fixups, compression, and errors. (`examples/roundtrip_all.rs` checks
//! every 32-bit word.)

use std::collections::BTreeMap;

use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::{
    Encode, EncodeError, Fixup, Isa, Label, Lengths, Numeric, Part, Reference, Referent, Resolver,
    SymbolId, Symbolizer, Unresolved,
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
        let exact = testing::exact(isa, &(), &bytes, PLACE).err().map(|e| ("exact", e));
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
        let strided = (0..=u32::MAX / 4099).map(|k| k * 4099 | 3);
        check(
            if rv64 { "rv64" } else { "rv32" },
            &rv(rv64),
            strided.chain(random),
            100_000,
        );
    }
}
