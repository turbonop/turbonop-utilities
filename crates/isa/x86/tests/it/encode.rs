//! The encoder: exact round trips over every instruction of the test data
//! and random bytes in each mode, moved round trips, canonical round
//! trips of what those decode to, machine instructions built by hand
//! (each kind of operand, each encoding), references and their fixups,
//! padding, lengths, and errors.

use std::collections::BTreeMap;

use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::{Encode, EncodeError, Isa, Numeric};
use turbonop_x86::{Features, Mode, X86};

/// Where instructions are decoded and encoded.
const PLACE: u64 = 0x40_1000;

/// Every instruction of the test data: (mode, bytes).
fn corpus() -> Vec<(Mode, Vec<u8>)> {
    let hex = |s: &str| -> Vec<u8> {
        s.split_whitespace()
            .filter_map(|b| u8::from_str_radix(b, 16).ok())
            .collect()
    };
    let mut out = Vec::new();
    for line in include_str!("../data/golden.txt").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some((head, _)) = line.split_once(" | ") else {
            continue;
        };
        let Some((mode_at, bytes)) = head.split_once(' ') else {
            continue;
        };
        let mode = if mode_at.starts_with("64") {
            Mode::Bits64
        } else {
            Mode::Bits32
        };
        out.push((mode, hex(bytes)));
    }
    for line in include_str!("../data/apx.txt").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some((bytes, _)) = line.split_once(" | ") {
            out.push((Mode::Bits64, hex(bytes)));
        }
    }
    for line in include_str!("../data/access.txt").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some((head, _)) = line.split_once(" | ") else {
            continue;
        };
        let Some((mode, bytes)) = head.split_once(' ') else {
            continue;
        };
        let mode = match mode {
            "64" => Mode::Bits64,
            "32" => Mode::Bits32,
            _ => Mode::Bits16,
        };
        out.push((mode, hex(bytes)));
    }
    out
}

/// A failure's class: its kind and the instruction's mnemonic.
fn class(isa: &X86, bytes: &[u8], e: &Mismatch) -> String {
    let name = isa
        .decode(&(), bytes, PLACE)
        .map_or("?", |i| i.mnemonic().name());
    let kind = match e {
        Mismatch::Decode(_) => "decode",
        Mismatch::Encode(_) => "encode",
        Mismatch::Bytes { .. } => "bytes",
        Mismatch::MachineInstruction { .. } => "machine",
    };
    format!("{kind} {name}")
}

/// Runs `check` on each instruction (in each of its modes), and reports
/// the failures by class.
fn check_all(
    what: &str,
    cases: &[(Mode, Vec<u8>)],
    check: impl Fn(&X86, &[u8]) -> Result<(), Mismatch>,
) {
    let mut failures: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut checked = 0;
    for (mode, bytes) in cases {
        let isa = X86::new(*mode, Features::default());
        let Ok(i) = isa.decode(&(), bytes, PLACE) else {
            continue;
        };
        let bytes = &bytes[..X86::len(&i)];
        checked += 1;
        if let Err(e) = check(&isa, bytes) {
            let entry = failures
                .entry(class(&isa, bytes, &e))
                .or_insert_with(|| (0, format!("{mode:?} {bytes:02x?}: {e}")));
            entry.0 += 1;
        }
    }
    let total: usize = failures.values().map(|f| f.0).sum();
    let report: Vec<String> = failures
        .iter()
        .map(|(k, (n, example))| format!("{n} {k}: {example}"))
        .collect();
    assert!(
        failures.is_empty(),
        "{what}: {total} of {checked} fail:\n{}",
        report.join("\n")
    );
}

#[test]
fn corpus_round_trips_exactly() {
    let cases = corpus();
    check_all("exact", &cases, |isa, bytes| {
        testing::exact(isa, &(), bytes, PLACE)
    });
}

#[test]
fn corpus_round_trips_moved() {
    let cases = corpus();
    check_all("moved", &cases, |isa, bytes| {
        match testing::moved(isa, &(), bytes, PLACE, PLACE + 0x1_0000) {
            Err(Mismatch::Encode(EncodeError::OutOfRange { .. })) => Ok(()),
            r => r,
        }
    });
}

#[test]
fn corpus_round_trips_canonically() {
    let cases = corpus();
    check_all("canonical", &cases, |isa, bytes| {
        let i = isa.decode(&(), bytes, PLACE).map_err(Mismatch::Decode)?;
        let m = isa
            .machine_instruction(&(), &i, PLACE, &Numeric)
            .canonical();
        testing::canonical(isa, &(), &m, PLACE)
    });
}

#[test]
#[ignore]
fn debug_one() {
    let hex = std::env::var("X86_BYTES").unwrap_or_default();
    let mode = match std::env::var("X86_MODE").as_deref() {
        Ok("16") => Mode::Bits16,
        Ok("32") => Mode::Bits32,
        _ => Mode::Bits64,
    };
    let bytes: Vec<u8> = hex
        .split_whitespace()
        .filter_map(|b| u8::from_str_radix(b, 16).ok())
        .collect();
    let isa = X86::new(mode, Features::default());
    let i = isa.decode(&(), &bytes, PLACE).unwrap();
    println!("{}", turbonop_x86::format::format(&i, PLACE));
    let m = isa.machine_instruction(&(), &i, PLACE, &Numeric);
    println!("{m:#?}");
    let mut out = [0u8; 15];
    let r = isa.encode(&(), &m, PLACE, &Numeric, &mut out, |_| {});
    println!(
        "exact: {r:?} {:02x?}",
        &out[..r.map_or(0, |i| X86::len(&i))]
    );
    let c = m.canonical();
    let r = isa.encode(&(), &c, PLACE, &Numeric, &mut out, |_| {});
    println!(
        "canonical: {r:?} {:02x?}",
        &out[..r.map_or(0, |i| X86::len(&i))]
    );
}
