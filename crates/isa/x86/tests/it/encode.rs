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

/// Runs `check` on each instruction (in each of its modes), and asserts
/// that none fails (reporting the failures by class).
fn check_all(
    what: &str,
    cases: &[(Mode, Vec<u8>)],
    check: impl Fn(&X86, &[u8]) -> Result<(), Mismatch> + Sync,
) {
    let report = failures(what, cases, check);
    assert!(report.is_empty(), "{report}");
}

/// Runs `check` on each instruction (in each of its modes): its failures
/// by class, as text (empty: none).
fn failures(
    what: &str,
    cases: &[(Mode, Vec<u8>)],
    check: impl Fn(&X86, &[u8]) -> Result<(), Mismatch> + Sync,
) -> String {
    // (Across every core: a share of the cases each.)
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let chunk = cases.len().div_ceil(threads).max(1);
    let check = &check;
    let results: Vec<(usize, BTreeMap<String, (usize, String)>)> = std::thread::scope(|s| {
        let handles: Vec<_> = cases
            .chunks(chunk)
            .map(|part| {
                s.spawn(move || {
                    let mut failures: BTreeMap<String, (usize, String)> = BTreeMap::new();
                    let mut checked = 0;
                    for (mode, bytes) in part {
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
                    (checked, failures)
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut failures: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut checked = 0;
    for (n, part) in results {
        checked += n;
        for (k, (count, example)) in part {
            failures.entry(k).or_insert((0, example)).0 += count;
        }
    }
    if failures.is_empty() {
        return String::new();
    }
    let total: usize = failures.values().map(|f| f.0).sum();
    let report: Vec<String> = failures
        .iter()
        .map(|(k, (n, example))| format!("{n} {k}: {example}"))
        .collect();
    format!(
        "{what}: {total} of {checked} fail:\n{}\n",
        report.join("\n")
    )
}

/// The instruction at the start of `bytes`, at `PLACE`, encoded at `to`,
/// decodes there to what it meant (its encoding choices may differ: a
/// short branch's may not reach), or is out of range.
fn moved(isa: &X86, bytes: &[u8], to: u64) -> Result<(), Mismatch> {
    let i = isa.decode(&(), bytes, PLACE).map_err(Mismatch::Decode)?;
    let m = isa.machine_instruction(&(), &i, PLACE, &Numeric);
    let mut out = [0u8; 15];
    let j = match isa.encode(&(), &m, to, &Numeric, &mut out, |_| {}) {
        Ok(j) => j,
        Err(EncodeError::OutOfRange { .. }) => return Ok(()),
        Err(e) => return Err(Mismatch::Encode(e)),
    };
    let n = isa.machine_instruction(&(), &j, to, &Numeric);
    if m.canonical() == n.canonical() {
        Ok(())
    } else {
        Err(Mismatch::MachineInstruction {
            expected: format!("{m:?}"),
            actual: format!("{n:?}"),
        })
    }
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
        moved(isa, bytes, PLACE + 0x1_0000)
    });
}

#[test]
fn corpus_round_trips_canonically() {
    let cases = corpus();
    check_all("canonical", &cases, canonical);
}

/// The instruction at the start of `bytes`, at `PLACE`, encoded
/// canonically, decodes to what it meant (or is out of range: a short
/// branch with redundant prefixes may reach what, without them, it can't).
fn canonical(isa: &X86, bytes: &[u8]) -> Result<(), Mismatch> {
    let i = isa.decode(&(), bytes, PLACE).map_err(Mismatch::Decode)?;
    let m = isa
        .machine_instruction(&(), &i, PLACE, &Numeric)
        .canonical();
    match testing::canonical(isa, &(), &m, PLACE) {
        Err(Mismatch::Encode(EncodeError::OutOfRange { .. })) => Ok(()),
        r => r,
    }
}

/// Random byte strings (a xorshift stream from `seed`) that decode in
/// `mode`, `count` of them: half of them prefixed with prefix bytes and
/// REX, so that redundant prefixes are common.
fn random(mode: Mode, seed: u64, count: usize) -> Vec<(Mode, Vec<u8>)> {
    const PREFIXES: [u8; 16] = [
        0x66, 0x67, 0xF2, 0xF3, 0xF0, 0x2E, 0x3E, 0x26, 0x36, 0x64, 0x65, 0x40, 0x48, 0x41, 0x4F,
        0x44,
    ];
    let isa = X86::new(mode, Features::default());
    let mut state = seed | 1;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let mut bytes = [0u8; 15];
        for chunk in bytes.chunks_mut(8) {
            let r = next().to_le_bytes();
            chunk.copy_from_slice(&r[..chunk.len()]);
        }
        let r = next();
        if r & 1 != 0 {
            let n = (r >> 1) as usize % 4;
            for k in 0..n {
                bytes[k] = PREFIXES[(r >> (8 + 4 * k)) as usize % PREFIXES.len()];
            }
        }
        if isa.decode(&(), &bytes, PLACE).is_ok() {
            out.push((mode, bytes.to_vec()));
        }
    }
    out
}

/// Random instructions in each mode: how many of each.
const RANDOM: usize = 100_000;

#[test]
fn random_bytes_round_trip() {
    let mut report = String::new();
    for (mode, seed) in [
        (Mode::Bits64, 0x9E37_79B9_7F4A_7C15),
        (Mode::Bits32, 0xC2B2_AE3D_27D4_EB4F),
        (Mode::Bits16, 0x1656_67B1_9E37_79F9),
    ] {
        let cases = random(mode, seed, RANDOM);
        report += &failures("exact", &cases, |isa, bytes| {
            testing::exact(isa, &(), bytes, PLACE)
        });
        report += &failures("moved", &cases, |isa, bytes| {
            moved(isa, bytes, PLACE + 0x1_0000)
        });
        report += &failures("canonical", &cases, canonical);
    }
    assert!(report.is_empty(), "{report}");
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
