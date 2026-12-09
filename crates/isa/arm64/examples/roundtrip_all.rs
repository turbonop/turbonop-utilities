//! Every 32-bit word (or every `stride`th, from `start`) that decodes,
//! round-tripped through the encoder, sharded across every core:
//!
//! - **exact**: its machine instruction (with addresses as numbers)
//!   encodes, at the same place, back to the word;
//! - **canonical**: with its encoding choices dropped, it encodes to a
//!   word that decodes to the same machine instruction (but for those
//!   choices): the encoder inverts every operand, not only the word's;
//! - **moved**: encoded 1 MiB on, it decodes there to the same machine
//!   instruction (its targets are the same), where they're in reach.
//!
//! Prints the counts and the failures by opcode, with examples.
//!
//!     cargo run --release -p turbonop-arm64 --example roundtrip_all -- [stride] [start] [threads] [from] [to]
//!
//! (`from` and `to`: the groups of 2^20 words to check, of 4096: a run in
//! parts.)
//!
//! (stride 1: all 2^32 words. At idle priority on Windows:
//! `start "" /LOW /B /WAIT target\release\examples\roundtrip_all.exe 1`.)

#![allow(
    clippy::cast_possible_truncation,
    reason = "word arithmetic over a 32-bit space"
)]

use turbonop_global_alloc as _;

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use turbonop_arm64::{Arm64, Encoding, MachineInstruction};
use turbonop_isa::{Encode, EncodeError, Isa, Numeric};

/// The place words are decoded at, and where `moved` moves them.
const PLACE: u64 = 0x1_0000_0000;
const MOVED: u64 = PLACE + 0x10_0000;

#[derive(Default)]
struct Counts {
    words: AtomicU64,
    decoded: AtomicU64,
    exact: AtomicU64,
    choices: AtomicU64,
    canonical: AtomicU64,
    moved: AtomicU64,
    moved_out_of_range: AtomicU64,
}

/// Failures by kind and opcode: how many, and a few words.
type Failures = BTreeMap<(&'static str, &'static str), (u64, Vec<u32>)>;

fn encode(m: &MachineInstruction, place: u64) -> Result<u32, EncodeError> {
    let mut out = [0u8; 4];
    Arm64.encode(&(), m, place, &Numeric, &mut out, |_| {})?;
    Ok(u32::from_le_bytes(out))
}

fn machine(word: u32, place: u64) -> Option<MachineInstruction> {
    let i = Arm64.decode(&(), &word.to_le_bytes(), place).ok()?;
    Some(Arm64.machine_instruction(&(), &i, place, &Numeric))
}

fn check(word: u32, counts: &Counts, failures: &mut Failures) {
    let Ok(i) = turbonop_arm64::decode(word) else {
        return;
    };
    counts.decoded.fetch_add(1, Ordering::Relaxed);
    let name = i.opcode().name();
    let fail = |kind: &'static str, failures: &mut Failures| {
        let e = failures.entry((kind, name)).or_default();
        e.0 += 1;
        if e.1.len() < 4 {
            e.1.push(word);
        }
    };
    let m = Arm64.machine_instruction(&(), &i, PLACE, &Numeric);
    match encode(&m, PLACE) {
        Ok(w) if w == word => {
            counts.exact.fetch_add(1, Ordering::Relaxed);
        }
        Ok(_) => fail("exact: other word", failures),
        Err(EncodeError::InvalidOperands) => fail("exact: invalid operands", failures),
        Err(EncodeError::OutOfRange { .. }) => fail("exact: out of range", failures),
        Err(EncodeError::Misaligned { .. }) => fail("exact: misaligned", failures),
        Err(_) => fail("exact: other error", failures),
    }
    // Canonical: the choices dropped.
    if m.encoding() != Encoding::default() {
        counts.choices.fetch_add(1, Ordering::Relaxed);
        // (Which: should-be bits that don't hold, or others.)
        let kind = if i.should_bits_hold() {
            "choice: other bits"
        } else {
            "choice: should-be bits"
        };
        let e = failures.entry((kind, name)).or_default();
        e.0 += 1;
        if e.1.len() < 4 {
            e.1.push(word);
        }
    }
    let mut plain = m;
    plain.set_encoding(Encoding::default());
    match encode(&plain, PLACE).ok().and_then(|w| machine(w, PLACE)) {
        Some(back) if back.opcode() == m.opcode() && back.operands() == m.operands() => {
            if back.encoding() == Encoding::default() {
                counts.canonical.fetch_add(1, Ordering::Relaxed);
            } else {
                fail("canonical: not canonical", failures);
            }
        }
        Some(_) => fail("canonical: other instruction", failures),
        None => fail("canonical: didn't encode", failures),
    }
    // Moved.
    match encode(&m, MOVED) {
        Ok(w) => match machine(w, MOVED) {
            Some(back) if back == m => {
                counts.moved.fetch_add(1, Ordering::Relaxed);
            }
            _ => fail("moved: other instruction", failures),
        },
        Err(EncodeError::OutOfRange { .. }) => {
            counts.moved_out_of_range.fetch_add(1, Ordering::Relaxed);
        }
        Err(_) => fail("moved: didn't encode", failures),
    }
}

fn main() {
    let arg = |n: usize| std::env::args().nth(n).and_then(|s| s.parse::<u64>().ok());
    let stride = arg(1).unwrap_or(1).max(1);
    let start = arg(2).unwrap_or(0);
    let threads = arg(3).map_or_else(
        || std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
        |n| n as usize,
    );
    let counts = Counts::default();
    let failures: Mutex<Failures> = Mutex::new(BTreeMap::new());
    // Groups of 2^20 words, taken in turn.
    // (Groups `from` to `to`, of 4096: a run in parts.)
    let groups = arg(5).unwrap_or(1 << 12).min(1 << 12);
    let next = AtomicU64::new(arg(4).unwrap_or(0));
    let began = std::time::Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut mine = Failures::new();
                loop {
                    let g = next.fetch_add(1, Ordering::Relaxed);
                    if g >= groups {
                        break;
                    }
                    let first = g << 20;
                    let end = first + (1 << 20);
                    // The first word of the group on the stride.
                    let mut w = if first <= start {
                        start
                    } else {
                        start + (first - start).div_ceil(stride) * stride
                    };
                    while w < end {
                        counts.words.fetch_add(1, Ordering::Relaxed);
                        check(w as u32, &counts, &mut mine);
                        w += stride;
                    }
                }
                let mut all = failures.lock().unwrap();
                for (k, (n, ws)) in mine {
                    let e = all.entry(k).or_default();
                    e.0 += n;
                    for w in ws {
                        if e.1.len() < 4 {
                            e.1.push(w);
                        }
                    }
                }
            });
        }
    });
    let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
    let failures = failures.into_inner().unwrap();
    println!(
        "{} words (stride {stride} from {start:#x}) in {:.1} s on {threads} threads",
        n(&counts.words),
        began.elapsed().as_secs_f64()
    );
    println!("{} decode", n(&counts.decoded));
    println!(
        "exact: {} round-trip ({} with encoding choices)",
        n(&counts.exact),
        n(&counts.choices)
    );
    println!("canonical: {} round-trip", n(&counts.canonical));
    println!(
        "moved: {} round-trip, {} out of range there",
        n(&counts.moved),
        n(&counts.moved_out_of_range)
    );
    let mut by_kind: BTreeMap<&str, (u64, usize)> = BTreeMap::new();
    for ((kind, _), (count, _)) in &failures {
        let e = by_kind.entry(kind).or_default();
        e.0 += count;
        e.1 += 1;
    }
    for (kind, (count, opcodes)) in &by_kind {
        let what = if kind.starts_with("choice") {
            ""
        } else {
            "FAIL "
        };
        println!("{what}{kind}: {count} words, {opcodes} opcodes");
    }
    let mut list: Vec<_> = failures.iter().collect();
    list.sort_by_key(|e| std::cmp::Reverse(e.1.0));
    for ((kind, name), (count, words)) in list.iter().take(200) {
        let ws: Vec<String> = words.iter().map(|w| format!("{w:08x}")).collect();
        println!("  {kind}: {name}: {count} ({})", ws.join(" "));
    }
    if failures.keys().any(|k| !k.0.starts_with("choice")) {
        std::process::exit(1);
    }
}
