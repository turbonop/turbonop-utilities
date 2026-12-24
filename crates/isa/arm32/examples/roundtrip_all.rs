//! Every A32 word, or T32 instruction (16-bit: every halfword; 32-bit:
//! every pair), or every `stride`th from `start`, that decodes,
//! round-tripped through the encoder, sharded across every core:
//!
//! - **exact**: its machine instruction (with addresses as numbers)
//!   encodes, at the same place, back to its bytes;
//! - **canonical**: with its encoding choices dropped, it encodes to bytes
//!   that decode to the same machine instruction (but for those choices):
//!   the encoder inverts every operand, not only the word's;
//! - **moved**: encoded 1 MiB on, it decodes there to the same machine
//!   instruction (its targets are the same), where they're in reach;
//! - **fixups**: encoded with its reference unresolved, then patched, it
//!   is the same bytes.
//!
//! Prints the counts and the failures by opcode, with examples.
//!
//!     cargo run --release -p turbonop-arm32 --example roundtrip_all -- <a32|t16|t32> [stride] [start] [threads] [from] [to] [it]
//!
//! (`from` and `to`: the groups of 2^20 words to check, of 4096: a run in
//! parts. For T32, a word is the first halfword in the top half; for T16,
//! the halfword, and there is one group. `it`: the instructions are in
//! an IT block, its condition EQ.)
//!
//! (stride 1: all 2^32 words. At idle priority on Windows:
//! `start "" /LOW /B /WAIT target\release\examples\roundtrip_all.exe a32 1`.)

#![allow(
    clippy::cast_possible_truncation,
    reason = "word arithmetic over a 32-bit space"
)]

use turbonop_global_alloc as _;

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use turbonop_arm32::{A32, Condition, Context, Encoding, T32, is_t32_wide};
use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::{Encode, EncodeError, Numeric};

/// The place words are decoded at, and where `moved` moves them.
const PLACE: u64 = 0x1000_0000;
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
    moved_choice: AtomicU64,
    fixups: AtomicU64,
}

/// Failures by kind and opcode: how many, and a few words.
type Failures = BTreeMap<(&'static str, &'static str), (u64, Vec<u32>)>;

fn kind_of(e: &Mismatch, what: &'static [&'static str; 5]) -> &'static str {
    match e {
        Mismatch::Bytes { .. } => what[0],
        Mismatch::MachineInstruction { .. } => what[1],
        Mismatch::Encode(EncodeError::OutOfRange { .. }) => what[2],
        Mismatch::Encode(_) => what[3],
        Mismatch::Decode(_) => what[4],
    }
}

fn check<
    I: Encode<
            EncodedInstruction = turbonop_arm32::EncodedInstruction,
            MachineInstruction = turbonop_arm32::MachineInstruction,
        >,
>(
    isa: &I,
    cx: &I::Context,
    word: u32,
    bytes: &[u8],
    counts: &Counts,
    failures: &mut Failures,
) {
    let Ok(i) = isa.decode(cx, bytes, PLACE) else {
        return;
    };
    counts.decoded.fetch_add(1, Ordering::Relaxed);
    let m = isa.machine_instruction(cx, &i, PLACE, &Numeric);
    let name = i.opcode().name();
    let fail = |kind: &'static str, failures: &mut Failures| {
        let e = failures.entry((kind, name)).or_default();
        e.0 += 1;
        if e.1.len() < 4 {
            e.1.push(word);
        }
    };
    match testing::exact(isa, cx, bytes, PLACE) {
        Ok(()) => {
            counts.exact.fetch_add(1, Ordering::Relaxed);
        }
        Err(e) => fail(
            kind_of(
                &e,
                &[
                    "exact: other bytes",
                    "exact: ?",
                    "exact: out of range",
                    "exact: didn't encode",
                    "exact: didn't decode",
                ],
            ),
            failures,
        ),
    }
    if m.encoding() != Encoding::default() {
        counts.choices.fetch_add(1, Ordering::Relaxed);
        fail("choice", failures);
    }
    let mut plain = m;
    plain.set_encoding(Encoding::default());
    if plain.encoding() != Encoding::default() {
        fail("canonical: choices kept", failures);
    }
    match testing::canonical(isa, cx, &plain, PLACE) {
        Ok(()) => {
            counts.canonical.fetch_add(1, Ordering::Relaxed);
        }
        Err(e) => fail(
            kind_of(
                &e,
                &[
                    "canonical: ?",
                    "canonical: other instruction",
                    "canonical: out of range",
                    "canonical: didn't encode",
                    "canonical: didn't decode",
                ],
            ),
            failures,
        ),
    }
    match testing::moved(isa, cx, bytes, PLACE, MOVED) {
        Ok(()) => {
            counts.moved.fetch_add(1, Ordering::Relaxed);
        }
        // (Choices that don't hold there.)
        Err(Mismatch::MachineInstruction { .. }) if choice_lost(isa, cx, &m) => {
            counts.moved_choice.fetch_add(1, Ordering::Relaxed);
        }
        Err(Mismatch::Encode(EncodeError::OutOfRange { .. })) => {
            counts.moved_out_of_range.fetch_add(1, Ordering::Relaxed);
        }
        Err(e) => fail(
            kind_of(
                &e,
                &[
                    "moved: ?",
                    "moved: other instruction",
                    "moved: ?",
                    "moved: didn't encode",
                    "moved: didn't decode",
                ],
            ),
            failures,
        ),
    }
    match testing::fixups(isa, cx, &m, PLACE) {
        Ok(()) => {
            counts.fixups.fetch_add(1, Ordering::Relaxed);
        }
        Err(e) => fail(
            kind_of(
                &e,
                &[
                    "fixups: other bytes",
                    "fixups: ?",
                    "fixups: out of range",
                    "fixups: didn't encode",
                    "fixups: didn't decode",
                ],
            ),
            failures,
        ),
    }
}

/// Whether `m` moved decodes as itself but for its encoding choices, which
/// don't hold there (a 32-bit form chosen where the 16-bit one is out of
/// reach, ADR's rotation where the other form is needed).
fn choice_lost<
    I: Encode<
            EncodedInstruction = turbonop_arm32::EncodedInstruction,
            MachineInstruction = turbonop_arm32::MachineInstruction,
        >,
>(
    isa: &I,
    cx: &I::Context,
    m: &turbonop_arm32::MachineInstruction,
) -> bool {
    let mut out = [0u8; 4];
    let Ok(i) = isa.encode(cx, m, MOVED, &Numeric, &mut out, |_| {}) else {
        return false;
    };
    let mut back = isa.machine_instruction(cx, &i, MOVED, &Numeric);
    back.set_encoding(m.encoding());
    back == *m
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Set {
    A32,
    T16,
    T32,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let set = match args.get(1).map(String::as_str) {
        Some("a32") => Set::A32,
        Some("t16") => Set::T16,
        Some("t32") => Set::T32,
        _ => {
            eprintln!(
                "usage: roundtrip_all <a32|t16|t32> [stride] [start] [threads] [from] [to] [it]"
            );
            std::process::exit(2);
        }
    };
    let arg = |n: usize| args.get(n).and_then(|s| s.parse::<u64>().ok());
    let stride = arg(2).unwrap_or(1).max(1);
    let start = arg(3).unwrap_or(0);
    let threads = arg(4).map_or_else(
        || std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
        |n| n as usize,
    );
    let it = args.iter().any(|a| a == "it");
    let mut cx = Context::new();
    if it {
        cx.insert(PLACE, Condition::Eq);
        cx.insert(MOVED, Condition::Eq);
    }
    let counts = Counts::default();
    let failures: Mutex<Failures> = Mutex::new(BTreeMap::new());
    // Groups of 2^20 words, taken in turn (T16: one, of 2^16).
    let all = if set == Set::T16 { 1 } else { 1 << 12 };
    let groups = arg(6).unwrap_or(all).min(all);
    let next = AtomicU64::new(arg(5).unwrap_or(0));
    let group_len: u64 = if set == Set::T16 { 1 << 16 } else { 1 << 20 };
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
                    let first = g * group_len;
                    let end = first + group_len;
                    let mut w = if first <= start {
                        start
                    } else {
                        start + (first - start).div_ceil(stride) * stride
                    };
                    while w < end {
                        let word = w as u32;
                        w += stride;
                        match set {
                            Set::A32 => {
                                counts.words.fetch_add(1, Ordering::Relaxed);
                                check(
                                    &A32,
                                    &turbonop_arm32::Context::new(),
                                    word,
                                    &word.to_le_bytes(),
                                    &counts,
                                    &mut mine,
                                );
                            }
                            Set::T16 => {
                                if is_t32_wide(word as u16) {
                                    continue;
                                }
                                counts.words.fetch_add(1, Ordering::Relaxed);
                                let [a, b] = (word as u16).to_le_bytes();
                                check(&T32, &cx, word, &[a, b], &counts, &mut mine);
                            }
                            Set::T32 => {
                                if !is_t32_wide((word >> 16) as u16) {
                                    continue;
                                }
                                counts.words.fetch_add(1, Ordering::Relaxed);
                                let [a, b] = ((word >> 16) as u16).to_le_bytes();
                                let [c, d] = (word as u16).to_le_bytes();
                                check(&T32, &cx, word, &[a, b, c, d], &counts, &mut mine);
                            }
                        }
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
        "{} words (stride {stride} from {start:#x}{}) in {:.1} s on {threads} threads",
        n(&counts.words),
        if it { ", in an IT block" } else { "" },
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
        "moved: {} round-trip, {} out of range there, {} with choices that don't hold there",
        n(&counts.moved),
        n(&counts.moved_out_of_range),
        n(&counts.moved_choice)
    );
    println!("fixups: {} round-trip", n(&counts.fixups));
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
    list.sort_by_key(|e| (e.0.0.starts_with("choice"), std::cmp::Reverse(e.1.0)));
    for ((kind, name), (count, words)) in list.iter().take(200) {
        let ws: Vec<String> = words.iter().map(|w| format!("{w:08x}")).collect();
        println!("  {kind}: {name}: {count} ({})", ws.join(" "));
    }
    if failures.keys().any(|k| !k.0.starts_with("choice")) {
        std::process::exit(1);
    }
}
