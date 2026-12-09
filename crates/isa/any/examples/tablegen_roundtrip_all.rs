//! Every 32-bit word (or every `stride`th, from `start`) that decodes in a
//! TableGen family configuration, round-tripped through the encoder,
//! sharded across every core:
//!
//! - **exact**: its machine instruction (addresses as numbers) encodes, at
//!   the same place, back to its bytes;
//! - **canonical**: without its encoding choices, it encodes to bytes that
//!   decode to it (but for choices the encoder had to make);
//! - **moved**: encoded 1 MiB on, it decodes there to the same machine
//!   instruction, where its targets are in reach.
//!
//! A word is its bytes as the configuration reads them (microMIPS's: its
//! high halfword first, so a 16-bit instruction is its high half; RISC-V's
//! compressed ones, its low half). A PowerPC prefix word is tried with a
//! few suffixes. Prints the counts and the failures by kind and opcode,
//! with examples.
//!
//!     cargo run --release -p turbonop-isa-any --example tablegen_roundtrip_all -- <configuration> [stride] [start] [threads]
//!
//! Configurations: rv32 rv64 la32 la64 ppc32be ppc32le ppc64be ppc64le
//! mips32r2be mips32r2le mips32r6be mips32r6le mips64r2be mips64r2le
//! octeonbe octeonle micromipsbe micromipsle micromipsr6be micromipsr6le.
//! (stride 1: all 2^32 words; at idle priority on Windows: `start "" /LOW
//! /B /WAIT target\release\examples\tablegen_roundtrip_all.exe rv64 1`.)

#![allow(
    clippy::cast_possible_truncation,
    reason = "word arithmetic over a 32-bit space"
)]

use turbonop_global_alloc as _;

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use turbonop_isa::{Encode, EncodeError, Numeric};

/// Where words are decoded, and where `moved` moves them.
const PLACE: u64 = 0x1000_0000;
const MOVED: u64 = PLACE + 0x10_0000;

#[derive(Default)]
struct Counts {
    decoded: AtomicU64,
    exact: AtomicU64,
    canonical: AtomicU64,
    moved: AtomicU64,
    out_of_range: AtomicU64,
}

/// Failures by kind and opcode: how many, and a few words.
type Failures = BTreeMap<(&'static str, &'static str), (u64, Vec<u64>)>;

/// How a configuration's words are bytes.
#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
    /// microMIPS's: two halfwords, the high first, each so ordered.
    Halves {
        big: bool,
    },
}

fn bytes_of(order: Order, w: u64, size: usize) -> Vec<u8> {
    match order {
        Order::Little if size == 8 => {
            let mut b = ((w >> 32) as u32).to_le_bytes().to_vec();
            b.extend((w as u32).to_le_bytes());
            b
        }
        Order::Big if size == 8 => w.to_be_bytes().to_vec(),
        Order::Little => (w as u32).to_le_bytes().to_vec(),
        Order::Big => (w as u32).to_be_bytes().to_vec(),
        Order::Halves { big } => {
            let half = |h: u16| {
                if big {
                    h.to_be_bytes()
                } else {
                    h.to_le_bytes()
                }
            };
            let (a, b) = (half((w >> 16) as u16), half(w as u16));
            vec![a[0], a[1], b[0], b[1]]
        }
    }
}

/// One word's round trips.
fn check<I: Encode<Context = ()>>(
    isa: &I,
    bytes: &[u8],
    word: u64,
    counts: &Counts,
    failures: &mut Failures,
) where
    I::MachineInstruction: Canonical,
{
    let Ok(i) = isa.decode(&(), bytes, PLACE) else {
        return;
    };
    counts.decoded.fetch_add(1, Ordering::Relaxed);
    let name = turbonop_isa::Opcode::mnemonic(I::opcode(&i));
    let mut fail = |kind: &'static str| {
        let e = failures.entry((kind, name)).or_default();
        e.0 += 1;
        if e.1.len() < 4 {
            e.1.push(word);
        }
    };
    let n = I::len(&i);
    let m = isa.machine_instruction(&(), &i, PLACE, &Numeric);
    let mut out = [0u8; 16];
    match isa.encode(&(), &m, PLACE, &Numeric, &mut out, |_| {}) {
        Ok(e) if I::bytes(&e) == &bytes[..n] => {
            counts.exact.fetch_add(1, Ordering::Relaxed);
        }
        Ok(_) => fail("exact: other bytes"),
        Err(_) => fail("exact: no encoding"),
    }
    // (Canonical: encoding at the place, the choices dropped by
    // re-encoding the operands into a fresh machine instruction.)
    match canonical(isa, &m) {
        Some(true) => {
            counts.canonical.fetch_add(1, Ordering::Relaxed);
        }
        Some(false) => fail("canonical: other machine instruction"),
        None => fail("canonical: no encoding"),
    }
    match isa.encode(&(), &m, MOVED, &Numeric, &mut out, |_| {}) {
        Ok(e) => {
            let back = isa.machine_instruction(&(), &e, MOVED, &Numeric);
            if back == m {
                counts.moved.fetch_add(1, Ordering::Relaxed);
            } else {
                fail("moved: other machine instruction");
            }
        }
        Err(EncodeError::OutOfRange { .. }) => {
            counts.out_of_range.fetch_add(1, Ordering::Relaxed);
        }
        Err(_) => fail("moved: no encoding"),
    }
}

/// Whether `m`'s canonical form encodes and decodes back (but for the
/// encoder's own choices): `None` if it doesn't encode.
fn canonical<I: Encode<Context = ()>>(isa: &I, m: &I::MachineInstruction) -> Option<bool>
where
    I::MachineInstruction: Canonical,
{
    let c = m.canonical_form();
    let mut out = [0u8; 16];
    let e = isa
        .encode(&(), &c, PLACE, &Numeric, &mut out, |_| {})
        .ok()?;
    Some(
        isa.machine_instruction(&(), &e, PLACE, &Numeric)
            .canonical_form()
            == c,
    )
}

/// A machine instruction's canonical form (each crate's `canonical`).
trait Canonical {
    fn canonical_form(&self) -> Self;
}

macro_rules! canonical {
    ($($t:ty),*) => {$(
        impl Canonical for $t {
            fn canonical_form(&self) -> Self {
                self.canonical()
            }
        }
    )*};
}

canonical!(
    turbonop_riscv::MachineInstruction,
    turbonop_loongarch::MachineInstruction,
    turbonop_powerpc::MachineInstruction,
    turbonop_mips::MachineInstruction
);

/// Runs every `stride`th word from `start`, on `threads` threads.
fn run<I: Encode<Context = ()>>(
    isa: &I,
    order: Order,
    prefixed: bool,
    stride: u64,
    start: u64,
    threads: usize,
) where
    I::MachineInstruction: Canonical,
{
    let counts = Counts::default();
    let failures = Mutex::new(Failures::new());
    let next = AtomicU64::new(start);
    let words = AtomicU64::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut mine = Failures::new();
                loop {
                    let first = next.fetch_add(1 << 24, Ordering::Relaxed);
                    if first >= 1 << 32 {
                        break;
                    }
                    let mut w = first + (stride - (first - start) % stride) % stride;
                    while w < first + (1 << 24) && w < 1 << 32 {
                        words.fetch_add(1, Ordering::Relaxed);
                        // (A PowerPC prefix, primary opcode 1: with a few
                        // suffixes.)
                        if prefixed && w >> 26 == 1 {
                            for suffix in
                                [0u64, 0x3860_0000, 0xE800_0000, 0xFFFF_FFFF, w ^ 0x5A5A_5A5A]
                            {
                                let word = w << 32 | (suffix & 0xFFFF_FFFF);
                                check(isa, &bytes_of(order, word, 8), word, &counts, &mut mine);
                            }
                        } else {
                            check(isa, &bytes_of(order, w, 4), w, &counts, &mut mine);
                        }
                        w += stride;
                    }
                }
                let mut all = failures.lock().unwrap();
                for (k, (n, ws)) in mine {
                    let e = all.entry(k).or_default();
                    e.0 += n;
                    e.1.extend(ws.into_iter().take(4usize.saturating_sub(e.1.len())));
                }
            });
        }
    });
    let c = |a: &AtomicU64| a.load(Ordering::Relaxed);
    println!(
        "{} words, {} decoded: {} exact, {} canonical, {} moved ({} out of reach there)",
        c(&words),
        c(&counts.decoded),
        c(&counts.exact),
        c(&counts.canonical),
        c(&counts.moved),
        c(&counts.out_of_range),
    );
    let failures = failures.into_inner().unwrap();
    for ((kind, name), (n, ws)) in &failures {
        println!("  {kind}: {name}: {n} ({ws:08x?})");
    }
    if failures.is_empty() {
        println!("  no failures");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(config) = args.first() else {
        eprintln!("usage: tablegen_roundtrip_all <configuration> [stride] [start] [threads]");
        std::process::exit(2);
    };
    let number =
        |k: usize, default: u64| args.get(k).and_then(|a| a.parse().ok()).unwrap_or(default);
    let stride = number(1, 1).max(1);
    let start = number(2, 0);
    let threads = number(
        3,
        std::thread::available_parallelism().map_or(1, |n| n.get() as u64),
    ) as usize;
    let mips = |flags: u32, mips64: bool, big: bool| turbonop_mips::Mips {
        features: turbonop_mips::Features::from_elf(flags, mips64),
        big_endian: big,
    };
    let order = |big: bool| if big { Order::Big } else { Order::Little };
    match config.as_str() {
        "rv32" | "rv64" => run(
            &turbonop_riscv::RiscV {
                features: turbonop_riscv::Features::standard(config == "rv64"),
            },
            Order::Little,
            false,
            stride,
            start,
            threads,
        ),
        "la32" | "la64" => run(
            &turbonop_loongarch::LoongArch {
                features: turbonop_loongarch::Features::standard(config == "la64"),
            },
            Order::Little,
            false,
            stride,
            start,
            threads,
        ),
        "ppc32be" | "ppc32le" | "ppc64be" | "ppc64le" => {
            let big = config.ends_with("be");
            run(
                &turbonop_powerpc::PowerPc {
                    features: turbonop_powerpc::Features::standard(config.starts_with("ppc64")),
                    big_endian: big,
                },
                order(big),
                true,
                stride,
                start,
                threads,
            );
        }
        c => {
            let big = c.ends_with("be");
            let (flags, mips64, halves) = match c.trim_end_matches("be").trim_end_matches("le") {
                "mips32r2" => (0x7000_0000, false, false),
                "mips32r6" => (0x9000_0000, false, false),
                "mips64r2" => (0x8000_0000, true, false),
                "octeon" => (0x808B_0000, true, false),
                "micromips" => (0x7200_0000, false, true),
                "micromipsr6" => (0x9200_0000, false, true),
                _ => {
                    eprintln!("unknown configuration {c}");
                    std::process::exit(2);
                }
            };
            run(
                &mips(flags, mips64, big),
                if halves {
                    Order::Halves { big }
                } else {
                    order(big)
                },
                false,
                stride,
                start,
                threads,
            );
        }
    }
}
