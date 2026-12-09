//! Decoding throughput: every function body of testdata/wasm's modules
//! and objects, decoded instruction by instruction many times; the best
//! of several rounds, in nanoseconds per instruction: decoded, and
//! decoded with every immediate read (a vector's items each).
//!
//! `cargo run --release -p turbonop-wasm-isa --example wasm_decode_speed`

use std::time::Instant;

use turbonop_global_alloc as _;
use turbonop_wasm_isa::code::{self, Imm};

fn bodies() -> Vec<Vec<u8>> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/wasm");
    let mut paths: Vec<_> = std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "wasm" || e == "o"))
        .collect();
    paths.sort();
    let mut out = Vec::new();
    for p in paths {
        let data = std::fs::read(&p).unwrap();
        let Ok(m) = turbonop_wasm::Module::parse(&data) else {
            continue;
        };
        for f in m.functions() {
            let Some((_, body)) = m.body(&f) else {
                continue;
            };
            let Ok(locals) = code::locals(body) else {
                continue;
            };
            out.push(body[locals.code_start..].to_vec());
        }
    }
    out
}

/// The best of 5 rounds of `reps` passes over `bodies`, each instruction
/// given to `f`: nanoseconds per instruction, and how many a pass has.
fn time(bodies: &[Vec<u8>], reps: usize, f: impl Fn(&code::EncodedInstruction)) -> (f64, u64) {
    let mut best = f64::MAX;
    let mut count = 0u64;
    for _ in 0..5 {
        let start = Instant::now();
        let mut n = 0u64;
        for _ in 0..reps {
            for b in bodies {
                for (_, r) in code::instructions(b) {
                    if let Ok(i) = r {
                        n += 1;
                        f(&i);
                    }
                }
            }
        }
        let ns = start.elapsed().as_nanos() as f64 / n as f64;
        best = best.min(ns);
        count = n / reps as u64;
    }
    (best, count)
}

fn main() {
    let bodies = bodies();
    let reps: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(200);
    let (decode, count) = time(&bodies, reps, |i| {
        std::hint::black_box(i);
    });
    let (immediates, _) = time(&bodies, reps, |i| match i.immediates() {
        Imm::BrTable(labels) => labels.for_each(|l| {
            std::hint::black_box(l);
        }),
        Imm::SelectT(types) => types.for_each(|t| {
            std::hint::black_box(t);
        }),
        Imm::TryTable(b, catches) => {
            std::hint::black_box(b);
            catches.for_each(|c| {
                std::hint::black_box(c);
            });
        }
        imm => {
            std::hint::black_box(imm);
        }
    });
    println!(
        "{} bodies, {count} instructions: decode {decode:.2} ns per instruction; with immediates {immediates:.2}",
        bodies.len()
    );
}
