//! Decoding throughput: every function body of testdata/wasm's modules
//! and objects, decoded instruction by instruction many times; the best
//! of several rounds, in nanoseconds per instruction.
//!
//! `cargo run --release -p turbonop-wasm-isa --example wasm_decode_speed`

use std::time::Instant;

use turbonop_global_alloc as _;
use turbonop_wasm_isa::code;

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

fn main() {
    let bodies = bodies();
    let reps: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(200);
    let mut best = f64::MAX;
    let mut count = 0u64;
    for _ in 0..5 {
        let start = Instant::now();
        let mut n = 0u64;
        for _ in 0..reps {
            for b in &bodies {
                for (_, r) in code::instructions(b) {
                    if let Ok(i) = r {
                        n += 1;
                        std::hint::black_box(&i);
                    }
                }
            }
        }
        let ns = start.elapsed().as_nanos() as f64 / n as f64;
        best = best.min(ns);
        count = n / reps as u64;
    }
    println!(
        "{} bodies, {count} instructions: decode {best:.2} ns per instruction",
        bodies.len()
    );
}
