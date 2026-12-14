//! How fast machine instructions are made, read, and encoded: over every
//! `stride`th word that decodes (on one thread), the time per instruction
//! of `machine_instruction`, of reading every operand, and of `encode`;
//! the best of `runs` runs.
//!
//!     cargo run --release -p turbonop-arm64 --example encode_speed -- [stride] [runs]

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    reason = "word arithmetic over a 32-bit space; timings"
)]

use turbonop_global_alloc as _;

use std::hint::black_box;
use std::time::{Duration, Instant};

use turbonop_arm64::{Arm64, EncodedInstruction, MachineInstruction};
use turbonop_isa::{Encode, Numeric};

const PLACE: u64 = 0x1_0000_0000;

/// Words a chunk holds.
const CHUNK: usize = 1 << 16;

#[derive(Default, Clone, Copy)]
struct Times {
    machine: Duration,
    read: Duration,
    encode: Duration,
}

fn run(stride: u64) -> (Times, u64) {
    let mut t = Times::default();
    let mut count = 0u64;
    let mut decoded: Vec<EncodedInstruction> = Vec::with_capacity(CHUNK);
    let mut machines: Vec<MachineInstruction> = Vec::with_capacity(CHUNK);
    let mut w = 0u64;
    while w < 1 << 32 {
        decoded.clear();
        while w < 1 << 32 && decoded.len() < CHUNK {
            if let Ok(i) = turbonop_arm64::decode(w as u32) {
                decoded.push(i);
            }
            w += stride;
        }
        count += decoded.len() as u64;
        machines.clear();
        let began = Instant::now();
        for i in &decoded {
            machines.push(Arm64.machine_instruction(&(), i, PLACE, &Numeric));
        }
        t.machine += began.elapsed();
        let began = Instant::now();
        for m in &machines {
            for o in &m.operands() {
                black_box(*o);
            }
        }
        t.read += began.elapsed();
        let began = Instant::now();
        let mut out = [0u8; 4];
        for m in &machines {
            let _ = black_box(Arm64.encode(&(), m, PLACE, &Numeric, &mut out, |_| {}));
        }
        t.encode += began.elapsed();
    }
    (t, count)
}

fn main() {
    let arg = |n: usize| std::env::args().nth(n).and_then(|s| s.parse::<u64>().ok());
    let stride = arg(1).unwrap_or(31).max(1);
    let runs = arg(2).unwrap_or(3).max(1);
    let mut best: Option<Times> = None;
    let mut count = 0;
    for _ in 0..runs {
        let (t, n) = run(stride);
        count = n;
        best = Some(match best {
            None => t,
            Some(b) => Times {
                machine: b.machine.min(t.machine),
                read: b.read.min(t.read),
                encode: b.encode.min(t.encode),
            },
        });
    }
    let b = best.unwrap_or_default();
    let per = |d: Duration| d.as_nanos() as f64 / count as f64;
    println!(
        "{count} instructions (stride {stride}), best of {runs}: machine_instruction {:.1} ns, operands read {:.1} ns, encode {:.1} ns; size {} bytes",
        per(b.machine),
        per(b.read),
        per(b.encode),
        size_of::<MachineInstruction>()
    );
}
