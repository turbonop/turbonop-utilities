//! Decoding throughput: every T16 halfword, and 2,000,000 random A32 and
//! T32 words, each decoded (and its size read), the best of 5 runs; ns per
//! word.
//!
//!     cargo run --release -p turbonop-arm32 --example throughput

#![allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]

use turbonop_global_alloc as _;

use std::hint::black_box;
use std::time::Instant;

use turbonop_arm32::{decode_a32, decode_t32};

fn words(n: usize, seed: u32) -> Vec<u32> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        })
        .collect()
}

fn best(mut f: impl FnMut() -> u64, n: usize) -> f64 {
    (0..5)
        .map(|_| {
            let t = Instant::now();
            black_box(f());
            t.elapsed().as_nanos() as f64 / n as f64
        })
        .fold(f64::MAX, f64::min)
}

fn main() {
    let a32 = words(2_000_000, 0x1234_5678);
    let t32 = words(2_000_000, 0x9abc_def0);
    let a = best(
        || {
            a32.iter()
                .filter_map(|&w| decode_a32(w))
                .map(|i| u64::from(i.size()))
                .sum()
        },
        a32.len(),
    );
    let t = best(
        || {
            t32.iter()
                .filter_map(|&w| decode_t32((w >> 16) as u16 | 0xE800, Some(w as u16)))
                .map(|i| u64::from(i.size()))
                .sum()
        },
        t32.len(),
    );
    let h = best(
        || {
            (0..=u16::MAX)
                .filter_map(|h| decode_t32(h, Some(0)))
                .map(|i| u64::from(i.size()))
                .sum()
        },
        1 << 16,
    );
    println!("A32 {a:.2} ns/word  T32 {t:.2} ns/word  T16 {h:.2} ns/halfword");
}
