//! Digests of how every word (or every `n`th) decodes: its opcode and its
//! operands (as `Debug` shows them), by the top 11 bits of the word, one
//! line per group. Run before and after a change to the operand code and
//! compare: a group whose digest differs has a word that decodes
//! differently (`explain` and `operands` then find it).
//!
//!     cargo run --release -p turbonop-arm64 --example operand_digest -- 17 > before.txt

use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU32, Ordering};

fn main() {
    let stride: u32 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
        .max(1);
    let groups: Vec<AtomicU32> = (0..2048).map(|_| AtomicU32::new(0)).collect();
    let next = AtomicU32::new(0);
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut text = String::new();
                loop {
                    let g = next.fetch_add(1, Ordering::Relaxed);
                    if g >= 2048 {
                        break;
                    }
                    let mut digest = 0u32;
                    let first = g << 21;
                    let mut w = first.next_multiple_of(stride);
                    while w >= first && w < first + (1 << 21) {
                        if let Ok(i) = turbonop_arm64::decode(w) {
                            use std::fmt::Write as _;
                            text.clear();
                            let _ = write!(
                                text,
                                "{} {:?}",
                                i.opcode().name(),
                                i.detailed_operands(u64::from(w) << 2)
                            );
                            let mut h = DefaultHasher::new();
                            w.hash(&mut h);
                            text.hash(&mut h);
                            // (Its low 32 bits.)
                            let low = u32::try_from(h.finish() & 0xFFFF_FFFF).unwrap_or(0);
                            digest = digest.wrapping_add(low);
                        }
                        match w.checked_add(stride) {
                            Some(n) => w = n,
                            None => break,
                        }
                    }
                    groups[g as usize].store(digest, Ordering::Relaxed);
                }
            });
        }
    });
    for (g, d) in groups.iter().enumerate() {
        println!("{:08x} {:08x}", g << 21, d.load(Ordering::Relaxed));
    }
}
