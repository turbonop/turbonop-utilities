//! The decoder's throughput over a PE image's code: linear sweeps of its
//! largest executable section, as 64-bit (or 32-bit) code, timed one by
//! one; prints the best and the median sweep.
//!
//!     cargo run --release -p turbonop-x86 --example throughput -- edgehtml.dll [sweeps] [what]
//!
//! `what` is what each instruction is asked after it decodes: `decode`
//! (nothing; the default), `flow` (its control flow), or `operands` (its
//! operands).

use turbonop_global_alloc as _;

use std::hint::black_box;
use std::time::Instant;

use turbonop_x86::{Mode, decode};

/// The largest executable section of a PE image: its bytes, and whether
/// the image is 64-bit.
fn code(image: &[u8]) -> Option<(&[u8], bool)> {
    let u16_at = |o: usize| Some(u16::from_le_bytes(image.get(o..o + 2)?.try_into().ok()?));
    let u32_at = |o: usize| Some(u32::from_le_bytes(image.get(o..o + 4)?.try_into().ok()?));
    let pe = usize::try_from(u32_at(0x3C)?).ok()?;
    let machine = u16_at(pe + 4)?;
    let sections = usize::from(u16_at(pe + 6)?);
    let optional = usize::from(u16_at(pe + 20)?);
    let first = pe + 24 + optional;
    let mut best: Option<&[u8]> = None;
    for s in 0..sections {
        let h = first + s * 40;
        let size = usize::try_from(u32_at(h + 16)?).ok()?;
        let offset = usize::try_from(u32_at(h + 20)?).ok()?;
        let flags = u32_at(h + 36)?;
        if flags & 0x2000_0000 != 0 && best.is_none_or(|b| b.len() < size) {
            best = image.get(offset..offset + size);
        }
    }
    Some((best?, machine == 0x8664))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(path) = args.first() else {
        eprintln!("usage: throughput <image> [sweeps] [decode|flow|operands]");
        std::process::exit(2);
    };
    let sweeps: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(10);
    let what = args.get(2).map_or("decode", String::as_str);
    let data = std::fs::read(path).unwrap_or_default();
    let Some((code, is64)) = code(&data) else {
        eprintln!("{path}: not a PE image with code");
        std::process::exit(1);
    };
    let mode = if is64 { Mode::Bits64 } else { Mode::Bits32 };
    let mut times = Vec::with_capacity(sweeps);
    let mut count = 0u64;
    for _ in 0..sweeps {
        let start = Instant::now();
        let (mut at, mut n, mut sum) = (0usize, 0u64, 0u64);
        while at < code.len() {
            match decode(&code[at..], mode) {
                Ok(i) => {
                    let i = black_box(i);
                    match what {
                        "flow" => {
                            sum += match i.flow(at as u64).target {
                                turbonop_isa::Target::Direct(t) => t,
                                _ => 1,
                            }
                        }
                        "operands" => sum += i.operands().len() as u64,
                        _ => {}
                    }
                    at += i.len().max(1);
                    n += 1;
                }
                Err(_) => at += 1,
            }
        }
        black_box(sum);
        times.push(start.elapsed().as_nanos() as f64 / n.max(1) as f64);
        count = n;
    }
    times.sort_by(f64::total_cmp);
    println!(
        "{count} instructions; ns each: best {:.3}, median {:.3}",
        times[0],
        times[times.len() / 2]
    );
}
