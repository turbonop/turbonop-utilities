//! The TableGen family's decoders' throughput (RISC-V, LoongArch, PowerPC,
//! MIPS, microMIPS): random words decoded, and decoded then queried (flow,
//! operands, register accesses), each over the same words; best and
//! median of several runs, in nanoseconds per word.
//!
//!     cargo run --release -p turbonop-isa-any --example tablegen_throughput -- [words] [runs]

use turbonop_global_alloc as _;

use std::hint::black_box;
use std::time::Instant;

use turbonop_core::Arch;
use turbonop_isa_any::{AnyIsa, Capabilities, Config, Visit};

/// Random bytes (xorshift), the same each run.
fn words(n: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut out = Vec::with_capacity(n * 4 + 8);
    for _ in 0..n.div_ceil(2) + 1 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

struct Run<'a> {
    bytes: &'a [u8],
    query: bool,
}

impl Visit for Run<'_> {
    type Output = u64;
    fn visit<I: Capabilities>(self, isa: &I) -> u64 {
        let cx = I::Context::default();
        let mut sum = 0u64;
        let end = self.bytes.len() - 8;
        let mut at = 0;
        while at < end {
            if let Ok(i) = isa.decode(&cx, &self.bytes[at..], at as u64) {
                sum += I::len(&i) as u64;
                if self.query {
                    let f = isa.flow(&cx, &i, at as u64);
                    sum += u64::from(f.direct_target().is_some());
                    sum += isa.operands(&cx, &i, at as u64).count() as u64;
                    sum += isa.register_accesses(&cx, &i, at as u64).count() as u64;
                }
                black_box(&i);
            }
            at += 4;
        }
        sum
    }
}

fn main() {
    let args: Vec<usize> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    let n = args.first().copied().unwrap_or(4_000_000);
    let runs = args.get(1).copied().unwrap_or(9);
    let bytes = words(n);
    let configs: [(&str, Arch, Config); 7] = [
        ("riscv64", Arch::RiscV64, Config::default()),
        ("loongarch64", Arch::LoongArch64, Config::default()),
        ("powerpc64le", Arch::PowerPc64, Config::default()),
        (
            "powerpc32be",
            Arch::PowerPc,
            Config {
                big_endian: true,
                ..Config::default()
            },
        ),
        (
            "mips32r2be",
            Arch::Mips,
            Config {
                big_endian: true,
                ..Config::default()
            },
        ),
        (
            "mips64r6",
            Arch::Mips64,
            Config {
                mips_flags: Some(0xA000_0000),
                ..Config::default()
            },
        ),
        (
            "micromips",
            Arch::Mips,
            Config {
                mips_flags: Some(0x7200_0000),
                ..Config::default()
            },
        ),
    ];
    for (name, arch, config) in configs {
        let isa = AnyIsa::new(arch, &config).expect("an instruction set");
        for query in [false, true] {
            let mut times: Vec<f64> = (0..runs)
                .map(|_| {
                    let t = Instant::now();
                    black_box(isa.visit(Run {
                        bytes: &bytes,
                        query,
                    }));
                    t.elapsed().as_nanos() as f64 / n as f64
                })
                .collect();
            times.sort_by(f64::total_cmp);
            println!(
                "{name:12} {:7} best {:6.2} ns/word, median {:6.2}",
                if query { "+query" } else { "decode" },
                times[0],
                times[times.len() / 2],
            );
        }
    }
}
