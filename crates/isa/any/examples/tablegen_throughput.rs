//! The TableGen family's decoders' throughput (RISC-V, LoongArch, PowerPC,
//! MIPS, microMIPS): random words decoded, and decoded then asked one
//! query each (flow, operands, register accesses, register sets, memory
//! accesses, assignments, text), each over the same words; best and median
//! of several runs, in nanoseconds per word.
//!
//!     cargo run --release -p turbonop-isa-any --example tablegen_throughput -- [words] [runs] [configuration]

use turbonop_global_alloc as _;

use std::hint::black_box;
use std::time::Instant;

use turbonop_core::Arch;
use turbonop_isa::{TokenKind, TokenSink, Unnamed};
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

/// What's asked of each instruction decoded.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Query {
    Decode,
    Flow,
    Operands,
    RegisterAccesses,
    RegisterSets,
    MemoryAccesses,
    Assignments,
    Format,
}

const QUERIES: [(Query, &str); 8] = [
    (Query::Decode, "decode"),
    (Query::Flow, "+flow"),
    (Query::Operands, "+operands"),
    (Query::RegisterAccesses, "+registers"),
    (Query::RegisterSets, "+sets"),
    (Query::MemoryAccesses, "+memory"),
    (Query::Assignments, "+assign"),
    (Query::Format, "+format"),
];

/// Counts the text's bytes.
struct Count(usize);

impl TokenSink for Count {
    fn token(&mut self, _: TokenKind, text: &str) {
        self.0 += text.len();
    }
}

struct Run<'a> {
    bytes: &'a [u8],
    query: Query,
}

impl Visit for Run<'_> {
    type Output = u64;
    fn visit<I: Capabilities>(self, isa: &I) -> u64 {
        let cx = I::Context::default();
        let mut sum = 0u64;
        let end = self.bytes.len() - 8;
        let mut at = 0;
        while at < end {
            let a = at as u64;
            if let Ok(i) = isa.decode(&cx, &self.bytes[at..], a) {
                sum += I::len(&i) as u64;
                sum += match self.query {
                    Query::Decode => 0,
                    Query::Flow => u64::from(isa.flow(&cx, &i, a).direct_target().is_some()),
                    Query::Operands => isa.operands(&cx, &i, a).count() as u64,
                    Query::RegisterAccesses => isa.register_accesses(&cx, &i, a).count() as u64,
                    Query::RegisterSets => {
                        let (r, w) = isa.register_sets(&cx, &i, a);
                        black_box(&r);
                        black_box(&w);
                        1
                    }
                    Query::MemoryAccesses => isa.memory_accesses(&cx, &i, a).count() as u64,
                    Query::Assignments => isa.assignments(&cx, &i, a).count() as u64,
                    Query::Format => {
                        let mut c = Count(0);
                        isa.format(&cx, &i, a, Default::default(), &Unnamed, &mut c);
                        c.0 as u64
                    }
                };
                black_box(&i);
            }
            at += 4;
        }
        sum
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let n = args
        .first()
        .and_then(|a| a.parse().ok())
        .unwrap_or(1_000_000usize);
    let runs = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(7usize);
    let only = args.get(2);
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
        if only.is_some_and(|o| o != name) {
            continue;
        }
        let isa = AnyIsa::new(arch, &config).expect("an instruction set");
        for (query, label) in QUERIES {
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
                "{name:12} {label:11} best {:7.2} ns/word, median {:7.2}",
                times[0],
                times[times.len() / 2],
            );
        }
    }
}
