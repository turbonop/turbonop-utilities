//! Samples for checking the TableGen family's canonical encodings against
//! LLVM's assembler: in a configuration, every `stride`th word (or a
//! PowerPC prefix with a few suffixes) that decodes, up to `per` of each
//! opcode, each as its bytes and the bytes of its machine instruction
//! without its encoding choices, encoded (or why it doesn't encode):
//!
//!     <bytes> <canonical bytes, or !error> <opcode>
//!
//! (`tools/tablegen/oracle.py` disassembles the bytes with llvm-mc,
//! assembles the text again, and compares.)
//!
//!     cargo run --release -p turbonop-isa-any --example tablegen_oracle -- <configuration> [stride] [per]
//!
//! With `decode` for the stride, it reads lines of bytes (hex) and writes
//! each one's opcode (what LLVM's encodings are here).

#![allow(
    clippy::cast_possible_truncation,
    reason = "word arithmetic over a 32-bit space"
)]

use turbonop_global_alloc as _;

use std::collections::HashMap;
use std::fmt::Write as _;

use turbonop_isa::{Encode, Numeric};

const PLACE: u64 = 0;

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

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// The opcodes (mnemonics) of each line's bytes (hex) on standard input:
/// what LLVM's bytes decode to here (`-` if nothing, or more bytes than
/// the instruction).
fn decode_lines<I: Encode<Context = ()>>(isa: &I) {
    for line in std::io::stdin().lines().map_while(Result::ok) {
        let line = line.trim();
        let bytes: Vec<u8> = (0..line.len() / 2)
            .filter_map(|k| u8::from_str_radix(line.get(2 * k..2 * k + 2)?, 16).ok())
            .collect();
        match isa.decode(&(), &bytes, PLACE) {
            Ok(i) if I::bytes(&i).len() == bytes.len() => {
                println!("{}", turbonop_isa::Opcode::mnemonic(I::opcode(&i)));
            }
            _ => println!("-"),
        }
    }
}

fn sample<I: Encode<Context = ()>>(isa: &I, words: impl Iterator<Item = Vec<u8>>, per: usize)
where
    I::MachineInstruction: Canonical,
{
    if std::env::args().nth(2).as_deref() == Some("decode") {
        decode_lines(isa);
        return;
    }
    let mut seen: HashMap<u32, usize> = HashMap::new();
    for bytes in words {
        let Ok(i) = isa.decode(&(), &bytes, PLACE) else {
            continue;
        };
        let opcode = I::opcode(&i);
        let n = seen.entry(turbonop_isa::Opcode::index(opcode)).or_default();
        if *n >= per {
            continue;
        }
        *n += 1;
        let m = isa
            .machine_instruction(&(), &i, PLACE, &Numeric)
            .canonical_form();
        let mut out = [0u8; 16];
        let ours = match isa.encode(&(), &m, PLACE, &Numeric, &mut out, |_| {}) {
            Ok(e) => hex(I::bytes(&e)),
            Err(e) => format!("!{}", format!("{e:?}").replace(' ', "")),
        };
        println!(
            "{} {ours} {}",
            hex(I::bytes(&i)),
            turbonop_isa::Opcode::mnemonic(opcode)
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(config) = args.first() else {
        eprintln!("usage: tablegen_oracle <configuration> [stride] [per]");
        std::process::exit(2);
    };
    // (`decode`: the decode mode, `decode_lines`.)
    let stride = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(4099u64);
    let per = args.get(2).and_then(|a| a.parse().ok()).unwrap_or(8usize);
    // (Strided words, then pseudo-random ones: those strides miss.)
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    let mut random = std::iter::from_fn(move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        Some(x)
    });
    let words: Vec<u64> = (0..(1u64 << 32) / stride)
        .map(|k| k * stride)
        .chain((&mut random).take(4_000_000).map(|r| r & 0xFFFF_FFFF))
        .collect();
    let le = |w: &u64| (*w as u32).to_le_bytes().to_vec();
    let be = |w: &u64| (*w as u32).to_be_bytes().to_vec();
    match config.as_str() {
        "rv32" | "rv64" => sample(
            &turbonop_riscv::RiscV {
                features: turbonop_riscv::Features::standard(config == "rv64"),
            },
            words.iter().map(le),
            per,
        ),
        "la32" | "la64" => sample(
            &turbonop_loongarch::LoongArch {
                features: turbonop_loongarch::Features::standard(config == "la64"),
            },
            words.iter().map(le),
            per,
        ),
        "ppc64be" | "ppc64le" => {
            let big = config.ends_with("be");
            let isa = turbonop_powerpc::PowerPc {
                features: turbonop_powerpc::Features::standard(true),
                big_endian: big,
            };
            let order = |w: u32| {
                if big {
                    w.to_be_bytes()
                } else {
                    w.to_le_bytes()
                }
            };
            let prefixed = (&mut random).take(4_000_000).map(|r| {
                let r = r & 0x03FF_FFFF_FFFF_FFFF | 0x0400_0000_0000_0000;
                let mut b = order((r >> 32) as u32).to_vec();
                b.extend(order(r as u32));
                b
            });
            sample(
                &isa,
                words
                    .iter()
                    .map(|w| order(*w as u32).to_vec())
                    .chain(prefixed),
                per,
            );
        }
        c => {
            let (flags, mips64, micro) = match c {
                "mips32r2" => (0x7000_0000, false, false),
                "mips32r6" => (0x9000_0000, false, false),
                "mips64r2" => (0x8000_0000, true, false),
                "mips64r6" => (0xA000_0000, true, false),
                "octeon" => (0x808B_0000, true, false),
                "micromips" => (0x7200_0000, false, true),
                "micromipsr6" => (0x9200_0000, false, true),
                _ => {
                    eprintln!("unknown configuration {c}");
                    std::process::exit(2);
                }
            };
            let isa = turbonop_mips::Mips {
                features: turbonop_mips::Features::from_elf(flags, mips64),
                big_endian: true,
            };
            let _ = micro;
            sample(&isa, words.iter().map(be), per);
        }
    }
}
