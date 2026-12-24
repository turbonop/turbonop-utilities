//! Checks the encoder's canonical encodings against LLVM's assembler: each
//! sampled machine instruction (a few random words of every encoding, and
//! every `stride`th word; 0, none) is encoded with its encoding choices
//! dropped, written in LLVM's syntax ([`format`], branch targets as
//! offsets, `.w` left out: LLVM chooses the width), assembled by LLVM
//! (A32 and T32, outside IT blocks, the A-profile's features on), and the
//! bytes compared. Prints the counts, and the disagreements by opcode with
//! examples: a classification to review, not a verdict (LLVM is an oracle,
//! not the specification).
//!
//!     cargo run --release -p turbonop-arm32 --example llvm_encode -- <assembler> <scratch> [stride] [--all <file>]
//!
//! `<assembler>`: `llvm-mc` (a path to it), or `wsl-clang` (clang's
//! integrated assembler, `clang -cc1as`, in WSL: the same MC layer).
//! `<scratch>`: a directory for the assembly and object files. With
//! `--all <file>`, every disagreement and rejection is appended to the
//! file (the output has three of each opcode).

#![allow(
    clippy::cast_possible_truncation,
    reason = "word arithmetic over a 32-bit space"
)]

use turbonop_global_alloc as _;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use turbonop_arm32::format::{Targets, format};
use turbonop_arm32::{
    A32, Context, EncodedInstruction, Encoding, InstructionSet, Opcode, T32, is_t32_wide,
};
use turbonop_isa::{Encode, Isa, Numeric};

/// Lines per assembler run.
const BATCH: usize = 50_000;

/// Where instructions are decoded and encoded.
const PLACE: u64 = 0x1000;

/// The features LLVM assembles with: the A-profile's.
const FEATURES: &[&str] = &[
    "+neon",
    "+crypto",
    "+sha2",
    "+aes",
    "+fullfp16",
    "+fp16fml",
    "+bf16",
    "+i8mm",
    "+dotprod",
    "+crc",
    "+ras",
    "+sb",
    "+virtualization",
    "+trustzone",
    "+mp",
    "+hwdiv",
    "+hwdiv-arm",
    "+fp-armv8",
    "+d32",
    "+v8.7a",
];

/// How each word is assembled.
enum Assembler {
    LlvmMc(PathBuf),
    WslClang,
}

impl Assembler {
    /// Assembles `input` into `output` (an ELF object): its stderr.
    fn run(&self, input: &Path, output: &Path) -> String {
        let out = match self {
            Assembler::LlvmMc(mc) => Command::new(mc)
                .args([
                    "-triple=armv8.7a-linux-gnueabihf",
                    &format!("-mattr={}", FEATURES.join(",")),
                    "-filetype=obj",
                    "-o",
                ])
                .arg(output)
                .arg(input)
                .output(),
            Assembler::WslClang => {
                let mut c = Command::new("wsl");
                c.args([
                    "--",
                    "clang",
                    "-cc1as",
                    "-triple",
                    "armv8.7a-linux-gnueabihf",
                ]);
                for f in FEATURES {
                    c.args(["-target-feature", f]);
                }
                c.args(["-filetype", "obj", "-o"])
                    .arg(wsl_path(output))
                    .arg(wsl_path(input))
                    .output()
            }
        }
        .expect("the assembler runs");
        String::from_utf8_lossy(&out.stderr).replace('\0', "")
    }
}

/// A Windows path as WSL sees it (`C:\x` is `/mnt/c/x`).
fn wsl_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    match s.split_once(":/") {
        Some((drive, rest)) => format!("/mnt/{}/{rest}", drive.to_ascii_lowercase()),
        None => s,
    }
}

/// An ELF32 object's `.text`.
fn text_section(elf: &[u8]) -> Option<&[u8]> {
    let u16_at = |o: usize| Some(u16::from_le_bytes(elf.get(o..o + 2)?.try_into().ok()?));
    let u32_at = |o: usize| Some(u32::from_le_bytes(elf.get(o..o + 4)?.try_into().ok()?));
    let shoff = u32_at(0x20)? as usize;
    let shentsize = usize::from(u16_at(0x2E)?);
    let shnum = usize::from(u16_at(0x30)?);
    let shstrndx = usize::from(u16_at(0x32)?);
    let section = |i: usize| {
        let h = shoff + i * shentsize;
        Some((
            u32_at(h)? as usize,
            u32_at(h + 16)? as usize,
            u32_at(h + 20)? as usize,
        ))
    };
    let (_, names, _) = section(shstrndx)?;
    (0..shnum).find_map(|i| {
        let (name, offset, size) = section(i)?;
        let n = elf.get(names + name..)?;
        let end = n.iter().position(|&b| b == 0)?;
        (&n[..end] == b".text").then(|| elf.get(offset..offset + size))?
    })
}

/// A line to assemble: the word sampled, our canonical bytes, and the
/// text.
struct Line {
    word: u32,
    ours: Vec<u8>,
    name: &'static str,
    text: String,
}

/// What became of each line.
#[derive(Default)]
struct Tally {
    /// `--all`'s file.
    all: Option<PathBuf>,
    agree: u64,
    rejected: BTreeMap<&'static str, (u64, Vec<String>)>,
    differ: BTreeMap<&'static str, (u64, Vec<String>)>,
}

fn note(
    all: Option<&Path>,
    map: &mut BTreeMap<&'static str, (u64, Vec<String>)>,
    name: &'static str,
    example: String,
) {
    // (`--all`: every line, not 3 an opcode, to a file.)
    if let Some(path) = all {
        use std::io::Write as _;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(f, "{name}	{example}");
        }
    }
    let e = map.entry(name).or_default();
    e.0 += 1;
    if e.1.len() < 3 {
        e.1.push(example);
    }
}

fn hex(b: &[u8], thumb: bool) -> String {
    if thumb {
        b.chunks(2)
            .map(|h| {
                format!(
                    "{:04x}",
                    u16::from_le_bytes([h[0], h.get(1).copied().unwrap_or(0)])
                )
            })
            .collect()
    } else {
        b.chunks(4)
            .map(|w| format!("{:08x}", u32::from_le_bytes([w[0], w[1], w[2], w[3]])))
            .collect()
    }
}

/// The text of `i` (at `PLACE`), for LLVM: targets as offsets, no `.w`.
fn text(i: &EncodedInstruction) -> String {
    let s = format(i, PLACE, Targets::Offsets);
    match s.split_once(' ') {
        Some((m, rest)) => format!("{} {rest}", m.trim_end_matches(".w")),
        None => s.trim_end_matches(".w").to_string(),
    }
}

/// Assembles `lines` and compares; lines the assembler rejects are taken
/// out (and counted) and the rest assembled again.
fn check(asm: &Assembler, scratch: &Path, thumb: bool, mut lines: Vec<Line>, tally: &mut Tally) {
    let input = scratch.join("llvm_encode.s");
    let output = scratch.join("llvm_encode.o");
    let header = if thumb {
        ".syntax unified\n.thumb\n"
    } else {
        ".syntax unified\n.arm\n"
    };
    for _ in 0..64 {
        if lines.is_empty() {
            return;
        }
        let mut source = String::from(header);
        for l in &lines {
            source.push_str(&l.text);
            source.push('\n');
        }
        std::fs::write(&input, &source).unwrap();
        let _ = std::fs::remove_file(&output);
        let errors = asm.run(&input, &output);
        // `<file>:<line>:<column>: error: ...`, lines after the header's 2.
        let mut bad = std::collections::BTreeSet::new();
        for e in errors.lines().filter(|e| e.contains(": error:")) {
            let mut parts = e.split(':');
            let line = parts.find_map(|p| p.trim().parse::<usize>().ok());
            if let Some(n) = line.filter(|&n| n >= 3 && n - 3 < lines.len()) {
                bad.insert(n - 3);
            }
        }
        if bad.is_empty() {
            let elf = std::fs::read(&output).unwrap_or_default();
            let Some(mut text) = text_section(&elf) else {
                eprintln!("no object: {errors}");
                return;
            };
            for l in &lines {
                let narrow = thumb
                    && text.len() >= 2
                    && !is_t32_wide(u16::from_le_bytes([text[0], text[1]]));
                let len = if narrow { 2 } else { 4 };
                let Some(theirs) = text.get(..len) else {
                    eprintln!("short .text");
                    return;
                };
                text = &text[len..];
                if theirs == l.ours.as_slice() {
                    tally.agree += 1;
                } else {
                    let what = decode(theirs, thumb).map_or("?".into(), |i| {
                        format!("{} {}", i.opcode().name(), self::text(&i))
                    });
                    note(
                        tally.all.as_deref(),
                        &mut tally.differ,
                        l.name,
                        format!(
                            "{:08x}: `{}`: ours {}, LLVM's {} ({what})",
                            l.word,
                            l.text,
                            hex(&l.ours, thumb),
                            hex(theirs, thumb)
                        ),
                    );
                }
            }
            return;
        }
        let mut kept = Vec::with_capacity(lines.len());
        for (i, l) in lines.into_iter().enumerate() {
            if bad.contains(&i) {
                let why = errors
                    .lines()
                    .find(|e| e.contains(&format!(":{}:", i + 3)) && e.contains("error"))
                    .unwrap_or("")
                    .split("error:")
                    .nth(1)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                note(
                    tally.all.as_deref(),
                    &mut tally.rejected,
                    l.name,
                    format!("{:08x}: `{}`: {why}", l.word, l.text),
                );
            } else {
                kept.push(l);
            }
        }
        lines = kept;
    }
}

fn decode(bytes: &[u8], thumb: bool) -> Option<EncodedInstruction> {
    if thumb {
        T32.decode(&Context::new(), bytes, PLACE).ok()
    } else {
        A32.decode(&turbonop_arm32::Context::new(), bytes, PLACE)
            .ok()
    }
}

/// The bytes of `word` (`thumb`: a T32 one, its first halfword in the
/// top half of a 32-bit one).
fn bytes_of(word: u32, thumb: bool) -> Vec<u8> {
    if !thumb {
        word.to_le_bytes().to_vec()
    } else if word >> 16 == 0 {
        (word as u16).to_le_bytes().to_vec()
    } else {
        [
            ((word >> 16) as u16).to_le_bytes(),
            (word as u16).to_le_bytes(),
        ]
        .concat()
    }
}

/// A line for `word`, if it decodes and encodes.
fn line(word: u32, thumb: bool) -> Option<Line> {
    let bytes = bytes_of(word, thumb);
    let cx = Context::new();
    let i = decode(&bytes, thumb)?;
    // (IT makes the lines after it conditional: not checked.)
    if i.opcode() == turbonop_arm32::opcodes::IT_T1 {
        return None;
    }
    let mut out = [0u8; 4];
    let ours = if thumb {
        let mut m = T32.machine_instruction(&cx, &i, PLACE, &Numeric);
        m.set_encoding(Encoding::default());
        T32.encode(&cx, &m, PLACE, &Numeric, &mut out, |_| {})
            .ok()?
    } else {
        let mut m = A32.machine_instruction(&turbonop_arm32::Context::new(), &i, PLACE, &Numeric);
        m.set_encoding(Encoding::default());
        A32.encode(
            &turbonop_arm32::Context::new(),
            &m,
            PLACE,
            &Numeric,
            &mut out,
            |_| {},
        )
        .ok()?
    };
    Some(Line {
        word,
        ours: ours.bytes().to_vec(),
        name: ours.opcode().name(),
        text: text(&ours),
    })
}

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    let all = args.iter().position(|a| a == "--all").map(|at| {
        let path = args.get(at + 1).map(PathBuf::from);
        args.drain(at..(at + 2).min(args.len()));
        path
    });
    let all = match all {
        Some(None) => {
            eprintln!("--all needs a file");
            std::process::exit(2);
        }
        Some(path) => path,
        None => None,
    };
    let (Some(which), Some(scratch)) = (args.get(1), args.get(2)) else {
        eprintln!("usage: llvm_encode <llvm-mc|wsl-clang> <scratch> [stride] [--all <file>]");
        std::process::exit(2);
    };
    let asm = if which == "wsl-clang" {
        Assembler::WslClang
    } else {
        Assembler::LlvmMc(PathBuf::from(which))
    };
    let scratch = Path::new(scratch);
    let stride: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(65_537);
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as u32
    };
    for thumb in [false, true] {
        // Words: a few of every encoding (its fixed bits, the rest
        // random), then every `stride`th.
        let mut words = Vec::new();
        for o in Opcode::all().filter(|o| (o.instruction_set() == InstructionSet::T32) == thumb) {
            let (mask, value) = o.encoding().bits();
            let width = if o.size() == 2 { 0xFFFF } else { u32::MAX };
            for _ in 0..8 {
                words.push(value | (random() & !mask & width));
            }
        }
        let mut w = 0u64;
        while stride > 0 && w < 1 << 32 {
            let word = w as u32;
            w += stride;
            if thumb && !is_t32_wide((word >> 16) as u16) {
                // (A 16-bit one: its halfword.)
                if word >> 16 == 0 {
                    words.push(word);
                }
                continue;
            }
            words.push(word);
        }
        let mut tally = Tally {
            all: all.clone(),
            ..Tally::default()
        };
        let mut unrendered = 0u64;
        let mut lines = Vec::new();
        for word in words {
            if decode(&bytes_of(word, thumb), thumb).is_none() {
                continue;
            }
            match line(word, thumb) {
                Some(l) => lines.push(l),
                None => unrendered += 1,
            }
            if lines.len() == BATCH {
                check(&asm, scratch, thumb, std::mem::take(&mut lines), &mut tally);
            }
        }
        check(&asm, scratch, thumb, lines, &mut tally);
        let sum = |m: &BTreeMap<&str, (u64, Vec<String>)>| m.values().map(|v| v.0).sum::<u64>();
        println!(
            "{}: {} agree, {} differ ({} opcodes), {} rejected by LLVM ({} opcodes), {unrendered} not encoded",
            if thumb { "T32" } else { "A32" },
            tally.agree,
            sum(&tally.differ),
            tally.differ.len(),
            sum(&tally.rejected),
            tally.rejected.len()
        );
        for (title, map) in [("DIFFER", &tally.differ), ("REJECTED", &tally.rejected)] {
            let mut list: Vec<_> = map.iter().collect();
            list.sort_by_key(|e| std::cmp::Reverse(e.1.0));
            for (name, (count, examples)) in list {
                println!("{title} {name}: {count}");
                for e in examples {
                    println!("    {e}");
                }
            }
        }
    }
}
