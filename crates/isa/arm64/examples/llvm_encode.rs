//! Checks the encoder's canonical encodings against LLVM's assembler: each
//! sampled machine instruction (a few random words of every encoding, and
//! every `stride`th word; 0, none) is encoded with its encoding choices dropped,
//! written in Arm's syntax (`format_llvm`), assembled by LLVM (every
//! feature on), and the words compared. Prints the counts, and the
//! disagreements by opcode with examples: a classification to review, not
//! a verdict (LLVM is an oracle, not the specification).
//!
//!     cargo run --release -p turbonop-arm64 --example llvm_encode -- <assembler> <scratch> [stride]
//!
//! `<assembler>`: `llvm-mc` (a path to it), or `wsl-clang` (clang's
//! integrated assembler, `clang -cc1as`, in WSL: the same MC layer).
//! `<scratch>`: a directory for the assembly and object files.

#![allow(
    clippy::cast_possible_truncation,
    reason = "word arithmetic over a 32-bit space"
)]

use turbonop_global_alloc as _;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use turbonop_arm64::{Arm64, Encoding};
use turbonop_isa::{Encode, Numeric};

/// Lines per assembler run.
const BATCH: usize = 50_000;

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
                .args(["-triple=aarch64", "-mattr=+all", "-filetype=obj", "-o"])
                .arg(output)
                .arg(input)
                .output(),
            Assembler::WslClang => Command::new("wsl")
                .args([
                    "--",
                    "clang",
                    "-cc1as",
                    "-triple",
                    "aarch64-linux-gnu",
                    "-target-feature",
                    "+all",
                    "-filetype",
                    "obj",
                    "-o",
                ])
                .arg(wsl_path(output))
                .arg(wsl_path(input))
                .output(),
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

/// An ELF object's `.text`.
fn text_section(elf: &[u8]) -> Option<&[u8]> {
    let u16_at = |o: usize| Some(u16::from_le_bytes(elf.get(o..o + 2)?.try_into().ok()?));
    let u32_at = |o: usize| Some(u32::from_le_bytes(elf.get(o..o + 4)?.try_into().ok()?));
    let u64_at = |o: usize| Some(u64::from_le_bytes(elf.get(o..o + 8)?.try_into().ok()?));
    let shoff = usize::try_from(u64_at(0x28)?).ok()?;
    let shentsize = usize::from(u16_at(0x3A)?);
    let shnum = usize::from(u16_at(0x3C)?);
    let shstrndx = usize::from(u16_at(0x3E)?);
    let section = |i: usize| {
        let h = shoff + i * shentsize;
        Some((
            u32_at(h)? as usize,
            usize::try_from(u64_at(h + 24)?).ok()?,
            usize::try_from(u64_at(h + 32)?).ok()?,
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

/// A line to assemble: the word sampled, our canonical word, and the text.
struct Line {
    word: u32,
    ours: u32,
    text: String,
}

/// What became of each line.
#[derive(Default)]
struct Tally {
    agree: u64,
    rejected: BTreeMap<&'static str, (u64, Vec<String>)>,
    differ: BTreeMap<&'static str, (u64, Vec<String>)>,
}

fn note(map: &mut BTreeMap<&'static str, (u64, Vec<String>)>, name: &'static str, example: String) {
    let e = map.entry(name).or_default();
    e.0 += 1;
    if e.1.len() < 3 {
        e.1.push(example);
    }
}

/// Assembles `lines` and compares; lines the assembler rejects are taken
/// out (and counted) and the rest assembled again.
fn check(asm: &Assembler, scratch: &Path, mut lines: Vec<Line>, tally: &mut Tally) {
    let input = scratch.join("llvm_encode.s");
    let output = scratch.join("llvm_encode.o");
    for _ in 0..64 {
        if lines.is_empty() {
            return;
        }
        let mut source = String::new();
        for l in &lines {
            source.push_str(&l.text);
            source.push('\n');
        }
        std::fs::write(&input, &source).unwrap();
        let _ = std::fs::remove_file(&output);
        let errors = asm.run(&input, &output);
        // `<file>:<line>:<column>: error: ...`.
        let mut bad = std::collections::BTreeSet::new();
        for e in errors.lines().filter(|e| e.contains(": error:")) {
            let mut parts = e.split(':');
            // (A drive letter's colon, on Windows.)
            let line = parts.find_map(|p| p.trim().parse::<usize>().ok());
            if let Some(n) = line.filter(|&n| n >= 1 && n <= lines.len()) {
                // (LLVM checks what follows a MOVPRFX: that error is the
                // MOVPRFX's, a line before.)
                if e.contains("following a movprfx") && n >= 2 {
                    bad.insert(n - 2);
                } else {
                    bad.insert(n - 1);
                }
            }
        }
        if bad.is_empty() {
            let elf = std::fs::read(&output).unwrap_or_default();
            let Some(text) = text_section(&elf) else {
                eprintln!("no object: {errors}");
                return;
            };
            for (l, b) in lines.iter().zip(text.as_chunks::<4>().0) {
                let theirs = u32::from_le_bytes(*b);
                let name = turbonop_arm64::decode(l.ours).map_or("?", |i| i.opcode().name());
                if theirs == l.ours {
                    tally.agree += 1;
                } else {
                    let what = turbonop_arm64::decode(theirs).map_or("?".into(), |i| {
                        format!("{} {}", i.opcode().name(), turbonop_arm64::format(&i, 0))
                    });
                    note(
                        &mut tally.differ,
                        name,
                        format!(
                            "{:08x}: `{}`: ours {:08x}, LLVM's {theirs:08x} ({what})",
                            l.word, l.text, l.ours
                        ),
                    );
                }
            }
            return;
        }
        let mut kept = Vec::with_capacity(lines.len());
        for (i, l) in lines.into_iter().enumerate() {
            if bad.contains(&i) {
                let name = turbonop_arm64::decode(l.ours).map_or("?", |i| i.opcode().name());
                let why = errors
                    .lines()
                    .find(|e| {
                        (e.contains(&format!(":{}:", i + 1)) || e.contains(&format!(":{}:", i + 2)))
                            && e.contains("error")
                    })
                    .unwrap_or("")
                    .split("error:")
                    .nth(1)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                note(
                    &mut tally.rejected,
                    name,
                    format!("{:08x}: `{}`: {why}", l.word, l.text),
                );
            } else {
                kept.push(l);
            }
        }
        lines = kept;
    }
}

/// A line for `word`, if it decodes and encodes.
fn line(word: u32) -> Option<Line> {
    let i = turbonop_arm64::decode(word).ok()?;
    let mut m = Arm64.machine_instruction(&(), &i, 0, &Numeric);
    m.set_encoding(Encoding::default());
    let mut out = [0u8; 4];
    Arm64.encode(&(), &m, 0, &Numeric, &mut out, |_| {}).ok()?;
    let ours = u32::from_le_bytes(out);
    let canonical = turbonop_arm64::decode(ours).ok()?;
    Some(Line {
        word,
        ours,
        text: turbonop_arm64::format_llvm(&canonical, 0)?,
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (Some(which), Some(scratch)) = (args.get(1), args.get(2)) else {
        eprintln!("usage: llvm_encode <llvm-mc|wsl-clang> <scratch> [stride]");
        std::process::exit(2);
    };
    let asm = if which == "wsl-clang" {
        Assembler::WslClang
    } else {
        Assembler::LlvmMc(PathBuf::from(which))
    };
    let scratch = Path::new(scratch);
    let stride: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(65_537);
    // Words: a few of every encoding (its fixed bits, the rest random),
    // then every `stride`th.
    let mut words = Vec::new();
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as u32
    };
    for (_, mask, value) in turbonop_arm64::encodings() {
        for _ in 0..8 {
            words.push(value | (random() & !mask));
        }
    }
    // (Stride 0: none.)
    let mut w = 0u64;
    while stride > 0 && w < 1 << 32 {
        words.push(w as u32);
        w += stride;
    }
    let mut tally = Tally::default();
    let mut unrendered = 0u64;
    let mut lines = Vec::new();
    for word in words {
        if turbonop_arm64::decode(word).is_err() {
            continue;
        }
        match line(word) {
            Some(l) => lines.push(l),
            None => unrendered += 1,
        }
        if lines.len() == BATCH {
            check(&asm, scratch, std::mem::take(&mut lines), &mut tally);
        }
    }
    check(&asm, scratch, lines, &mut tally);
    let sum = |m: &BTreeMap<&str, (u64, Vec<String>)>| m.values().map(|v| v.0).sum::<u64>();
    println!(
        "{} agree, {} differ ({} opcodes), {} rejected by LLVM ({} opcodes), {unrendered} not rendered",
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
