//! Checks the encoder's canonical encodings against LLVM's assembler: the
//! test data's instructions and random ones, in each mode, as machine
//! instructions with their encoding choices dropped, written in LLVM's
//! Intel syntax and assembled by clang's integrated assembler (in WSL:
//! `clang -cc1as`, the MC layer `llvm-mc` is), the bytes compared. Prints
//! the counts and the disagreements by mnemonic with examples: a
//! classification to review, not a verdict (LLVM is an oracle, not the
//! specification).
//!
//!     cargo run --release -p turbonop-x86 --example llvm_encode -- <scratch> [random per mode]
//!
//! `<scratch>`: a directory for the assembly and object files. With
//! `X86_LLVM=<llvm-mc>`, that `llvm-mc` instead of WSL's clang.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "numbers' bits"
)]

use turbonop_global_alloc as _;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use turbonop_isa::{Encode, Isa, Numeric, Referent};
use turbonop_x86::{
    Features, MachineInstruction, MachineOperand, MemorySize, Mode, Number, Rounding, X86, prefix,
};

/// Where instructions are decoded and encoded.
const PLACE: u64 = 0x1000;

/// Lines per assembler run.
const BATCH: usize = 20_000;

/// LLVM's features: every one the instructions might need.
const FEATURES: &[&str] = &[
    "+avx512f",
    "+avx512bw",
    "+avx512dq",
    "+avx512vl",
    "+avx512cd",
    "+avx512vbmi",
    "+avx512vbmi2",
    "+avx512vnni",
    "+avx512bitalg",
    "+avx512vpopcntdq",
    "+avx512fp16",
    "+avx512bf16",
    "+avx512ifma",
    "+avx512vp2intersect",
    "+avx10.2",
    "+amx-tile",
    "+amx-int8",
    "+amx-bf16",
    "+amx-fp16",
    "+amx-complex",
    "+amx-fp8",
    "+amx-transpose",
    "+amx-tf32",
    "+amx-movrs",
    "+amx-avx512",
    "+egpr",
    "+push2pop2",
    "+ppx",
    "+ndd",
    "+ccmp",
    "+nf",
    "+cf",
    "+zu",
    "+xop",
    "+fma4",
    "+tbm",
    "+sha",
    "+sha512",
    "+sm3",
    "+sm4",
    "+gfni",
    "+vaes",
    "+vpclmulqdq",
    "+avxvnni",
    "+avxifma",
    "+avxvnniint8",
    "+avxvnniint16",
    "+avxneconvert",
    "+cmpccxadd",
    "+raoint",
    "+prefetchi",
    "+usermsr",
    "+movrs",
    "+keylocker",
    "+widekl",
    "+uintr",
    "+hreset",
    "+serialize",
    "+tsxldtrk",
    "+enqcmd",
    "+movdiri",
    "+movdir64b",
    "+ptwrite",
    "+rdpru",
    "+mwaitx",
    "+clzero",
    "+invpcid",
    "+lwp",
    "+sse4a",
    "+waitpkg",
    "+rtm",
    "+mpx",
    "+fsgsbase",
    "+cldemote",
    "+wbnoinvd",
    "+pconfig",
    "+sgx",
    "+shstk",
    "+kl",
    "+avx512er",
    "+avx512pf",
    "+prefetchwt1",
    "+3dnow",
    "+3dnowa",
    "+lzcnt",
    "+popcnt",
    "+bmi",
    "+bmi2",
    "+adx",
    "+rdrnd",
    "+rdseed",
    "+clflushopt",
    "+clwb",
    "+xsave",
    "+xsaveopt",
    "+xsavec",
    "+xsaves",
    "+f16c",
    "+fma",
    "+avx2",
    "+pku",
    "+rdpid",
];

/// A Windows path as WSL sees it (`C:\x` is `/mnt/c/x`).
fn wsl_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    match s.split_once(":/") {
        Some((drive, rest)) => format!("/mnt/{}/{rest}", drive.to_ascii_lowercase()),
        None => s,
    }
}

/// Assembles `input` (for `mode`) into `output`, an ELF object: its stderr.
fn assemble(mode: Mode, input: &Path, output: &Path) -> String {
    let triple = if mode == Mode::Bits64 {
        "x86_64-linux-gnu"
    } else {
        "i386-linux-gnu"
    };
    let out = if let Ok(mc) = std::env::var("X86_LLVM") {
        let mut c = Command::new(mc);
        c.arg(format!("-triple={triple}"))
            .arg(format!("-mattr={}", FEATURES.join(",")))
            .args(["-filetype=obj", "-o"])
            .arg(output)
            .arg(input);
        c.output()
    } else {
        let mut c = Command::new("wsl");
        c.args(["--", "clang", "-cc1as", "-triple", triple]);
        for f in FEATURES {
            c.args(["-target-feature", f]);
        }
        c.args(["-filetype", "obj", "-o"])
            .arg(wsl_path(output))
            .arg(wsl_path(input));
        c.output()
    }
    .expect("the assembler runs");
    String::from_utf8_lossy(&out.stderr).replace('\0', "")
}

/// An ELF object's `.text`, and its symbols' values by name.
fn text_and_symbols(elf: &[u8]) -> Option<(Vec<u8>, BTreeMap<String, u64>)> {
    let is64 = elf.get(4) == Some(&2);
    let u16_at = |o: usize| Some(u16::from_le_bytes(elf.get(o..o + 2)?.try_into().ok()?));
    let u32_at = |o: usize| Some(u32::from_le_bytes(elf.get(o..o + 4)?.try_into().ok()?));
    let u64_at = |o: usize| Some(u64::from_le_bytes(elf.get(o..o + 8)?.try_into().ok()?));
    let word = |o: usize| {
        if is64 {
            u64_at(o)
        } else {
            u32_at(o).map(u64::from)
        }
    };
    let (shoff, shentsize, shnum, shstrndx) = if is64 {
        (
            u64_at(0x28)? as usize,
            usize::from(u16_at(0x3A)?),
            usize::from(u16_at(0x3C)?),
            usize::from(u16_at(0x3E)?),
        )
    } else {
        (
            u32_at(0x20)? as usize,
            usize::from(u16_at(0x2E)?),
            usize::from(u16_at(0x30)?),
            usize::from(u16_at(0x32)?),
        )
    };
    // (name, type, offset, size, link, entsize)
    let section = |i: usize| {
        let h = shoff + i * shentsize;
        if is64 {
            Some((
                u32_at(h)? as usize,
                u32_at(h + 4)?,
                word(h + 24)? as usize,
                word(h + 32)? as usize,
                u32_at(h + 40)? as usize,
                word(h + 56)? as usize,
            ))
        } else {
            Some((
                u32_at(h)? as usize,
                u32_at(h + 4)?,
                u32_at(h + 16)? as usize,
                u32_at(h + 20)? as usize,
                u32_at(h + 24)? as usize,
                u32_at(h + 36)? as usize,
            ))
        }
    };
    let name_at = |table: usize, at: usize| -> Option<String> {
        let n = elf.get(table + at..)?;
        let end = n.iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&n[..end]).into_owned())
    };
    let (_, _, names, _, _, _) = section(shstrndx)?;
    let mut text = None;
    let mut symbols = BTreeMap::new();
    for i in 0..shnum {
        let (name, kind, offset, size, link, entsize) = section(i)?;
        if name_at(names, name)? == ".text" {
            text = elf.get(offset..offset + size).map(<[u8]>::to_vec);
        }
        // SHT_SYMTAB.
        if kind == 2 && entsize > 0 {
            let (_, _, strings, _, _, _) = section(link)?;
            for k in 0..size / entsize {
                let s = offset + k * entsize;
                let (name, value) = if is64 {
                    (u32_at(s)? as usize, u64_at(s + 8)?)
                } else {
                    (u32_at(s)? as usize, u64::from(u32_at(s + 4)?))
                };
                symbols.insert(name_at(strings, name)?, value);
            }
        }
    }
    Some((text?, symbols))
}

/// A memory size's name, as LLVM writes it.
fn size_name(size: MemorySize) -> &'static str {
    match size {
        MemorySize::Byte => "byte ptr ",
        MemorySize::Word => "word ptr ",
        MemorySize::Dword => "dword ptr ",
        MemorySize::Qword => "qword ptr ",
        MemorySize::Mmword => "mmword ptr ",
        MemorySize::Oword | MemorySize::Xmmword => "xmmword ptr ",
        MemorySize::Ymmword => "ymmword ptr ",
        MemorySize::Zmmword => "zmmword ptr ",
        MemorySize::Tbyte => "tbyte ptr ",
        MemorySize::Fword => "fword ptr ",
        _ => "",
    }
}

/// A signed number, as ` + 0x..` or ` - 0x..`.
fn signed(n: i64) -> String {
    if n < 0 {
        format!(" - 0x{:x}", n.unsigned_abs())
    } else {
        format!(" + 0x{n:x}")
    }
}

/// `m` (encoded at `PLACE`, `len` bytes, after label `label`) in LLVM's
/// Intel syntax: `None` if it can't be written so.
fn render(m: &MachineInstruction, mode: Mode, vex: bool, label: &str, len: u64) -> Option<String> {
    let p = m.prefixes();
    if p & (prefix::HINT_TAKEN | prefix::HINT_NOT_TAKEN) != 0 {
        return None;
    }
    let mut s = String::new();
    if vex {
        s.push_str("{vex} ");
    }
    for (bit, word) in [
        (prefix::XACQUIRE, "xacquire "),
        (prefix::XRELEASE, "xrelease "),
        (prefix::REP | prefix::REP_OTHER, "rep "),
        (prefix::REPE, "repe "),
        (prefix::REPNE, "repne "),
        (prefix::BND, "bnd "),
    ] {
        if p & bit != 0 {
            s.push_str(word);
        }
    }
    // Sizes the operands don't say: as prefixes (LLVM writes them as
    // bytes, in our order: after `rep`, before `lock`).
    let natural = match mode {
        Mode::Bits16 => 2,
        _ => 4,
    };
    match m.operand_size() {
        0 => {}
        2 if natural != 2 => s.push_str("data16 "),
        4 if natural != 4 => s.push_str("data32 "),
        _ => return None,
    }
    match (m.address_size(), mode) {
        (0, _) => {}
        (2, Mode::Bits32) => s.push_str("addr16 "),
        (4, Mode::Bits16 | Mode::Bits64) => s.push_str("addr32 "),
        _ => return None,
    }
    // (A 32-bit absolute address in 64-bit code: LLVM's default is 64.)
    let absolute32 = mode != Mode::Bits32
        && m.operands().iter().any(|o| {
            matches!(o, MachineOperand::Memory(mo)
                if mo.address_size == 4 && mo.base.is_none() && mo.index.is_none())
        });
    if absolute32 {
        s.push_str("addr32 ");
    }
    if p & prefix::LOCK != 0 {
        s.push_str("lock ");
    }
    if m.no_flags() {
        s.push_str("{nf} ");
    }
    let ops = m.operands();
    let far = ops.iter().any(|o| matches!(o, MachineOperand::Far { .. }));
    let name = m.mnemonic().name();
    let far_memory = matches!(name, "jmp" | "call")
        && matches!(
            ops.first(),
            Some(MachineOperand::Memory(mo))
                if matches!(mo.size, MemorySize::Dword | MemorySize::Fword | MemorySize::Tbyte)
        );
    // (A `moffs` address beyond 32 bits, in 64-bit code.)
    let absolute64 = mode == Mode::Bits64
        && ops.iter().any(|o| {
            matches!(o, MachineOperand::Memory(mo)
                if mo.base.is_none() && mo.index.is_none()
                    && matches!(mo.displacement, Number::Constant(c) if c != i64::from(c as i32)))
        });
    match name {
        "jmp" if far || far_memory => s.push_str("ljmp"),
        "call" if far || far_memory => s.push_str("lcall"),
        "mov" if absolute64 => s.push_str("movabs"),
        "popf" if mode != Mode::Bits16 => s.push_str("popfw"),
        "pushf" if mode != Mode::Bits16 => s.push_str("pushfw"),
        "xlat" => {
            let natural_address = match mode {
                Mode::Bits16 => 2,
                Mode::Bits32 => 4,
                Mode::Bits64 => 8,
            };
            match ops.first() {
                Some(MachineOperand::Memory(mo))
                    if mo.segment.is_none() && mo.address_size == natural_address => {}
                _ => return None,
            }
            s.push_str("xlatb");
            return Some(s);
        }
        _ => s.push_str(name),
    }
    // (LLVM's far jumps through memory in 64-bit code are REX.W's.)
    if far_memory && mode == Mode::Bits64 {
        return None;
    }
    // (A push of an immediate of another size than the stack's.)
    if name == "push"
        && let Some(MachineOperand::Immediate(i)) = ops.first()
        && i.size != if mode == Mode::Bits64 { 8 } else { natural }
    {
        return None;
    }
    s.push(' ');
    if let Some(dfv) = m.default_flags() {
        let flags: Vec<&str> = [(8, "of"), (4, "sf"), (2, "zf"), (1, "cf")]
            .iter()
            .filter(|(b, _)| dfv & b != 0)
            .map(|(_, n)| *n)
            .collect();
        let _ = write!(s, "{{dfv={}}} ", flags.join(","));
    }
    let number = |n: Number| match n {
        Number::Constant(c) => Some(c),
        Number::Reference(r) if r.referent == Referent::Image => Some(r.addend),
        Number::Reference(_) => None,
    };
    // (`mul`, `div`, `idiv`: dumpbin shows the accumulator; LLVM doesn't
    // take it.)
    let skip = usize::from(
        matches!(name, "mul" | "div" | "idiv")
            && ops.len() == 2
            && matches!(ops[0], MachineOperand::Register(r) if r.index() == 0),
    );
    for (k, op) in ops.iter().enumerate().skip(skip) {
        if k > skip {
            s.push_str(", ");
        }
        match *op {
            MachineOperand::Register(r) => s.push_str(r.name()),
            MachineOperand::Memory(mo) => {
                s.push_str(size_name(mo.size));
                if mo.broadcast != 0 {
                    // (The element's size is the memory's.)
                }
                if let Some(seg) = mo.segment {
                    let _ = write!(s, "{}:", seg.name());
                }
                s.push('[');
                let disp = number(mo.displacement)?;
                if mo.is_rip_relative() {
                    let base = mo.base?.name();
                    let next = PLACE + len;
                    let _ = write!(s, "{base}{}", signed(disp.wrapping_sub(next as i64)));
                } else {
                    let mut any = false;
                    if let Some(b) = mo.base {
                        s.push_str(b.name());
                        any = true;
                    }
                    if let Some(i) = mo.index {
                        if any {
                            s.push_str(" + ");
                        }
                        if mo.address_size == 2 {
                            s.push_str(i.name());
                        } else {
                            let _ = write!(s, "{}*{}", i.name(), mo.scale);
                        }
                        any = true;
                    }
                    if !any {
                        // (An absolute address in 64-bit code needs 64-bit
                        // addressing; LLVM writes it so.)
                        if mo.address_size != 8 && mo.address_size != 4 && mo.address_size != 2 {
                            return None;
                        }
                        let _ = write!(s, "0x{:x}", disp as u64 & mask(mo.address_size));
                    } else if disp != 0 {
                        s.push_str(&signed(disp));
                    }
                }
                s.push(']');
                if mo.broadcast != 0 {
                    let _ = write!(s, "{{1to{}}}", mo.broadcast);
                }
            }
            MachineOperand::Immediate(i) => {
                let v = number(i.value)? as u64 & mask(i.size);
                let _ = write!(s, "0x{v:x}");
            }
            MachineOperand::Target(r) => {
                if r.referent != Referent::Image {
                    return None;
                }
                // (16-bit code's targets wrap at 64 KiB: the nearer way.)
                let offset = r.addend - PLACE as i64;
                let offset = if mode == Mode::Bits16 {
                    i64::from(offset as i16)
                } else {
                    offset
                };
                let _ = write!(s, "{label}{}", signed(offset));
            }
            MachineOperand::Far {
                segment, offset, ..
            } => {
                let _ = write!(s, "0x{:x}, 0x{:x}", number(segment)?, number(offset)?);
            }
        }
        if k == 0
            && let Some(mask) = m.mask()
        {
            let _ = write!(s, " {{k{mask}}}");
            if m.zeroing() {
                s.push_str(" {z}");
            }
        }
    }
    if let Some(r) = m.rounding() {
        s.push_str(match r {
            Rounding::Nearest => ", {rn-sae}",
            Rounding::Down => ", {rd-sae}",
            Rounding::Up => ", {ru-sae}",
            Rounding::Zero => ", {rz-sae}",
        });
    } else if m.suppress_all_exceptions() {
        s.push_str(", {sae}");
    }
    Some(s)
}

fn mask(size: u8) -> u64 {
    match size {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

/// A line to assemble: the bytes sampled, ours, and the text.
struct Line {
    sample: Vec<u8>,
    ours: Vec<u8>,
    text: String,
    mnemonic: &'static str,
}

/// What became of each line.
#[derive(Default)]
struct Tally {
    agree: u64,
    rejected: BTreeMap<String, (u64, Vec<String>)>,
    differ: BTreeMap<String, (u64, Vec<String>)>,
}

fn note(map: &mut BTreeMap<String, (u64, Vec<String>)>, name: String, example: String) {
    let e = map.entry(name).or_default();
    e.0 += 1;
    if e.1.len() < 3 {
        e.1.push(example);
    }
}

/// Assembles `lines` (in `mode`) and compares; lines LLVM rejects are taken
/// out (and counted) and the rest assembled again.
fn check(mode: Mode, scratch: &Path, mut lines: Vec<Line>, tally: &mut Tally) {
    let input = scratch.join("llvm_encode.s");
    let output = scratch.join("llvm_encode.o");
    let isa = X86::new(mode, Features::default());
    let directive = match mode {
        Mode::Bits16 => ".code16",
        Mode::Bits32 => ".code32",
        Mode::Bits64 => ".code64",
    };
    for _ in 0..64 {
        if lines.is_empty() {
            return;
        }
        // (Two lines of header, then each instruction's.)
        let mut source = format!(".intel_syntax noprefix\n{directive}\n");
        for (k, l) in lines.iter().enumerate() {
            let _ = writeln!(source, "L{k}: {}", l.text.replace("%L%", &format!("L{k}")));
        }
        let _ = writeln!(source, "L{}: nop", lines.len());
        std::fs::write(&input, &source).unwrap();
        let _ = std::fs::remove_file(&output);
        let errors = assemble(mode, &input, &output);
        let mut bad = std::collections::BTreeSet::new();
        for e in errors.lines().filter(|e| e.contains(": error:")) {
            let line = e.split(':').find_map(|p| p.trim().parse::<usize>().ok());
            if let Some(n) = line.filter(|&n| n >= 3 && n < lines.len() + 3) {
                bad.insert(n - 3);
            }
        }
        if bad.is_empty() {
            let elf = std::fs::read(&output).unwrap_or_default();
            let Some((text, symbols)) = text_and_symbols(&elf) else {
                eprintln!("no object: {errors}");
                return;
            };
            for (k, l) in lines.iter().enumerate() {
                let (Some(&a), Some(&b)) = (
                    symbols.get(&format!("L{k}")),
                    symbols.get(&format!("L{}", k + 1)),
                ) else {
                    continue;
                };
                let theirs = &text[a as usize..b as usize];
                if theirs == l.ours.as_slice() {
                    tally.agree += 1;
                } else {
                    let what = isa
                        .decode(&(), theirs, PLACE)
                        .map_or("?".into(), |i| turbonop_x86::format::format(&i, PLACE));
                    note(
                        &mut tally.differ,
                        format!("{mode:?} {}", l.mnemonic),
                        format!(
                            "{:02x?}: `{}`: ours {:02x?}, LLVM's {theirs:02x?} ({what})",
                            l.sample, l.text, l.ours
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
                    &mut tally.rejected,
                    format!("{mode:?} {}", l.mnemonic),
                    format!("{:02x?}: `{}`: {why}", l.sample, l.text),
                );
            } else {
                kept.push(l);
            }
        }
        lines = kept;
    }
}

/// A line for the instruction at the start of `bytes`, if it decodes,
/// encodes canonically, and can be written.
fn line(isa: &X86, bytes: &[u8]) -> Option<Line> {
    let i = isa.decode(&(), bytes, PLACE).ok()?;
    let m = isa
        .machine_instruction(&(), &i, PLACE, &Numeric)
        .canonical();
    let mut out = [0u8; 15];
    let e = match isa.encode(&(), &m, PLACE, &Numeric, &mut out, |_| {}) {
        Ok(e) => e,
        Err(e) => {
            if std::env::var("X86_WHY").is_ok() {
                eprintln!("{:02x?}: {e}", &bytes[..X86::len(&i)]);
            }
            return None;
        }
    };
    let len = X86::len(&e);
    Some(Line {
        sample: bytes[..X86::len(&i)].to_vec(),
        ours: out[..len].to_vec(),
        text: match render(
            &m,
            isa.mode(),
            isa.decode(&(), &out[..len], PLACE)
                .is_ok_and(|j| j.prefixes() & prefix::VEX != 0 && out[0] & 0xFE == 0xC4),
            "%L%",
            len as u64,
        ) {
            Some(t) => t,
            None => {
                if std::env::var("X86_WHY").is_ok() {
                    eprintln!("{:02x?}: not written: {m:?}", &bytes[..X86::len(&i)]);
                }
                return None;
            }
        },
        mnemonic: m.mnemonic().name(),
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(scratch) = args.get(1) else {
        eprintln!("usage: llvm_encode <scratch> [random per mode]");
        std::process::exit(2);
    };
    let scratch = PathBuf::from(scratch);
    let random: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(50_000);
    let hex = |s: &str| -> Vec<u8> {
        s.split_whitespace()
            .filter_map(|b| u8::from_str_radix(b, 16).ok())
            .collect()
    };
    let mut samples: Vec<(Mode, Vec<u8>)> = Vec::new();
    for line in include_str!("../tests/data/golden.txt").lines() {
        if let Some((head, _)) = line.split_once(" | ")
            && let Some((mode, bytes)) = head.split_once(' ')
            && !line.starts_with('#')
        {
            let mode = if mode.starts_with("64") {
                Mode::Bits64
            } else {
                Mode::Bits32
            };
            samples.push((mode, hex(bytes)));
        }
    }
    for line in include_str!("../tests/data/apx.txt").lines() {
        if let Some((bytes, _)) = line.split_once(" | ")
            && !line.starts_with('#')
        {
            samples.push((Mode::Bits64, hex(bytes)));
        }
    }
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for mode in [Mode::Bits64, Mode::Bits32, Mode::Bits16] {
        let isa = X86::new(mode, Features::default());
        let mut n = 0;
        while n < random {
            let mut bytes = [0u8; 15];
            for chunk in bytes.chunks_mut(8) {
                let r = next().to_le_bytes();
                chunk.copy_from_slice(&r[..chunk.len()]);
            }
            if isa.decode(&(), &bytes, PLACE).is_ok() {
                samples.push((mode, bytes.to_vec()));
                n += 1;
            }
        }
    }
    let mut tally = Tally::default();
    let mut unrendered = 0u64;
    for mode in [Mode::Bits64, Mode::Bits32, Mode::Bits16] {
        let isa = X86::new(mode, Features::default());
        let mut lines = Vec::new();
        for (m, bytes) in &samples {
            if *m != mode {
                continue;
            }
            match line(&isa, bytes) {
                Some(l) => lines.push(l),
                None => unrendered += 1,
            }
            if lines.len() == BATCH {
                check(mode, &scratch, std::mem::take(&mut lines), &mut tally);
            }
        }
        check(mode, &scratch, lines, &mut tally);
    }
    let sum = |m: &BTreeMap<String, (u64, Vec<String>)>| m.values().map(|v| v.0).sum::<u64>();
    println!(
        "{} agree, {} differ ({} mnemonics), {} rejected by LLVM ({} mnemonics), {unrendered} not written",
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
