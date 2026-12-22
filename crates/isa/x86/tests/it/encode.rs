//! The encoder: exact round trips over every instruction of the test data
//! and random bytes in each mode, moved round trips, canonical round
//! trips of what those decode to, machine instructions built by hand
//! (each kind of operand, each encoding), references and their fixups,
//! padding, lengths, and errors.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::type_complexity,
    reason = "random bits narrowed; tables of cases"
)]

use std::collections::BTreeMap;

use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::{Encode, EncodeError, Isa, Numeric};
use turbonop_x86::{Features, Mode, X86};

/// Where instructions are decoded and encoded.
const PLACE: u64 = 0x40_1000;

/// Every instruction of the test data: (mode, bytes).
fn corpus() -> Vec<(Mode, Vec<u8>)> {
    let hex = |s: &str| -> Vec<u8> {
        s.split_whitespace()
            .filter_map(|b| u8::from_str_radix(b, 16).ok())
            .collect()
    };
    let mut out = Vec::new();
    for line in include_str!("../data/golden.txt").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some((head, _)) = line.split_once(" | ") else {
            continue;
        };
        let Some((mode_at, bytes)) = head.split_once(' ') else {
            continue;
        };
        let mode = if mode_at.starts_with("64") {
            Mode::Bits64
        } else {
            Mode::Bits32
        };
        out.push((mode, hex(bytes)));
    }
    for line in include_str!("../data/apx.txt").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some((bytes, _)) = line.split_once(" | ") {
            out.push((Mode::Bits64, hex(bytes)));
        }
    }
    for line in include_str!("../data/access.txt").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some((head, _)) = line.split_once(" | ") else {
            continue;
        };
        let Some((mode, bytes)) = head.split_once(' ') else {
            continue;
        };
        let mode = match mode {
            "64" => Mode::Bits64,
            "32" => Mode::Bits32,
            _ => Mode::Bits16,
        };
        out.push((mode, hex(bytes)));
    }
    out
}

/// A failure's class: its kind and the instruction's mnemonic.
fn class(isa: &X86, bytes: &[u8], e: &Mismatch) -> String {
    let name = isa
        .decode(&(), bytes, PLACE)
        .map_or("?", |i| i.mnemonic().name());
    let kind = match e {
        Mismatch::Decode(_) => "decode",
        Mismatch::Encode(_) => "encode",
        Mismatch::Bytes { .. } => "bytes",
        Mismatch::MachineInstruction { .. } => "machine",
    };
    format!("{kind} {name}")
}

/// Runs `check` on each instruction (in each of its modes), and asserts
/// that none fails (reporting the failures by class).
fn check_all(
    what: &str,
    cases: &[(Mode, Vec<u8>)],
    check: impl Fn(&X86, &[u8]) -> Result<(), Mismatch> + Sync,
) {
    let report = failures(what, cases, check);
    assert!(report.is_empty(), "{report}");
}

/// Runs `check` on each instruction (in each of its modes): its failures
/// by class, as text (empty: none).
fn failures(
    what: &str,
    cases: &[(Mode, Vec<u8>)],
    check: impl Fn(&X86, &[u8]) -> Result<(), Mismatch> + Sync,
) -> String {
    // (Across every core: a share of the cases each.)
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let chunk = cases.len().div_ceil(threads).max(1);
    let check = &check;
    let results: Vec<(usize, BTreeMap<String, (usize, String)>)> = std::thread::scope(|s| {
        let handles: Vec<_> = cases
            .chunks(chunk)
            .map(|part| {
                s.spawn(move || {
                    let mut failures: BTreeMap<String, (usize, String)> = BTreeMap::new();
                    let mut checked = 0;
                    for (mode, bytes) in part {
                        let isa = X86::new(*mode, Features::default());
                        let Ok(i) = isa.decode(&(), bytes, PLACE) else {
                            continue;
                        };
                        let bytes = &bytes[..X86::len(&i)];
                        checked += 1;
                        if let Err(e) = check(&isa, bytes) {
                            let entry = failures
                                .entry(class(&isa, bytes, &e))
                                .or_insert_with(|| (0, format!("{mode:?} {bytes:02x?}: {e}")));
                            entry.0 += 1;
                        }
                    }
                    (checked, failures)
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut failures: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut checked = 0;
    for (n, part) in results {
        checked += n;
        for (k, (count, example)) in part {
            failures.entry(k).or_insert((0, example)).0 += count;
        }
    }
    if failures.is_empty() {
        return String::new();
    }
    let total: usize = failures.values().map(|f| f.0).sum();
    let report: Vec<String> = failures
        .iter()
        .map(|(k, (n, example))| format!("{n} {k}: {example}"))
        .collect();
    format!(
        "{what}: {total} of {checked} fail:\n{}\n",
        report.join("\n")
    )
}

/// The instruction at the start of `bytes`, at `PLACE`, encoded at `to`,
/// decodes there to what it meant (its encoding choices may differ: a
/// short branch's may not reach), or is out of range.
fn moved(isa: &X86, bytes: &[u8], to: u64) -> Result<(), Mismatch> {
    let i = isa.decode(&(), bytes, PLACE).map_err(Mismatch::Decode)?;
    let m = isa.machine_instruction(&(), &i, PLACE, &Numeric);
    let mut out = [0u8; 15];
    let j = match isa.encode(&(), &m, to, &Numeric, &mut out, |_| {}) {
        Ok(j) => j,
        Err(EncodeError::OutOfRange { .. }) => return Ok(()),
        Err(e) => return Err(Mismatch::Encode(e)),
    };
    let n = isa.machine_instruction(&(), &j, to, &Numeric);
    if m.canonical() == n.canonical() {
        Ok(())
    } else {
        Err(Mismatch::MachineInstruction {
            expected: format!("{m:?}"),
            actual: format!("{n:?}"),
        })
    }
}

#[test]
fn corpus_round_trips_exactly() {
    let cases = corpus();
    check_all("exact", &cases, |isa, bytes| {
        testing::exact(isa, &(), bytes, PLACE)
    });
}

#[test]
fn corpus_round_trips_moved() {
    let cases = corpus();
    check_all("moved", &cases, |isa, bytes| {
        moved(isa, bytes, PLACE + 0x1_0000)
    });
}

#[test]
fn corpus_round_trips_canonically() {
    let cases = corpus();
    check_all("canonical", &cases, canonical);
}

/// The instruction at the start of `bytes`, at `PLACE`, encoded
/// canonically, decodes to what it meant (or is out of range: a short
/// branch with redundant prefixes may reach what, without them, it can't).
fn canonical(isa: &X86, bytes: &[u8]) -> Result<(), Mismatch> {
    let i = isa.decode(&(), bytes, PLACE).map_err(Mismatch::Decode)?;
    let m = isa
        .machine_instruction(&(), &i, PLACE, &Numeric)
        .canonical();
    match testing::canonical(isa, &(), &m, PLACE) {
        Err(Mismatch::Encode(EncodeError::OutOfRange { .. })) => Ok(()),
        r => r,
    }
}

/// EVEX's compressed displacements with 16-bit addresses: a byte holds a
/// multiple of the element's size, and only a multiple.
#[test]
fn compressed_displacements_in_16_bit_addresses() {
    let isa = X86::new(Mode::Bits16, Features::default());
    // vfmaddsub213ph zmm17{k5},zmm5,word bcst [bx+di-0EEh] (found by the
    // fuzzer; the byte is -119, of 2 bytes each).
    let byte = [0x62, 0xC6, 0x15, 0x5D, 0xA6, 0x49, 0x89];
    testing::exact(&isa, &(), &byte, PLACE).unwrap();
    canonical(&isa, &byte).unwrap();
    // The same with a word of displacement: a multiple of 2 that a byte
    // could hold, and 65h, which none can.
    for displacement in [0xFF12u16, 0x0065] {
        let mut word = [0x62, 0xC6, 0x15, 0x5D, 0xA6, 0x89, 0, 0];
        word[6..].copy_from_slice(&displacement.to_le_bytes());
        testing::exact(&isa, &(), &word, PLACE).unwrap();
        canonical(&isa, &word).unwrap();
        let i = isa.decode(&(), &word, PLACE).unwrap();
        let m = isa
            .machine_instruction(&(), &i, PLACE, &Numeric)
            .canonical();
        let mut out = [0u8; 15];
        let e = isa
            .encode(&(), &m, PLACE, &Numeric, &mut out, |_| {})
            .unwrap();
        assert_eq!(X86::len(&e), if displacement == 0x65 { 8 } else { 7 });
    }
}

/// Random byte strings (a xorshift stream from `seed`) that decode in
/// `mode`, `count` of them: half of them prefixed with prefix bytes and
/// REX, so that redundant prefixes are common.
fn random(mode: Mode, seed: u64, count: usize) -> Vec<(Mode, Vec<u8>)> {
    const PREFIXES: [u8; 16] = [
        0x66, 0x67, 0xF2, 0xF3, 0xF0, 0x2E, 0x3E, 0x26, 0x36, 0x64, 0x65, 0x40, 0x48, 0x41, 0x4F,
        0x44,
    ];
    let isa = X86::new(mode, Features::default());
    let mut state = seed | 1;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let mut bytes = [0u8; 15];
        for chunk in bytes.chunks_mut(8) {
            let r = next().to_le_bytes();
            chunk.copy_from_slice(&r[..chunk.len()]);
        }
        let r = next();
        if r & 1 != 0 {
            let n = (r >> 1) as usize % 4;
            for k in 0..n {
                bytes[k] = PREFIXES[(r >> (8 + 4 * k)) as usize % PREFIXES.len()];
            }
        }
        if isa.decode(&(), &bytes, PLACE).is_ok() {
            out.push((mode, bytes.to_vec()));
        }
    }
    out
}

/// Random instructions in each mode: how many of each.
const RANDOM: usize = 100_000;

#[test]
fn random_bytes_round_trip() {
    let mut report = String::new();
    for (mode, seed) in [
        (Mode::Bits64, 0x9E37_79B9_7F4A_7C15),
        (Mode::Bits32, 0xC2B2_AE3D_27D4_EB4F),
        (Mode::Bits16, 0x1656_67B1_9E37_79F9),
    ] {
        let cases = random(mode, seed, RANDOM);
        report += &failures("exact", &cases, |isa, bytes| {
            testing::exact(isa, &(), bytes, PLACE)
        });
        report += &failures("moved", &cases, |isa, bytes| {
            moved(isa, bytes, PLACE + 0x1_0000)
        });
        report += &failures("canonical", &cases, canonical);
    }
    assert!(report.is_empty(), "{report}");
}

#[test]
#[ignore]
fn debug_one() {
    let hex = std::env::var("X86_BYTES").unwrap_or_default();
    let mode = match std::env::var("X86_MODE").as_deref() {
        Ok("16") => Mode::Bits16,
        Ok("32") => Mode::Bits32,
        _ => Mode::Bits64,
    };
    let bytes: Vec<u8> = hex
        .split_whitespace()
        .filter_map(|b| u8::from_str_radix(b, 16).ok())
        .collect();
    let isa = X86::new(mode, Features::default());
    let i = isa.decode(&(), &bytes, PLACE).unwrap();
    println!("{}", turbonop_x86::format::format(&i, PLACE));
    let m = isa.machine_instruction(&(), &i, PLACE, &Numeric);
    println!("{m:#?}");
    let mut out = [0u8; 15];
    let r = isa.encode(&(), &m, PLACE, &Numeric, &mut out, |_| {});
    println!(
        "exact: {r:?} {:02x?}",
        &out[..r.map_or(0, |i| X86::len(&i))]
    );
    let c = m.canonical();
    let r = isa.encode(&(), &c, PLACE, &Numeric, &mut out, |_| {});
    println!(
        "canonical: {r:?} {:02x?}",
        &out[..r.map_or(0, |i| X86::len(&i))]
    );
}

use turbonop_isa::{
    Fixup, Label, Lengths, Part, Reference, Referent, Resolver, SymbolId, Unresolved,
};
use turbonop_x86::{
    Field, ImmediateOperand, MachineInstruction, MachineOperand as M, MemoryOperand, MemorySize,
    Mnemonic, Number, Register, RegisterClass, Rounding, prefix,
};

fn gpr(size: u8, index: u8) -> M {
    Register::gpr(size, index, true).into()
}

fn r64(index: u8) -> M {
    gpr(8, index)
}

fn r32(index: u8) -> M {
    gpr(4, index)
}

fn vec(bytes: u16, index: u8) -> M {
    Register::vector(bytes, index).into()
}

fn imm(value: i64, size: u8) -> M {
    ImmediateOperand::new(value, size).into()
}

/// `[base + displacement]` of `size`, base a 64-bit register.
fn mem(base: u8, displacement: i64, size: MemorySize) -> MemoryOperand {
    MemoryOperand::base(Register::gpr(8, base, true), displacement, size)
}

/// An address in the image (as [`Numeric`] symbolizes and resolves them).
#[allow(clippy::cast_possible_wrap, reason = "addresses' bits")]
fn image(address: u64) -> Reference {
    Reference::address(Referent::Image, address as i64)
}

fn m(mnemonic: Mnemonic, operands: &[M]) -> MachineInstruction {
    MachineInstruction::new(mnemonic, operands)
        .unwrap_or_else(|e| panic!("{}: {e}", mnemonic.name()))
}

fn encode_with<R: Resolver>(
    isa: &X86,
    i: &MachineInstruction,
    resolver: &R,
) -> Result<(Vec<u8>, Vec<Fixup<Field>>), EncodeError> {
    let mut out = [0u8; 15];
    let mut fixups = Vec::new();
    let e = isa.encode(&(), i, PLACE, resolver, &mut out, |f| fixups.push(f))?;
    Ok((out[..X86::len(&e)].to_vec(), fixups))
}

fn x64() -> X86 {
    X86::new(Mode::Bits64, Features::default())
}

fn x32() -> X86 {
    X86::new(Mode::Bits32, Features::default())
}

fn x16() -> X86 {
    X86::new(Mode::Bits16, Features::default())
}

/// Built by hand, each kind of operand and each encoding: encodes as
/// LLVM's assembler encodes it, and decodes back to itself.
#[test]
#[allow(clippy::too_many_lines)]
fn built_by_hand() {
    use Mnemonic as N;
    let far = image(PLACE + 0x1000);
    let near = image(PLACE + 0x10);
    let rip = |target: Reference, size| MemoryOperand::rip(target, size).into();
    let mut masked = m(
        N::Vaddps,
        &[
            vec(64, 1),
            vec(64, 2),
            MemoryOperand {
                broadcast: 16,
                ..mem(0, 0, MemorySize::Dword)
            }
            .into(),
        ],
    );
    masked.set_mask(Some(1));
    masked.set_zeroing(true);
    let mut rounded = m(N::Vaddps, &[vec(64, 1), vec(64, 2), vec(64, 3)]);
    rounded.set_rounding(Some(Rounding::Nearest));
    let mut locked = m(N::Add, &[mem(0, 0, MemorySize::Dword).into(), imm(1, 4)]);
    locked.set_prefixes(prefix::LOCK);
    let mut rep = m(
        N::Movs,
        &[
            mem(7, 0, MemorySize::Byte).into(),
            mem(6, 0, MemorySize::Byte).into(),
        ],
    );
    rep.set_prefixes(prefix::REP);
    let mut nf = m(N::Add, &[r64(0), r64(3)]);
    nf.set_no_flags(true);
    let cases: Vec<(X86, MachineInstruction, &[u8])> = vec![
        (x64(), m(N::Add, &[r64(0), r64(1)]), &[0x48, 0x01, 0xc8]),
        (x64(), m(N::Mov, &[r32(0), imm(1, 4)]), &[0xb8, 1, 0, 0, 0]),
        (
            x64(),
            m(N::Mov, &[r64(0), imm(-1, 8)]),
            &[0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff],
        ),
        (
            x64(),
            m(N::Mov, &[r64(0), imm(0x1122_3344_5566_7788, 8)]),
            &[0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
        ),
        (
            x64(),
            m(N::Mov, &[r32(1), mem(4, 8, MemorySize::Dword).into()]),
            &[0x8b, 0x4c, 0x24, 0x08],
        ),
        (
            x64(),
            m(N::Mov, &[r64(0), mem(5, 0, MemorySize::Qword).into()]),
            &[0x48, 0x8b, 0x45, 0x00],
        ),
        (
            x64(),
            m(
                N::Mov,
                &[
                    r32(0),
                    mem(0, 0x1000, MemorySize::Dword)
                        .with_index(Register::gpr(8, 3, true), 4)
                        .into(),
                ],
            ),
            &[0x8b, 0x84, 0x98, 0x00, 0x10, 0x00, 0x00],
        ),
        (
            x64(),
            m(N::Lea, &[r64(0), rip(far, MemorySize::None)]),
            &[0x48, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00],
        ),
        (
            x64(),
            m(N::Mov, &[rip(far, MemorySize::Dword), imm(5, 4)]),
            &[0xc7, 0x05, 0xf6, 0x0f, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
        ),
        (x64(), m(N::Add, &[gpr(1, 0), imm(1, 1)]), &[0x04, 0x01]),
        (
            x64(),
            m(N::Add, &[r32(0), imm(0x1000, 4)]),
            &[0x05, 0x00, 0x10, 0x00, 0x00],
        ),
        (x64(), m(N::Add, &[r32(1), imm(1, 4)]), &[0x83, 0xc1, 0x01]),
        (x64(), m(N::Jmp, &[near.into()]), &[0xeb, 0x0e]),
        (
            x64(),
            m(N::Jmp, &[far.into()]),
            &[0xe9, 0xfb, 0x0f, 0x00, 0x00],
        ),
        (x64(), m(N::Jne, &[near.into()]), &[0x75, 0x0e]),
        (
            x64(),
            m(N::Jne, &[far.into()]),
            &[0x0f, 0x85, 0xfa, 0x0f, 0x00, 0x00],
        ),
        (
            x64(),
            m(N::Call, &[far.into()]),
            &[0xe8, 0xfb, 0x0f, 0x00, 0x00],
        ),
        (x64(), m(N::Push, &[r64(0)]), &[0x50]),
        (x64(), m(N::Push, &[r64(12)]), &[0x41, 0x54]),
        (
            x64(),
            m(N::Mov, &[gpr(1, 4), imm(1, 1)]),
            &[0x40, 0xb4, 0x01],
        ),
        (
            x64(),
            m(
                N::Mov,
                &[Register::new(RegisterClass::Gpr8High, 0).into(), imm(1, 1)],
            ),
            &[0xb4, 0x01],
        ),
        (x64(), m(N::Xchg, &[r64(0), r64(8)]), &[0x49, 0x90]),
        (x64(), m(N::Xchg, &[r64(8), r64(0)]), &[0x4c, 0x87, 0xc0]),
        (
            x64(),
            m(N::Vaddps, &[vec(32, 1), vec(32, 2), vec(32, 3)]),
            &[0xc5, 0xec, 0x58, 0xcb],
        ),
        (
            x64(),
            m(N::Vaddps, &[vec(16, 1), vec(16, 2), vec(16, 9)]),
            &[0xc4, 0xc1, 0x68, 0x58, 0xc9],
        ),
        (x64(), masked, &[0x62, 0xf1, 0x6c, 0xd9, 0x58, 0x08]),
        (x64(), rounded, &[0x62, 0xf1, 0x6c, 0x18, 0x58, 0xcb]),
        (
            x64(),
            m(
                N::Vmovaps,
                &[vec(64, 0), mem(0, 0x40, MemorySize::Zmmword).into()],
            ),
            &[0x62, 0xf1, 0x7c, 0x48, 0x28, 0x40, 0x01],
        ),
        (
            x64(),
            m(
                N::Vgatherdps,
                &[
                    vec(32, 0),
                    MemoryOperand {
                        index: Some(Register::vector(32, 1)),
                        scale: 4,
                        ..mem(0, 0, MemorySize::Dword)
                    }
                    .into(),
                    vec(32, 2),
                ],
            ),
            &[0xc4, 0xe2, 0x6d, 0x92, 0x04, 0x88],
        ),
        (
            x64(),
            m(N::Vpcmov, &[vec(16, 1), vec(16, 2), vec(16, 3), vec(16, 4)]),
            &[0x8f, 0xe8, 0x68, 0xa2, 0xcb, 0x40],
        ),
        (
            x64(),
            m(
                N::Pfadd,
                &[
                    Register::new(RegisterClass::Mmx, 0).into(),
                    Register::new(RegisterClass::Mmx, 1).into(),
                ],
            ),
            &[0x0f, 0x0f, 0xc1, 0x9e],
        ),
        (x64(), locked, &[0xf0, 0x83, 0x00, 0x01]),
        (x64(), rep, &[0xf3, 0xa4]),
        (
            x64(),
            m(N::Add, &[r64(16), r64(17)]),
            &[0xd5, 0x58, 0x01, 0xc8],
        ),
        (
            x64(),
            m(N::Add, &[r64(0), r64(3), r64(1)]),
            &[0x62, 0xf4, 0xfc, 0x18, 0x01, 0xcb],
        ),
        (x64(), nf, &[0x62, 0xf4, 0xfc, 0x0c, 0x01, 0xd8]),
        (
            x32(),
            m(
                N::Jmp,
                &[M::Far {
                    segment: Number::Constant(0x1234),
                    offset: Number::Constant(0x5678_9abc),
                    offset_size: 4,
                }],
            ),
            &[0xea, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12],
        ),
        (
            x32(),
            m(
                N::Mov,
                &[
                    r32(0),
                    MemoryOperand::absolute(Number::Constant(0x1234), MemorySize::Dword, 4).into(),
                ],
            ),
            &[0xa1, 0x34, 0x12, 0x00, 0x00],
        ),
        (x32(), m(N::Push, &[r32(5)]), &[0x55]),
        (
            x16(),
            m(
                N::Mov,
                &[
                    gpr(2, 0),
                    MemoryOperand::base(Register::gpr(2, 3, true), 4, MemorySize::Word)
                        .with_index(Register::gpr(2, 6, true), 1)
                        .into(),
                ],
            ),
            &[0x8b, 0x40, 0x04],
        ),
        (
            x16(),
            m(N::Mov, &[gpr(4, 0), imm(1, 4)]),
            &[0x66, 0xb8, 1, 0, 0, 0],
        ),
    ];
    let mut failures = Vec::new();
    for (isa, i, expected) in &cases {
        let name = i.mnemonic().name();
        match encode_with(isa, i, &Numeric) {
            Ok((bytes, _)) if bytes == *expected => {}
            Ok((bytes, _)) => failures.push(format!(
                "{name}: expected {expected:02x?}, encoded {bytes:02x?}"
            )),
            Err(e) => failures.push(format!("{name}: {e}")),
        }
        if let Err(e) = testing::canonical(isa, &(), i, PLACE) {
            failures.push(format!("{name}: {e}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A reference to a symbol (`n`), resolved by nothing.
fn symbol(n: u32) -> Reference {
    Reference::address(Referent::Symbol(SymbolId(n)), 0)
}

/// References: each field's fixup says where its bits are; with nothing
/// resolved, the bytes hold 0 there; patching the values in gives the
/// resolved encoding.
#[test]
fn references_and_fixups() {
    use Mnemonic as N;
    let far = image(PLACE + 0x1000);
    let rva = Reference::new(
        Referent::Image,
        0x2000,
        turbonop_isa::Relation::ImageRelative,
    );
    let cases: Vec<(X86, MachineInstruction, &[(u32, Field)])> = vec![
        (x64(), m(N::Call, &[far.into()]), &[(1, Field::Relative32)]),
        (x64(), m(N::Jne, &[far.into()]), &[(2, Field::Relative32)]),
        (
            x64(),
            m(
                N::Lea,
                &[r64(0), MemoryOperand::rip(far, MemorySize::None).into()],
            ),
            &[(3, Field::RipRelative { after: 0 })],
        ),
        (
            x64(),
            m(
                N::Mov,
                &[MemoryOperand::rip(far, MemorySize::Dword).into(), imm(5, 4)],
            ),
            &[(2, Field::RipRelative { after: 4 })],
        ),
        (
            x64(),
            m(
                N::Mov,
                &[
                    r32(0),
                    mem(1, 0, MemorySize::Dword)
                        .with_index(Register::gpr(8, 0, true), 4)
                        .with_displacement(Number::Reference(rva))
                        .into(),
                ],
            ),
            &[(3, Field::Displacement { size: 4 })],
        ),
        (
            x32(),
            m(
                N::Mov,
                &[
                    r32(0),
                    M::Immediate(ImmediateOperand {
                        value: Number::Reference(image(0x0040_2000)),
                        size: 4,
                    }),
                ],
            ),
            &[(
                1,
                Field::Immediate {
                    size: 4,
                    signed: false,
                },
            )],
        ),
        (
            x32(),
            m(
                N::Mov,
                &[
                    r32(0),
                    MemoryOperand::absolute(
                        Number::Reference(image(0x0040_2000)),
                        MemorySize::Dword,
                        4,
                    )
                    .into(),
                ],
            ),
            &[(1, Field::MemoryOffset { size: 4 })],
        ),
        (
            x64(),
            m(
                N::Mov,
                &[
                    r64(0),
                    M::Immediate(ImmediateOperand {
                        value: Number::Reference(image(0x1_4000_2000)),
                        size: 8,
                    }),
                ],
            ),
            &[(
                2,
                Field::Immediate {
                    size: 8,
                    signed: false,
                },
            )],
        ),
        (
            x32(),
            m(
                N::Jmp,
                &[M::Far {
                    segment: Number::Reference(Reference::new(
                        Referent::Image,
                        0x10,
                        turbonop_isa::Relation::SectionIndex,
                    )),
                    offset: Number::Reference(image(0x0040_2000)),
                    offset_size: 4,
                }],
            ),
            &[(1, Field::FarOffset { size: 4 }), (5, Field::FarSegment)],
        ),
    ];
    let mut failures = Vec::new();
    for (isa, i, expected) in &cases {
        let name = i.mnemonic().name();
        if let Err(e) = testing::fixups(isa, &(), i, PLACE) {
            failures.push(format!("{name}: {e}"));
        }
        match encode_with(isa, i, &Unresolved) {
            Ok((_, fixups)) => {
                let got: Vec<(u32, Field)> = fixups.iter().map(|f| (f.offset, f.field)).collect();
                if got != *expected {
                    failures.push(format!("{name}: fixups {got:?}, expected {expected:?}"));
                }
            }
            Err(e) => failures.push(format!("{name}: {e}")),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A reference nothing resolves widens its field (`jmp` to a symbol is
/// near), and is a fixup; a resolved PC-relative one isn't; an absolute
/// one always is (an image relocates it).
#[test]
fn unresolved_references() {
    use Mnemonic as N;
    let jump = m(N::Jmp, &[symbol(1).into()]);
    let (bytes, fixups) = encode_with(&x64(), &jump, &Unresolved).unwrap();
    assert_eq!(bytes, [0xe9, 0, 0, 0, 0]);
    assert_eq!(fixups.len(), 1);
    assert_eq!(fixups[0].reference, symbol(1));
    assert_eq!(fixups[0].operand, 0);
    let near = m(N::Jmp, &[image(PLACE + 0x10).into()]);
    let (_, fixups) = encode_with(&x64(), &near, &Numeric).unwrap();
    assert!(fixups.is_empty());
    let absolute = m(
        N::Push,
        &[M::Immediate(ImmediateOperand {
            value: Number::Reference(image(0x0040_2000)),
            size: 4,
        })],
    );
    let (bytes, fixups) = encode_with(&x32(), &absolute, &Numeric).unwrap();
    assert_eq!(bytes, [0x68, 0x00, 0x20, 0x40, 0x00]);
    assert_eq!(fixups.len(), 1);
    // A reference in a branch to a label: a fixup, patched later.
    let label = Reference::to(Label(3));
    let call = m(N::Call, &[label.into()]);
    let (mut bytes, fixups) = encode_with(&x64(), &call, &Unresolved).unwrap();
    x64()
        .patch(&fixups[0], PLACE, (PLACE + 0x100) as i64, &mut bytes)
        .unwrap();
    assert_eq!(bytes, [0xe8, 0xfb, 0x00, 0x00, 0x00]);
}

/// What doesn't encode, and why.
#[test]
fn errors() {
    use Mnemonic as N;
    // Too many operands, or of kinds no form takes.
    assert_eq!(
        MachineInstruction::new(N::Add, &[r64(0), r64(1), r64(2), r64(3)]),
        Err(EncodeError::InvalidOperands)
    );
    assert_eq!(
        MachineInstruction::new(N::Ret, &[r64(0)]),
        Err(EncodeError::InvalidOperands)
    );
    let encode = |isa: &X86, i: &MachineInstruction| encode_with(isa, i, &Numeric).map(|e| e.0);
    // Operands of sizes that don't agree.
    assert_eq!(
        encode(&x64(), &m(N::Mov, &[r32(0), r64(1)])),
        Err(EncodeError::InvalidOperands)
    );
    // `ah` with a register only REX reaches.
    assert_eq!(
        encode(
            &x64(),
            &m(
                N::Mov,
                &[Register::new(RegisterClass::Gpr8High, 0).into(), gpr(1, 6)]
            )
        ),
        Err(EncodeError::InvalidOperands)
    );
    // 64-bit registers and RIP-relative addressing outside 64-bit code.
    assert_eq!(
        encode(&x32(), &m(N::Push, &[r64(8)])),
        Err(EncodeError::InvalidOperands)
    );
    assert_eq!(
        encode(
            &x32(),
            &m(
                N::Lea,
                &[
                    r32(0),
                    MemoryOperand::rip(image(0x1000), MemorySize::None).into()
                ]
            )
        ),
        Err(EncodeError::InvalidOperands)
    );
    // A branch that can't reach.
    assert!(matches!(
        encode(&x64(), &m(N::Loop, &[image(PLACE + 0x1000).into()])),
        Err(EncodeError::OutOfRange { operand: 0 })
    ));
    assert!(matches!(
        encode(&x64(), &m(N::Jmp, &[image(PLACE + 0x1_0000_0000).into()])),
        Err(EncodeError::OutOfRange { operand: 0 })
    ));
    // An immediate too wide for its operand.
    assert_eq!(
        encode(
            &x64(),
            &m(
                N::Add,
                &[
                    gpr(1, 0),
                    M::Immediate(ImmediateOperand {
                        value: Number::Constant(0x100),
                        size: 1
                    })
                ]
            )
        ),
        Err(EncodeError::InvalidOperands)
    );
    // A part of a reference x86's fields don't hold.
    let page = image(0x1000).part(Part::Page);
    assert_eq!(
        MachineInstruction::new(N::Jmp, &[page.into()]),
        Err(EncodeError::InvalidOperands)
    );
    // Not on this CPU: AVX-512 on x86-64-v3, APX on the default.
    let v3 = X86::new(
        Mode::Bits64,
        Features::of_model(turbonop_x86::CpuModel::X86_64V3),
    );
    assert_eq!(
        encode(&v3, &m(N::Vaddps, &[vec(64, 1), vec(64, 2), vec(64, 3)])),
        Err(EncodeError::Unsupported)
    );
    assert_eq!(
        encode(&v3, &m(N::Vaddps, &[vec(32, 1), vec(32, 2), vec(32, 3)])),
        Ok(vec![0xc5, 0xec, 0x58, 0xcb])
    );
    // The output too short.
    let mut out = [0u8; 2];
    assert_eq!(
        x64().encode(
            &(),
            &m(N::Mov, &[r32(0), imm(1, 4)]),
            PLACE,
            &Numeric,
            &mut out,
            |_| {}
        ),
        Err(EncodeError::Truncated { needed: 5 })
    );
}

/// `lengths`: a branch's short and near forms; others exactly theirs.
#[test]
fn lengths() {
    use Mnemonic as N;
    let isa = x64();
    assert_eq!(
        isa.lengths(&(), &m(N::Jmp, &[symbol(1).into()])),
        Lengths {
            shortest: 2,
            longest: 5
        }
    );
    assert_eq!(
        isa.lengths(&(), &m(N::Je, &[symbol(1).into()])),
        Lengths {
            shortest: 2,
            longest: 6
        }
    );
    assert_eq!(
        isa.lengths(&(), &m(N::Call, &[symbol(1).into()])),
        Lengths::exactly(5)
    );
    assert_eq!(
        isa.lengths(&(), &m(N::Add, &[r64(0), r64(1)])),
        Lengths::exactly(3)
    );
}

/// Padding: one NOP per 9 bytes (Intel's), each decoding as `nop`.
#[test]
fn padding() {
    for isa in [x64(), x32(), x16()] {
        for n in 0..40 {
            let mut out = vec![0xCCu8; n];
            isa.padding(&(), &mut out).unwrap();
            let mut at = 0;
            let mut count = 0;
            while at < n {
                let i = isa.decode(&(), &out[at..], 0).unwrap();
                assert_eq!(
                    i.mnemonic(),
                    Mnemonic::Nop,
                    "{:?} {n}: {out:02x?}",
                    isa.mode()
                );
                at += X86::len(&i);
                count += 1;
            }
            assert_eq!(at, n);
            assert_eq!(count, n.div_ceil(9), "{:?} {n}: {out:02x?}", isa.mode());
        }
    }
    // Before the P6, one-byte `nop`s.
    let i8086 = X86::new(
        Mode::Bits16,
        Features::of_model(turbonop_x86::CpuModel::I8086),
    );
    let mut out = [0u8; 5];
    i8086.padding(&(), &mut out).unwrap();
    assert_eq!(out, [0x90; 5]);
}

/// A symbolizer that knows a relocation at one place (the field of the
/// instruction at `PLACE + 1`), and names every address by the image.
struct Relocated;

impl turbonop_isa::Symbolizer for Relocated {
    fn number(&self, at: u64, _: i64) -> Option<Reference> {
        (at == PLACE + 1).then(|| symbol(7))
    }

    fn address(&self, address: u64) -> Reference {
        image(address)
    }
}

/// `machine_instruction` asks the symbolizer's `number` at a field's
/// place first (a relocation there), then `address`.
#[test]
fn symbolizing() {
    let isa = x32();
    // call rel32, a relocation at its field: the symbol.
    let i = isa
        .decode(&(), &[0xe8, 0xfc, 0xff, 0xff, 0xff], PLACE)
        .unwrap();
    let mi = isa.machine_instruction(&(), &i, PLACE, &Relocated);
    assert_eq!(mi.operand(0), Some(M::Target(symbol(7))));
    // mov eax, imm32: the symbol.
    let i = isa.decode(&(), &[0xb8, 0, 0, 0, 0], PLACE).unwrap();
    let mi = isa.machine_instruction(&(), &i, PLACE, &Relocated);
    assert_eq!(
        mi.operand(1),
        Some(M::Immediate(ImmediateOperand {
            value: Number::Reference(symbol(7)),
            size: 4
        }))
    );
    // Elsewhere, a branch's target is the address's reference.
    let i = isa
        .decode(&(), &[0xe8, 0x10, 0, 0, 0], PLACE + 0x10)
        .unwrap();
    let mi = isa.machine_instruction(&(), &i, PLACE + 0x10, &Relocated);
    assert_eq!(mi.operand(0), Some(M::Target(image(PLACE + 0x25))));
}

/// A xorshift stream.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn register(&mut self) -> Register {
        const CLASSES: [RegisterClass; 12] = [
            RegisterClass::Gpr8,
            RegisterClass::Gpr8High,
            RegisterClass::Gpr16,
            RegisterClass::Gpr32,
            RegisterClass::Gpr64,
            RegisterClass::Segment,
            RegisterClass::Xmm,
            RegisterClass::Ymm,
            RegisterClass::Zmm,
            RegisterClass::Mask,
            RegisterClass::Ip,
            RegisterClass::Mmx,
        ];
        let class = CLASSES[self.below(CLASSES.len() as u64) as usize];
        Register::new(class, self.below(40) as u8)
    }

    fn reference(&mut self) -> Reference {
        let r = Reference::address(Referent::Image, self.next() as i64 >> self.below(64));
        match self.below(6) {
            0 => r.part(Part::Page),
            1 => Reference::to(Label(self.below(4) as u32)),
            2 => Reference::new(
                Referent::Image,
                0x1000,
                turbonop_isa::Relation::ImageRelative,
            ),
            _ => r,
        }
    }

    fn number(&mut self) -> Number {
        if self.below(3) == 0 {
            Number::Reference(self.reference())
        } else {
            Number::Constant(self.next() as i64 >> self.below(64))
        }
    }

    fn operand(&mut self) -> M {
        const SIZES: [MemorySize; 6] = [
            MemorySize::None,
            MemorySize::Byte,
            MemorySize::Dword,
            MemorySize::Qword,
            MemorySize::Xmmword,
            MemorySize::Zmmword,
        ];
        match self.below(5) {
            0 | 1 => self.register().into(),
            2 => MemoryOperand {
                segment: (self.below(2) == 0).then(|| self.register()),
                base: (self.below(4) != 0).then(|| self.register()),
                index: (self.below(2) == 0).then(|| self.register()),
                scale: self.below(10) as u8,
                displacement: self.number(),
                size: SIZES[self.below(SIZES.len() as u64) as usize],
                address_size: [0, 2, 3, 4, 8][self.below(5) as usize],
                broadcast: [0, 0, 2, 16][self.below(4) as usize],
            }
            .into(),
            3 => M::Immediate(ImmediateOperand {
                value: self.number(),
                size: self.below(10) as u8,
            }),
            _ if self.below(2) == 0 => M::Target(self.reference()),
            _ => M::Far {
                segment: self.number(),
                offset: self.number(),
                offset_size: self.below(6) as u8,
            },
        }
    }
}

/// Machine instructions of every shape (decoded ones, their operands,
/// decorations, and sizes replaced by arbitrary ones; their encoding
/// choices kept): encoding never panics, and what encodes decodes.
#[test]
fn arbitrary_machine_instructions_dont_panic() {
    let mut r = Random(0x2545_F491_4F6C_DD1D);
    let mut encoded = 0;
    for mode in [Mode::Bits64, Mode::Bits32, Mode::Bits16] {
        let isa = X86::new(mode, Features::default());
        for (_, bytes) in random(mode, r.next(), 20_000) {
            let i = isa.decode(&(), &bytes, PLACE).unwrap();
            let mut mi = isa.machine_instruction(&(), &i, PLACE, &Numeric);
            let count = mi.operand_count();
            for k in 0..count {
                if r.below(2) == 0 {
                    let _ = mi.set_operand(k, r.operand());
                }
            }
            if r.below(4) == 0 {
                let n = r.below(4) as usize;
                let ops: Vec<M> = (0..n).map(|_| r.operand()).collect();
                let _ = mi.set_operands(&ops);
            }
            if r.below(4) == 0 {
                mi.set_prefixes(r.next() as u16 & !prefix::VEX);
                mi.set_mask((r.below(2) == 0).then(|| r.below(9) as u8));
                mi.set_zeroing(r.below(2) == 0);
                mi.set_no_flags(r.below(2) == 0);
                mi.set_default_flags((r.below(2) == 0).then(|| r.below(20) as u8));
                mi.set_operand_size([0, 2, 4, 8, 3][r.below(5) as usize]);
                mi.set_address_size([0, 2, 4, 8, 5][r.below(5) as usize]);
            }
            let place = r.next();
            let mut out = [0u8; 15];
            for resolver in [&Numeric as &dyn Resolver, &Unresolved] {
                let e = isa.encode(&(), &mi, place, resolver, &mut out, |_| {});
                if let Ok(e) = e {
                    encoded += 1;
                    assert!(isa.decode(&(), &out[..X86::len(&e)], place).is_ok());
                }
            }
            let _ = isa.lengths(&(), &mi);
        }
    }
    assert!(encoded > 10_000, "{encoded}");
}

/// A machine instruction holds every referent and relation as given (in
/// 20 bytes), and refuses parts x86's fields don't hold.
#[test]
fn references_are_held() {
    use turbonop_isa::{
        DataId, ImportId, MetadataToken, Relation, SectionId, TlsAccess, TypeIndex,
    };
    let referents = [
        Referent::Image,
        Referent::Label(Label(7)),
        Referent::Data(DataId(u32::MAX)),
        Referent::Section(SectionId(3)),
        Referent::Symbol(SymbolId(9)),
        Referent::Import(ImportId(11)),
        Referent::Type(TypeIndex(2)),
        Referent::Token(MetadataToken(0x0600_0001)),
    ];
    let relations = [
        Relation::Address,
        Relation::ImageRelative,
        Relation::SectionRelative,
        Relation::SectionIndex,
        Relation::Difference(Referent::Label(Label(1))),
        Relation::GotEntry,
        Relation::GotRelative,
        Relation::ProcedureLinkage,
        Relation::Size,
        Relation::Tls(TlsAccess::InitialExec),
        Relation::Tls(TlsAccess::Descriptor),
    ];
    for referent in referents {
        for relation in relations {
            for addend in [0, -1, i64::MIN, i64::MAX, 0x1234_5678_9abc] {
                let mut r = Reference::new(referent, addend, relation);
                for inferred in [false, true] {
                    if inferred {
                        r = r.inferred();
                    }
                    let i = m(Mnemonic::Call, &[r.into()]);
                    assert_eq!(i.operand(0), Some(M::Target(r)));
                }
            }
        }
    }
}
