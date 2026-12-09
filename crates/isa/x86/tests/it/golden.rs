//! Checks turbonop-x86 against `tests/data/golden.txt`: a sample of every
//! opcode space, as disassembled by dumpbin (regenerate it with the
//! `generate_golden` test in `dumpbin.rs`). Unlike the dumpbin tests, this
//! runs everywhere.

use turbonop_x86::{Mode, decode, format};

#[test]
fn golden() {
    let data = include_str!("../data/golden.txt");
    let mut checked = 0;
    let mut failures = Vec::new();
    for line in data
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let mut parts = line.split(" | ");
        let (head, text, len) = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        let (mode_addr, hex) = head.split_once(' ').unwrap();
        let (mode, addr) = mode_addr.split_once('@').unwrap();
        let mode = if mode == "64" {
            Mode::Bits64
        } else {
            Mode::Bits32
        };
        let address = u64::from_str_radix(addr, 16).unwrap();
        let mut bytes: Vec<u8> = hex
            .split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect();
        // The listing slot was padded with int3.
        bytes.resize(32, 0xCC);
        let actual = match decode(&bytes, mode) {
            Ok(inst) => (format::format(&inst, address), inst.len()),
            Err(_) => (String::new(), 0),
        };
        let expected = (text.to_string(), len.parse::<usize>().unwrap());
        if actual != expected && !newer_than_dumpbin(&bytes, mode, text) {
            failures.push(format!(
                "{hex}: expected '{}' [{}], got '{}' [{}]",
                expected.0, expected.1, actual.0, actual.1
            ));
        }
        checked += 1;
    }
    assert!(
        checked > 10_000,
        "golden data is too small ({checked} cases)"
    );
    assert!(
        failures.is_empty(),
        "{} of {checked} differ:\n{}",
        failures.len(),
        failures[..failures.len().min(30)].join("\n")
    );
}

/// Whether this crate decodes an instruction that the dumpbin the golden
/// data came from didn't know (it shows the bytes as invalid, or `0F 01
/// FA` with F3 as `rep monitorx`): `int1` (a newer dumpbin, 14.52, shows
/// it), `salc`, `ud0`, `ud1`, `mcommit`, `test` /1, and `prefetch` and
/// `prefetchw` with the reserved hints (`0F 0D` /3 to /7).
fn newer_than_dumpbin(bytes: &[u8], mode: Mode, dumpbin: &str) -> bool {
    use turbonop_x86::Mnemonic as M;
    let Ok(i) = decode(bytes, mode) else {
        return false;
    };
    match i.mnemonic() {
        M::Int1 | M::Salc | M::Ud0 | M::Ud1 => dumpbin.is_empty(),
        M::Mcommit => dumpbin.is_empty() || dumpbin.ends_with("monitorx rax,rcx,rdx"),
        M::Test | M::Prefetch | M::Prefetchw => dumpbin.is_empty() && test_alias(&i),
        _ => false,
    }
}

/// Whether `i` is `test` /1 or a reserved-hint `prefetch` (`0F 0D` /3 to
/// /7): table lines that XED has and dumpbin and LLVM don't.
pub fn test_alias(i: &turbonop_x86::EncodedInstruction) -> bool {
    use std::sync::OnceLock;
    static FORMS: OnceLock<Vec<u16>> = OnceLock::new();
    let forms = FORMS.get_or_init(|| {
        [
            "F6 C8 00",
            "F7 C8 00 00 00 00",
            "0F 0D 18",
            "0F 0D 20",
            "0F 0D 28",
            "0F 0D 30",
            "0F 0D 38",
        ]
        .iter()
        .map(|hex| {
            let b: Vec<u8> = hex
                .split(' ')
                .map(|x| u8::from_str_radix(x, 16).unwrap())
                .collect();
            decode(&b, Mode::Bits64).unwrap().form()
        })
        .collect()
    });
    forms.contains(&i.form())
}
