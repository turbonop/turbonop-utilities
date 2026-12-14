//! Words the tables or the generator had wrong (found by the LLVM check
//! of the encoder): how they decode, show (as dumpbin 14.52 shows them,
//! where it knows them), and read for LLVM (`format_llvm`); and that they
//! encode back.

use turbonop_arm64::{Arm64, MachineOperand as M, Register, names};
use turbonop_isa::testing;

/// (word, dumpbin's text, LLVM's text, the last operand).
const CASES: &[(u32, Option<&str>, &str, Option<M>)] = &[
    // SVE's floating-point constants: the float, not the bit (dumpbin
    // shows a nonzero one's single-precision bits).
    (
        0x65D8_8000,
        Some("fadd z0.d,p0/m,z0.d,#0x3F000000"),
        "fadd z0.d, p0/m, z0.d, #0.5",
        Some(M::FloatImmediate(0x3FE0_0000_0000_0000)),
    ),
    (
        0x65D8_8020,
        Some("fadd z0.d,p0/m,z0.d,#0x3F800000"),
        "fadd z0.d, p0/m, z0.d, #1.0",
        Some(M::FloatImmediate(0x3FF0_0000_0000_0000)),
    ),
    (
        0x65DA_8020,
        Some("fmul z0.d,p0/m,z0.d,#0x40000000"),
        "fmul z0.d, p0/m, z0.d, #2.0",
        Some(M::FloatImmediate(0x4000_0000_0000_0000)),
    ),
    (
        0x65DA_8000,
        Some("fmul z0.d,p0/m,z0.d,#0x3F000000"),
        "fmul z0.d, p0/m, z0.d, #0.5",
        Some(M::FloatImmediate(0x3FE0_0000_0000_0000)),
    ),
    (
        0x65DE_8020,
        Some("fmax z0.d,p0/m,z0.d,#0x3F800000"),
        "fmax z0.d, p0/m, z0.d, #1.0",
        Some(M::FloatImmediate(0x3FF0_0000_0000_0000)),
    ),
    (
        0x65DE_8000,
        Some("fmax z0.d,p0/m,z0.d,#0"),
        "fmax z0.d, p0/m, z0.d, #0.0",
        Some(M::FloatImmediate(0)),
    ),
    // DSB's nXS options: CRm<3:2> of OSH, NSH, ISH, SY.
    (
        0xD503_323F,
        Some("dsb oshnXS"),
        "dsb oshnxs",
        Some(M::Name(names::OSH)),
    ),
    (
        0xD503_363F,
        Some("dsb nshnXS"),
        "dsb nshnxs",
        Some(M::Name(names::NSH)),
    ),
    (
        0xD503_3A3F,
        Some("dsb ishnXS"),
        "dsb ishnxs",
        Some(M::Name(names::ISH)),
    ),
    (
        0xD503_3E3F,
        Some("dsb synXS"),
        "dsb synxs",
        Some(M::Name(names::SY)),
    ),
    // SYSP's and TLBIP's <Xt2> is Xt+1 (XZR after X30, and with Xt 31:
    // the pair left out); TLBIP is preferred for TLB maintenance
    // (SysOp128). Dumpbin knows neither.
    (
        0xD548_2000,
        None,
        "sysp #0, c2, c0, #0, x0, x1",
        Some(M::Register(turbonop_arm64::RegisterOperand::new(
            Register::X(1),
        ))),
    ),
    (
        0xD548_201E,
        None,
        "sysp #0, c2, c0, #0, x30, xzr",
        Some(M::Register(turbonop_arm64::RegisterOperand::new(
            Register::Xzr,
        ))),
    ),
    (0xD548_201F, None, "sysp #0, c2, c0, #0", None),
    (
        0xD54C_84E4,
        None,
        "tlbip ripas2le1os, x4, x5",
        Some(M::Register(turbonop_arm64::RegisterOperand::new(
            Register::X(5),
        ))),
    ),
    (0xD54C_84FF, None, "tlbip ripas2le1os", None),
    // MRRS's and MSRR's <Xt+1>.
    (0xD578_8004, None, "mrrs x4, x5, S3_0_c8_c0_0", None),
    // STSHH is a hint (LLVM 21 encoded it as D501963F, an LLVM bug since
    // fixed); dumpbin shows the hint.
    (
        0xD503_263F,
        Some("hint #0x31"),
        "stshh strm",
        Some(M::Name(names::STRM)),
    ),
];

#[test]
fn decoded_shown_and_encoded() {
    let mut failures = Vec::new();
    for &(word, _, llvm, last) in CASES {
        let Ok(i) = turbonop_arm64::decode(word) else {
            failures.push(format!("{word:08X}: doesn't decode"));
            continue;
        };
        let text = turbonop_arm64::format_llvm(&i, 0);
        if text.as_deref() != Some(llvm) {
            failures.push(format!("{word:08X}: LLVM's text {text:?}, not {llvm:?}"));
        }
        let m =
            turbonop_isa::Encode::machine_instruction(&Arm64, &(), &i, 0, &turbonop_isa::Numeric);
        if let Some(last) = last
            && m.operands().last() != Some(&last)
        {
            failures.push(format!(
                "{word:08X}: last operand {:?}",
                m.operands().last()
            ));
        }
        if let Err(e) = testing::exact(&Arm64, &(), &word.to_le_bytes(), 0) {
            failures.push(format!("{word:08X}: {e}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Dumpbin's text, where it knows the instruction (the golden test's
/// comparison: spacing aside).
#[test]
fn as_dumpbin_shows_them() {
    let mut failures = Vec::new();
    for &(word, dumpbin, _, _) in CASES {
        let Some(want) = dumpbin else { continue };
        let ours = turbonop_arm64::decode(word)
            .map(|i| turbonop_arm64::format(&i, 0))
            .unwrap_or_default();
        // (STSHH postdates dumpbin, which shows it as the hint it is.)
        if want.starts_with("hint") {
            continue;
        }
        if !ours.split_whitespace().eq(want.split_whitespace()) {
            failures.push(format!("{word:08X}: '{ours}', dumpbin '{want}'"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// D501963F (what LLVM 21 assembled `stshh strm` to) is no instruction.
#[test]
fn llvm_21_stshh_is_not_one() {
    assert!(turbonop_arm64::decode(0xD501_963F).is_err());
}
