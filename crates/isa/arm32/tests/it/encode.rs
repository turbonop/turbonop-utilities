//! The encoder: round trips over every 16-bit T32 instruction (inside an
//! IT block and out) and a sample of A32 and 32-bit T32 words; machine
//! instructions built by hand, encoded as LLVM's assembler encodes them;
//! narrow and wide forms; references, the Thumb bit, and fixups; errors.
//! (`examples/roundtrip_all.rs` checks every word.)

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use turbonop_arm32::{
    A32, Condition, Context, Encoding, Field, Layout, MachineInstruction, MachineOperand as M,
    Register, Shift, ShiftKind, T32, is_t32_wide, opcodes,
};
use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::{
    Encode, EncodeError, Isa, Label, Lengths, Numeric, Part, Reference, Referent, Unresolved,
};

/// Where instructions are decoded and encoded.
const PLACE: u64 = 0x40_1000;

/// The checks for one instruction's bytes: exact, canonical, moved (out
/// of range there is fine), fixups.
fn round_trip<I: Encode<MachineInstruction = MachineInstruction>>(
    isa: &I,
    cx: &I::Context,
    bytes: &[u8],
) -> Result<bool, Mismatch> {
    let Ok(i) = isa.decode(cx, bytes, PLACE) else {
        return Ok(false);
    };
    testing::exact(isa, cx, bytes, PLACE)?;
    let m = isa.machine_instruction(cx, &i, PLACE, &Numeric);
    let mut plain = m;
    plain.set_encoding(Encoding::default());
    testing::canonical(isa, cx, &plain, PLACE)?;
    match testing::moved(isa, cx, bytes, PLACE, PLACE + 0x10_0000) {
        Ok(()) | Err(Mismatch::Encode(EncodeError::OutOfRange { .. })) => {}
        // (A choice that doesn't hold there: a 32-bit form chosen where
        // the 16-bit one is out of reach, ADR's rotation.)
        Err(Mismatch::MachineInstruction { .. }) if m.encoding() != Encoding::default() => {}
        Err(e) => return Err(e),
    }
    testing::fixups(isa, cx, &m, PLACE)?;
    Ok(true)
}

#[test]
fn every_16_bit_instruction_round_trips() {
    let mut inside = Context::new();
    inside.insert(PLACE, Condition::Ne);
    inside.insert(PLACE + 0x10_0000, Condition::Ne);
    for cx in [Context::new(), inside] {
        let mut decoded = 0;
        for h in 0..=u16::MAX {
            if is_t32_wide(h) {
                continue;
            }
            match round_trip(&T32, &cx, &h.to_le_bytes()) {
                Ok(d) => decoded += u32::from(d),
                Err(e) => panic!("{h:04x}: {e}"),
            }
        }
        assert!(decoded > 58_000, "{decoded}");
    }
}

/// Every `stride`th word (T32: its first halfword in the top half), on
/// every core.
#[allow(clippy::cast_possible_truncation)]
fn sampled(stride: u64, thumb: bool) -> u64 {
    let decoded = AtomicU64::new(0);
    let failures = Mutex::new(Vec::new());
    let next = AtomicU64::new(0);
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let first = next.fetch_add(1 << 24, Ordering::Relaxed);
                    if first >= 1 << 32 {
                        break;
                    }
                    let mut w = first.div_ceil(stride) * stride;
                    while w < first + (1 << 24) {
                        let word = w as u32;
                        w += stride;
                        let r = if thumb {
                            if !is_t32_wide((word >> 16) as u16) {
                                continue;
                            }
                            let [a, b] = ((word >> 16) as u16).to_le_bytes();
                            let [c, d] = (word as u16).to_le_bytes();
                            round_trip(&T32, &Context::new(), &[a, b, c, d])
                        } else {
                            round_trip(&A32, &Context::new(), &word.to_le_bytes())
                        };
                        match r {
                            Ok(true) => {
                                decoded.fetch_add(1, Ordering::Relaxed);
                            }
                            Ok(false) => {}
                            Err(e) => {
                                let mut f = failures.lock().unwrap();
                                if f.len() < 20 {
                                    f.push(format!("{word:08x}: {e}"));
                                }
                            }
                        }
                    }
                }
            });
        }
    });
    let failures = failures.into_inner().unwrap();
    assert!(failures.is_empty(), "{failures:#?}");
    decoded.load(Ordering::Relaxed)
}

#[test]
fn sampled_a32_words_round_trip() {
    let decoded = sampled(4099, false);
    assert!(decoded > 750_000, "{decoded}");
}

#[test]
fn sampled_t32_words_round_trip() {
    let decoded = sampled(521, true);
    assert!(decoded > 350_000, "{decoded}");
}

fn r(n: u8) -> M {
    M::Register(Register::R(n))
}

fn m(opcode: turbonop_arm32::Opcode, operands: &[M]) -> MachineInstruction {
    MachineInstruction::new(opcode, operands).unwrap_or_else(|e| panic!("{opcode:?}: {e}"))
}

#[allow(clippy::cast_possible_wrap)]
fn image(address: u64) -> Reference {
    Reference::address(Referent::Image, address as i64)
}

fn thumb(i: &MachineInstruction, cx: &Context) -> Result<Vec<u8>, EncodeError> {
    let mut out = [0u8; 4];
    let e = T32.encode(cx, i, PLACE, &Numeric, &mut out, |_| {})?;
    Ok(T32::bytes(&e).to_vec())
}

fn arm(i: &MachineInstruction) -> Result<u32, EncodeError> {
    let mut out = [0u8; 4];
    A32.encode(&Context::new(), i, PLACE, &Numeric, &mut out, |_| {})?;
    Ok(u32::from_le_bytes(out))
}

/// Built by hand: encoded as LLVM's assembler (clang 21's) encodes the
/// same text, and decoded back to itself.
#[test]
fn built_by_hand() {
    let none = M::Shift(Shift::NONE);
    let outside = Context::new();
    let mut inside = Context::new();
    inside.insert(PLACE, Condition::Eq);
    let t32_cases: Vec<(MachineInstruction, &Context, &[u8])> = vec![
        // adds r0, r0, #1: the 16-bit ADD (T1).
        (
            m(opcodes::ADDS_I_T3, &[r(0), r(0), M::Immediate(1)]),
            &outside,
            &[0x40, 0x1C],
        ),
        // add r0, r1, r2: 32 bits outside an IT block (the 16-bit one sets
        // the flags there), 16 inside one.
        (
            m(opcodes::ADD_R_T3, &[r(0), r(1), r(2), none]),
            &outside,
            &[0x01, 0xEB, 0x02, 0x00],
        ),
        (
            m(opcodes::ADD_R_T3, &[r(0), r(1), r(2), none]),
            &inside,
            &[0x88, 0x18],
        ),
        (
            m(opcodes::ADDS_R_T3, &[r(0), r(1), r(2), none]),
            &outside,
            &[0x88, 0x18],
        ),
        // b #-8.
        (
            m(opcodes::B_T4, &[M::Address(image(PLACE - 4 + 1))]),
            &outside,
            &[0xFC, 0xE7],
        ),
        // ldr r0, [pc, #-8]; ldr r0, [pc, #8].
        (
            m(opcodes::LDR_L_T2, &[r(0), M::Address(image(PLACE - 4))]),
            &outside,
            &[0x5F, 0xF8, 0x08, 0x00],
        ),
        (
            m(opcodes::LDR_L_T2, &[r(0), M::Address(image(PLACE + 12))]),
            &outside,
            &[0x02, 0x48],
        ),
        // adr r0, #-8 (ADR.W, subtracting).
        (
            m(opcodes::ADR_T3, &[r(0), M::Address(image(PLACE - 4))]),
            &outside,
            &[0xAF, 0xF2, 0x08, 0x00],
        ),
        // mov.w r0, #0x10001.
        (
            m(opcodes::MOV_I_T2, &[r(0), M::Immediate(0x10001)]),
            &outside,
            &[0x4F, 0xF0, 0x01, 0x10],
        ),
    ];
    for (i, cx, want) in &t32_cases {
        assert_eq!(thumb(i, cx).as_deref(), Ok(*want), "{i:?}");
        testing::canonical(&T32, cx, i, PLACE).unwrap_or_else(|e| panic!("{i:?}: {e}"));
    }
    let al = M::Condition(Condition::Al);
    let a32_cases = [
        // b #-8.
        (
            m(opcodes::B_A1, &[al, M::Address(image(PLACE))]),
            0xEAFF_FFFE,
        ),
        // adr r0, #-8: the subtracting form, chosen.
        (
            m(opcodes::ADR_A1, &[al, r(0), M::Address(image(PLACE))]),
            0xE24F_0008,
        ),
        // ldc p14, c5, [pc, #-16].
        (
            m(opcodes::LDC_L_A1, &[al, M::Address(image(PLACE - 8))]),
            0xED1F_5E04,
        ),
        // add r0, r1, r2, lsl #3.
        (
            m(
                opcodes::ADD_R_A1,
                &[
                    al,
                    r(0),
                    r(1),
                    r(2),
                    M::Shift(Shift::new(ShiftKind::Lsl, 3)),
                ],
            ),
            0xE081_0182,
        ),
    ];
    for (i, want) in &a32_cases {
        assert_eq!(arm(i), Ok(*want), "{i:?}");
        testing::canonical(&A32, &Context::new(), i, PLACE)
            .unwrap_or_else(|e| panic!("{i:?}: {e}"));
    }
}

#[test]
fn narrow_and_wide() {
    let cx = Context::new();
    // Decoded wide where the narrow form would do: a choice, kept.
    let bytes = [0x00, 0xF0, 0x00, 0xB8]; // b.w #0
    let i = T32.decode(&cx, &bytes, PLACE).unwrap();
    let mut w = T32.machine_instruction(&cx, &i, PLACE, &Numeric);
    assert!(w.encoding().wide);
    assert_eq!(T32.lengths(&cx, &w), Lengths::exactly(4));
    assert_eq!(thumb(&w, &cx).unwrap(), bytes);
    // Canonical: 16 bits where its target is in reach.
    w.set_encoding(Encoding::default());
    assert_eq!(
        T32.lengths(&cx, &w),
        Lengths {
            shortest: 2,
            longest: 4
        }
    );
    assert_eq!(thumb(&w, &cx).unwrap(), [0x00, 0xE0]);
    // A wide-only instruction is 4 bytes.
    let mov = m(opcodes::MOV_I_T2, &[r(0), M::Immediate(0x10001)]);
    assert_eq!(T32.lengths(&cx, &mov), Lengths::exactly(4));
    // A 16-bit encoding with no 32-bit one: CBZ.
    let cbz = m(opcodes::CBZ_T1, &[r(0), M::Address(image(PLACE + 4 + 1))]);
    assert_eq!(T32.lengths(&cx, &cbz), Lengths::exactly(2));
}

#[test]
#[allow(clippy::cast_possible_wrap)]
fn references_and_fixups() {
    let cx = Context::new();
    // A branch to a label, unresolved: the 16-bit form's fixup.
    let b = m(opcodes::B_T4, &[M::Address(Reference::to(Label(3)))]);
    let mut out = [0u8; 4];
    let mut fixups = Vec::new();
    let e = T32
        .encode(&cx, &b, PLACE, &Unresolved, &mut out, |f| fixups.push(f))
        .unwrap();
    assert_eq!(T32::len(&e), 2);
    assert_eq!(fixups.len(), 1);
    assert_eq!(
        fixups[0].field,
        Field::Label {
            layout: Layout::T16Branch,
            thumb: true
        }
    );
    assert_eq!(fixups[0].operand, 0);
    // Patched with a Thumb address (its bit set): to there.
    T32.patch(&fixups[0], PLACE, (PLACE + 0x40 + 1) as i64, &mut out)
        .unwrap();
    assert_eq!(&out[..2], &[0x1E, 0xE0]);
    // An A32 branch to an odd (T32) address: misaligned.
    let bl = m(
        opcodes::BL_I_A1,
        &[M::Condition(Condition::Al), M::Address(image(PLACE + 9))],
    );
    assert_eq!(arm(&bl), Err(EncodeError::Misaligned { operand: 1 }));
    // MOVW of a symbol's low half: always a fixup (an image relocates it).
    let symbol = Reference::address(Referent::Image, 0x1234_5678);
    let movw = m(
        opcodes::MOV_I_A2,
        &[
            M::Condition(Condition::Al),
            r(0),
            M::Reference(symbol.part(Part::Bits {
                shift: 0,
                width: 16,
                adjusted: false,
                checked: false,
            })),
        ],
    );
    let mut fixups = Vec::new();
    A32.encode(&Context::new(), &movw, PLACE, &Numeric, &mut out, |f| {
        fixups.push(f);
    })
    .unwrap();
    assert_eq!(u32::from_le_bytes(out), 0xE305_0678);
    assert_eq!(
        fixups[0].field,
        Field::Move {
            high: false,
            thumb: false
        }
    );
    // Out of range: a literal 8 KiB away.
    let ldr = m(
        opcodes::LDR_L_T2,
        &[r(0), M::Address(image(PLACE + 0x2000))],
    );
    assert_eq!(
        thumb(&ldr, &cx),
        Err(EncodeError::OutOfRange { operand: 1 })
    );
    // Operands that aren't the opcode's.
    assert_eq!(
        MachineInstruction::new(opcodes::ADD_R_T3, &[r(0)]),
        Err(EncodeError::InvalidOperands)
    );
}

#[test]
fn padding() {
    let mut out = [0u8; 6];
    T32.padding(&Context::new(), &mut out).unwrap();
    assert_eq!(out, [0xAF, 0xF3, 0x00, 0x80, 0x00, 0xBF]);
    let mut out = [0u8; 4];
    A32.padding(&Context::new(), &mut out).unwrap();
    assert_eq!(u32::from_le_bytes(out), 0xE320_F000);
    assert!(A32.padding(&Context::new(), &mut [0u8; 2]).is_err());
}
