//! 32-bit ARM's code (encodings: LLVM's assembler's).

use super::*;

const AT: u64 = 0x1_0000;

/// What `code` (at `at`) refers to, its literals its own, a GOT entry at
/// 44000 holding 45000.
fn arm(code: &[u8], at: u64, bias: u64) -> Vec<(u64, u64, Via)> {
    let mut out = Vec::new();
    let memory = Memory {
        got: &|a| (a == 0x4_4000).then_some(0x4_5000),
        literal: &|_| None,
    };
    let mode = Mode::default();
    scan_with(Arch::Arm, mode, code, at, None, bias, &memory, &mut out);
    out.iter().map(|r| (r.from - AT, r.to, r.via)).collect()
}

const A32: [u32; 19] = [
    0xE59F_0034, // 00: ldr r0, [pc, #0x34]: 3c
    0xE08F_0000, // 04: add r0, pc, r0
    0xE59F_1030, // 08: ldr r1, [pc, #0x30]: 40
    0xE79F_1001, // 0c: ldr r1, [pc, r1]
    0xE59F_202C, // 10: ldr r2, [pc, #0x2c]: 44
    0xE59F_302C, // 14: ldr r3, [pc, #0x2c]: 48
    0xEBFF_FFF8, // 18: bl 00
    0xE303_0010, // 1c: movw r0, #0x3010
    0xE340_0004, // 20: movt r0, #4
    0xE354_0000, // 24: cmp r4, #0
    0x1303_5020, // 28: movwne r5, #0x3020
    0x1340_5004, // 2c: movtne r5, #4
    0xE12F_FF1E, // 30: bx lr
    0xE51F_F004, // 34: ldr pc, [pc, #-4]: 38
    0x0004_3030, // 38: (a veneer's target)
    0x0003_2FF4, // 3c: 43000 - (04 + 8)
    0x0003_3FEC, // 40: 44000 - (0c + 8)
    0x0004_3040, // 44: an absolute address
    0x000F_4240, // 48: a number
];

/// Literals: an offset from the PC, a GOT entry's, an absolute address;
/// constants of two halves; a veneer's.
#[test]
fn a32() {
    let code: Vec<u8> = A32.iter().flat_map(|w| w.to_le_bytes()).collect();
    let got = arm(&code, AT, 0);
    for want in [
        (0x04, 0x4_3000, Via::AddressOf),
        (0x18, AT, Via::Call),
        (0x34, 0x4_3030, Via::Jump),
    ] {
        assert!(got.contains(&want), "{want:x?}: {got:x?}");
    }
    let to: Vec<(u64, u64)> = got.iter().map(|r| (r.0, r.1)).collect();
    for want in [
        (0x0C, 0x4_5000),
        (0x10, 0x4_3040),
        (0x20, 0x4_3010),
        (0x2C, 0x4_3020),
    ] {
        assert!(to.contains(&want), "{want:x?}: {got:x?}");
    }
    // (The offsets themselves are no addresses, nor is a half.)
    for no in [0x3_2FF4, 0x3_3FEC, 0x3010, 0x3020] {
        assert!(!to.iter().any(|r| r.1 == no), "{no:x}: {got:x?}");
    }
    // (The data isn't code: nothing is from it.)
    assert!(!to.iter().any(|r| r.0 > 0x34), "{got:x?}");
}

/// The same of T32's, some in an IT block.
#[test]
fn t32() {
    let halves: [u16; 22] = [
        0x4807, // 00: ldr r0, [pc, #0x1c]: 20
        0x4478, // 02: add r0, pc
        0xF243, 0x0110, // 04: movw r1, #0x3010
        0xF2C0, 0x0104, // 08: movt r1, #4
        0x4A05, // 0c: ldr r2, [pc, #0x14]: 24
        0x2800, // 0e: cmp r0, #0
        0xBF1C, // 10: itt ne
        0xF8DF, 0x3014, // 12: ldrne r3, [pc, #0x14]: 28
        0x4798, // 16: blxne r3
        0xB108, // 18: cbz r0, 1e
        0xF7FF, 0xFFF1, // 1a: bl 00
        0x4770, // 1e: bx lr
        0x2FFA, 0x0003, // 20: 43000 - (02 + 4)
        0x3040, 0x0004, // 24
        0x3051, 0x0004, // 28: a T32 function's
    ];
    let code: Vec<u8> = halves.iter().flat_map(|h| h.to_le_bytes()).collect();
    let got = arm(&code, AT | 1, 0);
    for want in [
        (0x02, 0x4_3000, Via::AddressOf),
        (0x16, 0x4_3050, Via::Call),
        (0x1A, AT, Via::Call),
    ] {
        assert!(got.contains(&want), "{want:x?}: {got:x?}");
    }
    let to: Vec<(u64, u64)> = got.iter().map(|r| (r.0, r.1)).collect();
    assert!(to.contains(&(0x08, 0x4_3010)), "{got:x?}");
    assert!(to.contains(&(0x0C, 0x4_3040)), "{got:x?}");
    assert!(!to.iter().any(|r| r.0 > 0x1E), "{got:x?}");
    // An image's absolute addresses, moved to its nodes' space.
    let got = arm(&code, AT | 1, 0x4_0000);
    assert!(got.iter().any(|r| (r.0, r.1) == (0x08, 0x3010)), "{got:x?}");
    assert!(
        got.iter().any(|r| (r.0, r.1) == (0x02, 0x4_3000)),
        "{got:x?}"
    );
}

/// A pointer to a T32 function, its low bit set, is to the function.
#[test]
fn t32_functions() {
    let code = [
        0x40, 0xF2, 0x01, 0x10, // movw r0, #0x101
        0xC0, 0xF2, 0x01, 0x00, // movt r0, #1
        0x70, 0x47, // bx lr
    ];
    let mut b = Builder::new(vec![
        node(AT, AT + 0xA, true),
        node(AT + 0xF0, AT + 0x100, true),
        node(AT + 0x100, AT + 0x110, true),
    ]);
    b.code(0, Arch::Arm, &code);
    let refs = b.finish();
    let to: Vec<u32> = refs.references(0).iter().map(|r| r.0).collect();
    assert_eq!(to, [2]);
}
