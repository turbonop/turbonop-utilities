//! Sweeps (moved from turbonop-flow, its expectations kept): each
//! architecture's instructions, their lengths, flow and targets, through
//! turbonop-isa-any.

use turbonop_isa_code::{Arch, Flow, Mode, decode, decode_in, decodes, sweep, sweep_in};

/// x86-64: a loop, a forward branch, a jump back, a call, a return, and a
/// byte that isn't an instruction.
#[test]
fn x64_instructions() {
    let code = [
        0x31, 0xC0, // 1000: xor eax,eax
        0xFF, 0xC0, // 1002: inc eax          <- loop
        0x83, 0xF8, 0x05, // 1004: cmp eax,5
        0x7C, 0xF9, // 1007: jl 1002
        0x74, 0x02, // 1009: je 100d
        0xEB, 0xF5, // 100b: jmp 1002
        0xE8, 0xEE, 0x0F, 0x00, 0x00, // 100d: call 2000
        0xC3, // 1012: ret
        0x06, // 1013: (not in 64-bit mode)
    ];
    let (instructions, stopped) = sweep(Arch::X64, &code, 0x1000);
    assert_eq!(stopped, Some(0x1013));
    let flows: Vec<Flow> = instructions.iter().map(|i| i.flow).collect();
    use Flow::*;
    assert_eq!(
        flows,
        [Next, Next, Next, Branch, Branch, Jump, Call, Return]
    );
    assert_eq!(instructions[3].target, Some(0x1002));
    assert_eq!(instructions[6].target, Some(0x2000));
    assert_eq!(instructions[6].end(), 0x1012);
}

#[test]
fn x86_is_32_bit() {
    // inc eax (40 in 32-bit mode; a REX prefix in 64-bit), ret.
    let (instructions, stopped) = sweep(Arch::X86, &[0x40, 0xC3], 0x400);
    assert_eq!(stopped, None);
    assert_eq!(instructions.len(), 2);
    assert_eq!(instructions[1].flow, Flow::Return);
}

fn words(ws: &[u32]) -> Vec<u8> {
    ws.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[test]
fn arm64_branches() {
    let code = words(&[
        0x5280_0000, // 1000: mov w0,#0
        0x1100_0400, // 1004: add w0,w0,#1     <- loop
        0x7100_141F, // 1008: cmp w0,#5
        0x54FF_FFCB, // 100c: b.lt 1004
        0x3400_0040, // 1010: cbz w0,1018
        0x3600_0040, // 1014: tbz w0,#0,101c
        0x9400_0400, // 1018: bl 2018
        0x1400_0001, // 101c: b 1020
        0xD61F_0000, // 1020: br x0
        0xD65F_03C0, // 1024: ret
    ]);
    let (instructions, stopped) = sweep(Arch::Arm64, &code, 0x1000);
    assert_eq!(stopped, None);
    let got: Vec<(Flow, Option<u64>)> = instructions.iter().map(|i| (i.flow, i.target)).collect();
    use Flow::*;
    assert_eq!(
        got,
        [
            (Next, None),
            (Next, None),
            (Next, None),
            (Branch, Some(0x1004)),
            (Branch, Some(0x1018)),
            (Branch, Some(0x101C)),
            (Call, Some(0x2018)),
            (Jump, Some(0x1020)),
            (Jump, None),
            (Return, None),
        ]
    );
}

/// The targets computed from the encodings agree with those the
/// formatter names, on every branch form, over a sample of words.
#[test]
fn arm64_targets_agree_with_the_formatter() {
    struct Record(core::cell::RefCell<Vec<u64>>);
    impl turbonop_isa::Names for Record {
        fn address(&self, a: u64, _: &mut dyn turbonop_isa::TokenSink) -> bool {
            self.0.borrow_mut().push(a);
            false
        }
    }
    let mut checked = 0;
    for top in [
        0x14u32, 0x17, 0x94, 0x97, 0x54, 0x34, 0x35, 0xB4, 0xB5, 0x36, 0x37, 0xB6, 0xB7,
    ] {
        for low in (0..1u32 << 24).step_by(4093) {
            let word = top << 24 | low;
            let pc = 0x4000_0000;
            let Ok(i) = turbonop_arm64::decode(word) else {
                continue;
            };
            let Some(instruction) = decode(Arch::Arm64, &word.to_le_bytes(), pc) else {
                continue;
            };
            let r = Record(core::cell::RefCell::new(Vec::new()));
            turbonop_arm64::format_with(&i, pc, &r);
            let named = r.0.into_inner().first().copied();
            if matches!(instruction.flow, Flow::Call | Flow::Jump | Flow::Branch) {
                assert_eq!(instruction.target, named, "{word:08x}");
                checked += 1;
            }
        }
    }
    assert!(checked > 10_000, "{checked}");
}

#[test]
fn nothing_to_decode() {
    assert_eq!(sweep(Arch::Arm64, &[1, 2], 0), (vec![], Some(0)));
    assert_eq!(
        sweep(Arch::Sparc64, &[0, 0, 0, 0], 0x10),
        (vec![], Some(0x10))
    );
    // (WebAssembly's and MSIL's code decodes too, now: see wasm_and_msil.)
    assert!(!decodes(Arch::Sparc64));
    assert!(decodes(Arch::X86));
}

/// LoongArch's control flow: calls, returns, jumps, branches (to their
/// targets), traps.
#[test]
fn loongarch_flow() {
    let at = 0x1000;
    let instruction = |w: u32| decode(Arch::LoongArch64, &w.to_le_bytes(), at).unwrap();
    let cases: [(u32, Flow, Option<u64>); 9] = [
        (0x5400_0400, Flow::Call, Some(0x1004)),   // bl 4
        (0x53ff_ffff, Flow::Jump, Some(0xffc)),    // b -4
        (0x4c00_0020, Flow::Return, None),         // ret
        (0x4c00_0280, Flow::Jump, None),           // jr $t8
        (0x4c00_0281, Flow::Call, None),           // jirl $ra, $t8, 0
        (0x5800_1085, Flow::Branch, Some(0x1010)), // beq $a0, $a1, 16
        (0x4800_0400, Flow::Branch, Some(0x1004)), // bceqz $fcc0, 4
        (0x002a_0000, Flow::Stop, None),           // break 0
        (0x0010_8c85, Flow::Next, None),           // add.d $a1, $a0, $sp
    ];
    for (w, flow, target) in cases {
        let i = instruction(w);
        assert_eq!((i.flow, i.target, i.len), (flow, target, 4), "{w:08x}");
    }
    assert!(decodes(Arch::LoongArch32));
    // (LA64's own: not LA32's.)
    assert!(decode(Arch::LoongArch32, &0x0010_8c85u32.to_le_bytes(), at).is_none());
}

/// PowerPC's control flow, big- and little-endian: calls, returns, jumps,
/// conditional and unconditional `bc`, branches on the count register,
/// traps; a prefixed instruction's 8 bytes.
#[test]
fn powerpc_flow() {
    let at = 0x1000;
    let cases: [(u32, Flow, Option<u64>); 11] = [
        (0x4800_0011, Flow::Call, Some(0x1010)),   // bl .+16
        (0x4bff_fff8, Flow::Jump, Some(0xff8)),    // b .-8
        (0x4800_0102, Flow::Jump, Some(0x100)),    // ba 0x100
        (0x4e80_0020, Flow::Return, None),         // blr
        (0x4e80_0420, Flow::Jump, None),           // bctr
        (0x4e80_0421, Flow::Call, None),           // bctrl
        (0x4182_0008, Flow::Branch, Some(0x1008)), // beq .+8 (bt 2)
        (0x4280_0008, Flow::Jump, Some(0x1008)),   // bc 20, 0, .+8
        (0x4200_0008, Flow::Branch, Some(0x1008)), // bdnz .+8
        (0x7fe0_0008, Flow::Stop, None),           // trap
        (0x3863_0001, Flow::Next, None),           // addi 3, 3, 1
    ];
    for (w, flow, target) in cases {
        for big in [true, false] {
            let bytes = if big {
                w.to_be_bytes()
            } else {
                w.to_le_bytes()
            };
            let i = decode_in(Arch::PowerPc64, Mode::endian(big), &bytes, at).unwrap();
            assert_eq!(
                (i.flow, i.target, i.len),
                (flow, target, 4),
                "{w:08x} {big}"
            );
        }
    }
    // pld 3, 8(4), 0: 8 bytes, the prefix first.
    let mut pld = 0x0400_0000u32.to_be_bytes().to_vec();
    pld.extend(0xe464_0008u32.to_be_bytes());
    let i = decode_in(Arch::PowerPc64, Mode::endian(true), &pld, at).unwrap();
    assert_eq!((i.len, i.flow), (8, Flow::Next));
    assert!(decodes(Arch::PowerPc));
}

/// MIPS's control flow, big- and little-endian (each instruction's own);
/// and a sweep's, a delayed branch's flow at its delay slot.
#[test]
fn mips_flow() {
    let at = 0x1000;
    let cases: [(u32, Flow, Option<u64>); 8] = [
        (0x1085_0005, Flow::Branch, Some(0x1018)), // beq $4, $5, .+0x18
        (0x1000_0003, Flow::Jump, Some(0x1010)),   // b .+0x10
        (0x0c10_0040, Flow::Call, Some(0x40_0100)), // jal 0x400100
        (0x03e0_0008, Flow::Return, None),         // jr $ra
        (0x0320_f809, Flow::Call, None),           // jalr $25
        (0x0411_fff7, Flow::Call, Some(0xfe0)),    // bal .-0x20
        (0x0000_000d, Flow::Stop, None),           // break
        (0x27bd_ffe0, Flow::Next, None),           // addiu $sp, $sp, -0x20
    ];
    for (w, flow, target) in cases {
        for big in [true, false] {
            let bytes = if big {
                w.to_be_bytes()
            } else {
                w.to_le_bytes()
            };
            let i = decode_in(Arch::Mips, Mode::endian(big), &bytes, at).unwrap();
            assert_eq!(
                (i.flow, i.target, i.len),
                (flow, target, 4),
                "{w:08x} {big}"
            );
        }
    }
    // jr $ra; addiu $sp, $sp, 0x20 (its delay slot): the block ends at the
    // slot.
    let code: Vec<u8> = [0x03e0_0008u32, 0x27bd_0020]
        .iter()
        .flat_map(|w| w.to_be_bytes())
        .collect();
    let (instructions, stop) = sweep_in(Arch::Mips, Mode::endian(true), &code, at);
    assert_eq!(stop, None);
    assert_eq!(
        instructions.iter().map(|i| i.flow).collect::<Vec<_>>(),
        [Flow::Next, Flow::Return]
    );
    assert!(decodes(Arch::Mips64));
}

/// 32-bit ARM: T32 where the address is odd (as ELF symbols say), else
/// A32; a sweep follows IT blocks, one instruction alone doesn't.
#[test]
fn arm32_flow() {
    let thumb = [
        0x02, 0xE0, // 1000: b.n 0x1008
        0x08, 0xB1, // 1002: cbz r0, 0x1008
        0x01, 0x49, // 1004: ldr r1, [pc, #4]
        0x00, 0xBF, // 1006: nop
        0xFF, 0xF7, 0xFA, 0xFF, // 1008: bl 0x1000
        0x70, 0x47, // 100c: bx lr
    ];
    let (instructions, stop) = sweep(Arch::Arm, &thumb, 0x1001);
    assert_eq!(stop, None);
    let got: Vec<(u64, u8, Flow, Option<u64>)> = instructions
        .iter()
        .map(|i| (i.address, i.len, i.flow, i.target))
        .collect();
    assert_eq!(
        got,
        [
            (0x1000, 2, Flow::Jump, Some(0x1008)),
            (0x1002, 2, Flow::Branch, Some(0x1008)),
            (0x1004, 2, Flow::Next, None),
            (0x1006, 2, Flow::Next, None),
            (0x1008, 4, Flow::Call, Some(0x1000)),
            (0x100c, 2, Flow::Return, None),
        ]
    );
    // it eq; bxeq lr: in a sweep, a conditional return (a branch); alone,
    // a return.
    let it = [0x08, 0xBF, 0x70, 0x47];
    let (instructions, _) = sweep(Arch::Arm, &it, 0x2001);
    assert_eq!(instructions[1].flow, Flow::Branch);
    let alone = decode(Arch::Arm, &it[2..], 0x2003).unwrap();
    assert_eq!((alone.address, alone.flow), (0x2002, Flow::Return));
    // A32: bl 0x2008; ldr r0, [pc, #0]; bx lr; and the literal, no code.
    let arm = [
        0x00, 0x00, 0x00, 0xEB, 0x00, 0x00, 0x9F, 0xE5, 0x1E, 0xFF, 0x2F, 0xE1, 0x00, 0x00, 0x00,
        0xEA,
    ];
    let (instructions, stop) = sweep(Arch::Arm, &arm, 0x2000);
    assert_eq!(stop, None);
    let got: Vec<(Flow, Option<u64>)> = instructions.iter().map(|i| (i.flow, i.target)).collect();
    assert_eq!(
        got,
        [
            (Flow::Call, Some(0x2008)),
            (Flow::Next, None),
            (Flow::Return, None)
        ]
    );
    assert!(decodes(Arch::Arm));
}

/// WebAssembly's and MSIL's code: a function's (or method's) body, its
/// branches to addresses as its context says.
#[test]
fn wasm_and_msil() {
    // block; br 0; end; end.
    let wasm = [0x02, 0x40, 0x0C, 0x00, 0x0B, 0x0B];
    let (instructions, stop) = sweep(Arch::Wasm32, &wasm, 0x100);
    assert_eq!(stop, None);
    let got: Vec<(u64, Flow, Option<u64>)> = instructions
        .iter()
        .map(|i| (i.address, i.flow, i.target))
        .collect();
    assert_eq!(
        got,
        [
            (0x100, Flow::Next, None),
            (0x102, Flow::Jump, Some(0x104)),
            (0x104, Flow::Next, None),
            (0x105, Flow::Return, None),
        ]
    );
    assert!(decodes(Arch::Wasm64));
    // br.s +1; nop; ret.
    let msil = [0x2B, 0x01, 0x00, 0x2A];
    let (instructions, stop) = sweep(Arch::Msil, &msil, 0x2050);
    assert_eq!(stop, None);
    let got: Vec<(Flow, Option<u64>)> = instructions.iter().map(|i| (i.flow, i.target)).collect();
    assert_eq!(
        got,
        [
            (Flow::Jump, Some(0x2053)),
            (Flow::Next, None),
            (Flow::Return, None)
        ]
    );
    assert!(decodes(Arch::Msil));
}
