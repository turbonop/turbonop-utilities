use super::*;
use alloc::vec;
use turbonop_isa_code::{Arch, sweep};

/// x86-64: a loop, a forward branch, a jump back, a call, a return, and a
/// byte that isn't an instruction.
const X64: &[u8] = &[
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

#[test]
fn x64_instructions_and_blocks() {
    let (instructions, stopped) = sweep(Arch::X64, X64, 0x1000);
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
    let b = blocks(&instructions);
    type Shape = (usize, usize, Vec<(usize, Edge)>);
    let shape: Vec<Shape> = b
        .iter()
        .map(|b| (b.first, b.count, b.successors.clone()))
        .collect();
    assert_eq!(
        shape,
        [
            (0, 1, vec![(1, Edge::Next)]),
            (1, 3, vec![(1, Edge::Taken), (2, Edge::NotTaken)]),
            (4, 1, vec![(4, Edge::Taken), (3, Edge::NotTaken)]),
            (5, 1, vec![(1, Edge::Jump)]),
            (6, 2, vec![]),
        ]
    );
    assert_eq!(branch_targets(&instructions), [0x1002, 0x100d]);
}

fn words(ws: &[u32]) -> Vec<u8> {
    ws.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// An indirect jump ends a block, with nowhere known to go.
#[test]
fn indirect_jumps_end_blocks() {
    let code = words(&[
        0x5280_0000, // 1000: mov w0,#0
        0xD61F_0000, // 1004: br x0
        0xD65F_03C0, // 1008: ret
    ]);
    let (instructions, stopped) = sweep(Arch::Arm64, &code, 0x1000);
    assert_eq!(stopped, None);
    let b = blocks(&instructions);
    let successors: Vec<_> = b.iter().map(|b| b.successors.clone()).collect();
    assert_eq!(successors, [vec![], vec![]]);
    assert!(blocks(&[]).is_empty());
}

/// Code at the end of the address space, that a damaged header puts there:
/// its blocks end where the addresses do.
#[test]
fn past_the_last_address() {
    let code = [0x90; 8];
    let (instructions, _) = turbonop_isa_code::sweep_in(
        Arch::X64,
        turbonop_isa_code::Mode::default(),
        &code,
        u64::MAX - 3,
    );
    let b = blocks(&instructions);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].count, 4);
}
