//! The decoder on `turbonop_isa::Isa`: lengths, errors, control flow
//! (T32's conditions from IT blocks), attributes, and the context.

use turbonop_arm32::{A32, Condition, Context, T32};
use turbonop_isa::{Attributes, ControlFlow, DecodeError, FlowKind, Isa, Target};

fn a32(word: u32, at: u64) -> ControlFlow {
    let i = A32
        .decode(&Context::new(), &word.to_le_bytes(), at)
        .unwrap();
    A32.flow(&Context::new(), &i, at)
}

fn t32(cx: &Context, bytes: &[u8], at: u64) -> ControlFlow {
    let i = T32.decode(cx, bytes, at).unwrap();
    T32.flow(cx, &i, at)
}

#[test]
fn lengths_and_errors() {
    assert_eq!(
        A32.decode(&Context::new(), &[0, 0], 0),
        Err(DecodeError::Truncated { needed: 4 })
    );
    let cx = Context::new();
    assert_eq!(
        T32.decode(&cx, &[], 0),
        Err(DecodeError::Truncated { needed: 2 })
    );
    // push.w's first halfword alone.
    assert_eq!(
        T32.decode(&cx, &[0x2D, 0xE9], 0),
        Err(DecodeError::Truncated { needed: 4 })
    );
    let i = T32.decode(&cx, &[0x2D, 0xE9, 0xF0, 0x41], 0).unwrap();
    assert_eq!(T32::len(&i), 4);
    let i = T32.decode(&cx, &[0x70, 0x47, 0xFF, 0xFF], 0).unwrap();
    assert_eq!(T32::len(&i), 2);
    assert_eq!(T32::bytes(&i), [0x70, 0x47]);
    assert_eq!(
        A32.decode(&Context::new(), &0xFFFF_FFFFu32.to_le_bytes(), 0),
        Err(DecodeError::Undefined)
    );
}

#[test]
fn a32_flow() {
    // bl 0x2008 (at 0x2000).
    assert_eq!(
        a32(0xEB00_0000, 0x2000),
        ControlFlow::new(FlowKind::Call, Target::Direct(0x2008))
    );
    // beq: conditional.
    assert_eq!(
        a32(0x0A00_0000, 0x2000),
        ControlFlow::new(FlowKind::Jump, Target::Direct(0x2008)).when(true)
    );
    // bx lr; pop {r4, pc}; ldr pc, [sp], #4; mov pc, lr.
    for w in [0xE12F_FF1E, 0xE8BD_8010, 0xE49D_F004, 0xE1A0_F00E] {
        assert_eq!(a32(w, 0), ControlFlow::RETURN, "{w:#x}");
    }
    // bx r3: a jump, nowhere known.
    assert_eq!(
        a32(0xE12F_FF13, 0),
        ControlFlow::new(FlowKind::Jump, Target::Indirect)
    );
    // blx 0x2008 (to T32, H clear).
    assert_eq!(
        a32(0xFA00_0000, 0x2000),
        ControlFlow::new(FlowKind::Call, Target::Direct(0x2008))
    );
    // add r0, r0, r0; svc #0; udf.
    assert_eq!(a32(0xE080_0000, 0), ControlFlow::NEXT);
    assert_eq!(a32(0xEF00_0000, 0), ControlFlow::SYSTEM_CALL);
    assert_eq!(a32(0xE7F0_00F0, 0), ControlFlow::TRAP);
}

#[test]
fn t32_flow_and_it_blocks() {
    // 1000: cmp r0, #0; 1002: itt eq; 1004: moveq r0, #1; 1006: bxeq lr;
    // 1008: bx lr; 100a: b.n 0x1000; 100c: bl 0x1000.
    let code = [
        0x00, 0x28, 0x04, 0xBF, 0x01, 0x20, 0x70, 0x47, 0x70, 0x47, 0xF9, 0xE7, 0xFF, 0xF7, 0xF8,
        0xFF,
    ];
    let cx = T32.context(&code, 0x1000);
    assert_eq!(
        cx.conditions(),
        [(0x1004, Condition::Eq), (0x1006, Condition::Eq)]
    );
    assert!(cx.in_it_block(0x1004));
    assert!(!cx.in_it_block(0x1008));
    assert_eq!(t32(&cx, &code[6..], 0x1006), ControlFlow::RETURN.when(true));
    assert_eq!(t32(&cx, &code[8..], 0x1008), ControlFlow::RETURN);
    assert_eq!(
        t32(&cx, &code[10..], 0x100A),
        ControlFlow::new(FlowKind::Jump, Target::Direct(0x1000))
    );
    assert_eq!(
        t32(&cx, &code[12..], 0x100C),
        ControlFlow::new(FlowKind::Call, Target::Direct(0x1000))
    );
    // Out of the block's context: unconditional.
    assert_eq!(
        t32(&Context::new(), &code[6..], 0x1006),
        ControlFlow::RETURN
    );
    // Put in one by hand.
    let mut hand = Context::new();
    hand.insert(0x2001, Condition::Ne);
    assert_eq!(hand.it_condition(0x2000), Some(Condition::Ne));
}

#[test]
fn attributes() {
    let nop = A32
        .decode(&Context::new(), &0xE320_F000u32.to_le_bytes(), 0)
        .unwrap();
    assert!(A32.attributes(&nop).contains(Attributes::NOP));
    let cx = Context::new();
    let nop = T32.decode(&cx, &[0x00, 0xBF], 0).unwrap();
    assert!(T32.attributes(&nop).contains(Attributes::NOP));
    let add = A32
        .decode(&Context::new(), &0xE080_0000u32.to_le_bytes(), 0)
        .unwrap();
    assert!(A32.attributes(&add).is_empty());
}
