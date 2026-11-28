//! LoongArch through `turbonop_isa`'s traits: control flow, attributes,
//! registers, memory, and operands of known instructions; and over a
//! sweep of encodings, the traits' answers.

use turbonop_isa::{
    Access, Assignment, Assignments, Attributes, Base, BinaryOperation, ControlFlow, DecodeError,
    Destination, FlowKind, Isa, Memory, MemoryAccess, Operand, Operands, Register as _, Registers,
    Target, Term, Value,
};
use turbonop_loongarch::{Features, Instruction, LoongArch, Register, opcodes};

const AT: u64 = 0x1000;

fn la64() -> LoongArch {
    LoongArch {
        features: Features::standard(true),
    }
}

fn insn(w: u32) -> Instruction {
    la64()
        .decode(&(), &w.to_le_bytes(), AT)
        .unwrap_or_else(|e| panic!("{w:08x}: {e}"))
}

fn flow(w: u32) -> ControlFlow {
    la64().flow(&(), &insn(w), AT)
}

#[test]
fn decoding() {
    assert_eq!(LoongArch::opcode(&insn(0x0340_0000)), opcodes::ANDI);
    assert_eq!(
        la64().decode(&(), &[0; 3], AT),
        Err(DecodeError::Truncated { needed: 4 })
    );
    assert_eq!(
        la64().decode(&(), &[0xFF; 4], AT),
        Err(DecodeError::Undefined)
    );
}

#[test]
fn control_flow() {
    let jump = |t| ControlFlow::new(FlowKind::Jump, t);
    assert_eq!(flow(0x4C00_0020), ControlFlow::RETURN); // ret
    assert_eq!(
        flow(0x5400_1000),
        ControlFlow::new(FlowKind::Call, Target::Direct(AT + 16))
    ); // bl +16
    assert_eq!(flow(0x5000_1000), jump(Target::Direct(AT + 16))); // b +16
    assert_eq!(flow(0x5800_0885), jump(Target::Direct(AT + 8)).when(true)); // beq
    assert_eq!(flow(0x002B_0000), ControlFlow::SYSTEM_CALL); // syscall 0
    assert_eq!(flow(0x002A_0000), ControlFlow::TRAP); // break 0
    assert_eq!(flow(0x0340_0000), ControlFlow::NEXT); // nop
}

#[test]
fn registers() {
    let acc = |w| -> Vec<_> {
        let mut v: Vec<_> = la64()
            .register_accesses(&(), &insn(w), AT)
            .map(|a| (a.register, a.access))
            .collect();
        v.sort_by_key(|a| format!("{a:?}"));
        v
    };
    // fadd.d $fa0, $fa1, $fa2: FCSR0's rounding read and flags written.
    assert_eq!(
        acc(0x0101_0820),
        [
            (Register::F(0), Access::WRITE),
            (Register::F(1), Access::READ),
            (Register::F(2), Access::READ),
            (Register::Fcsr(0), Access::READ_WRITE),
        ]
    );
    // nop (andi $zero, $zero, 0): no register.
    assert!(acc(0x0340_0000).is_empty());
    // $f0, $vr0, and $xr0 are one storage.
    assert_eq!(Register::F(0).storage(), Register::Xr(0).storage());
    let (_, writes) = la64().register_sets(&(), &insn(0x0101_0820), AT);
    assert!(writes.contains(Register::Xr(0)) && writes.contains(Register::Fcsr(0)));
}

#[test]
fn memory_accesses() {
    let m =
        |w| -> Vec<MemoryAccess<Register>> { la64().memory_accesses(&(), &insn(w), AT).collect() };
    // ld.w $a0, $sp, 8.
    assert_eq!(
        m(0x2880_2064),
        [MemoryAccess::new(
            Access::READ,
            Base::Register(Register::R(3)),
            8,
            Some(4)
        )]
    );
    // amadd.w $a0, $a1, $a2: at $a2, read and written.
    assert_eq!(
        m(0x3861_14C4),
        [MemoryAccess::new(
            Access::READ_WRITE,
            Base::Register(Register::R(6)),
            0,
            Some(4)
        )]
    );
    assert!(m(0x0340_0000).is_empty());
}

#[test]
fn attributes() {
    let a = |w| la64().attributes(&insn(w));
    assert!(a(0x3861_14C4).contains(Attributes::ATOMIC | Attributes::BARRIER));
    assert!(a(0x3872_0000).contains(Attributes::BARRIER)); // dbar 0
    assert!(a(0x0400_0004).contains(Attributes::PRIVILEGED)); // csrrd
    assert!(a(0x0101_0820).contains(Attributes::FP_EXCEPTION));
    assert!(a(0x0340_0000).contains(Attributes::NOP));
}

#[test]
fn operands() {
    let ops: Vec<_> = la64().operands(&(), &insn(0x5400_1000), AT).collect();
    assert_eq!(ops, [Operand::Target(AT + 16)]);
    let ld: Vec<_> = la64().operands(&(), &insn(0x2880_2064), AT).collect();
    assert!(matches!(ld[1], Operand::Memory(m) if m.displacement == 8));
}

/// A sweep of encodings (each major opcode with fields varied): the
/// traits answer, and what an access writes, the write set has.
#[test]
fn a_sweep() {
    let mut checked = 0;
    let l = la64();
    for hi in 0u32..1 << 10 {
        for lo in [0u32, 0x1234, 0x3_FFFF, 0x2_AAAA, 0x1_5555] {
            let w = hi << 22 | lo;
            let Ok(i) = l.decode(&(), &w.to_le_bytes(), AT) else {
                continue;
            };
            checked += 1;
            let (reads, writes) = l.register_sets(&(), &i, AT);
            // (The sets, built directly, are the accesses'.)
            let (mut from_reads, mut from_writes) = (reads, writes);
            from_reads = from_reads.difference(&reads);
            from_writes = from_writes.difference(&writes);
            for a in l.register_accesses(&(), &i, AT) {
                if a.access.may_read() {
                    from_reads.insert(a.register);
                }
                if a.access.may_write() {
                    from_writes.insert(a.register);
                }
            }
            assert_eq!((from_reads, from_writes), (reads, writes), "{i:?}");
            for a in l.register_accesses(&(), &i, AT) {
                if a.access.may_write() {
                    assert!(writes.contains(a.register), "{w:08x}: {a:?}");
                }
            }
            let _ = (l.flow(&(), &i, AT), l.attributes(&i));
            let _ = l.memory_accesses(&(), &i, AT).count();
            let _ = l.operands(&(), &i, AT).count();
            // (What it assigns a register, it writes.)
            for a in l.assignments(&(), &i, AT) {
                if let Destination::Register(r) = a.destination {
                    assert!(writes.contains(r), "{w:08x}: {a:?}");
                }
            }
        }
    }
    assert!(checked > 500, "too few: {checked}");
}

/// The PC-relative instructions' operands are addresses: `pcaddi`'s (by
/// words), `pcaddu12i`'s and `pcaddu18i`'s, and `pcalau12i`'s (from the
/// instruction's 4 KiB page).
#[test]
fn pc_relative() {
    let la = la64();
    let address = |w: u32, at: u64| {
        la.operands(&(), &insn(w), at)
            .find_map(|o| match o {
                Operand::Address(a) => Some(a),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{w:08x}: no address"))
    };
    // ($a0: r4; si20 1, then -1.)
    assert_eq!(address(0x1800_0024, AT), AT + 4); // pcaddi
    assert_eq!(address(0x1c00_0024, AT), AT + 0x1000); // pcaddu12i
    assert_eq!(address(0x1e00_0024, AT), AT + 0x4_0000); // pcaddu18i
    assert_eq!(address(0x1a00_0024, 0x1234), 0x2000); // pcalau12i
    assert_eq!(address(0x1bff_ffe4, 0x1234), 0); // pcalau12i, -1
}

/// What instructions compute: constants, upper parts, addresses, loads,
/// and the calls' links and `jirl`'s target.
#[test]
fn assignments() {
    let la = la64();
    let of = |w: u32, at: u64| la.assignments(&(), &insn(w), at).collect::<Vec<_>>();
    let r = Register::R;
    let to = |reg, value| Assignment::new(Destination::Register(reg), value);
    // addi.d $a0, $zero, 5: 5.
    assert_eq!(
        of(0x02c0_1404, AT),
        [to(r(4), Value::Term(Term::Constant(5)))]
    );
    // addi.d $a0, $a0, 5.
    assert_eq!(
        of(0x02c0_1484, AT),
        [to(
            r(4),
            Value::Binary(
                BinaryOperation::Add,
                Term::Register(r(4)),
                Term::Constant(5)
            )
        )]
    );
    // lu12i.w $a0, 1: its 32 bits, sign-extended.
    assert_eq!(
        of(0x1400_0024, AT),
        [to(r(4), Value::Term(Term::Constant(0x1000))).sign_extended_from(32)]
    );
    // pcalau12i $a0, 1: an address.
    assert_eq!(
        of(0x1a00_0024, 0x1234),
        [to(r(4), Value::Term(Term::UpperPart(0x2000)))]
    );
    // pcaddi $a0, 1: an address.
    assert_eq!(
        of(0x1800_0024, AT),
        [to(r(4), Value::Term(Term::Address(AT + 4)))]
    );
    // ld.d $a0, $sp, 8: 8 bytes.
    assert!(matches!(
        of(0x28c0_2064, AT)[..],
        [Assignment { destination: Destination::Register(Register::R(4)), value: Value::Load(m), sign_extended_from: None }]
            if m.displacement == 8 && m.size == Some(8)
    ));
    // jirl $ra, $t0, 0: its link and target; bl: its link.
    assert_eq!(
        of(0x4c00_0181, AT),
        [
            to(r(1), Value::Term(Term::Address(AT + 4))),
            Assignment::new(Destination::Pc, Value::Term(Term::Register(r(12))))
        ]
    );
    assert_eq!(
        of(0x5400_0400, AT),
        [to(r(1), Value::Term(Term::Address(AT + 4)))]
    );
}
