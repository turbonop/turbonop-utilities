//! PowerPC through `turbonop_isa`'s traits: control flow, attributes,
//! registers, memory, and operands of known instructions (big-endian
//! words); and over a sweep of encodings, the traits' answers.

use turbonop_isa::{
    Access, Assignment, Assignments, Attributes, Base, ControlFlow, DecodeError, Destination,
    FlowKind, Index, Isa, Memory, Operand, Operands, Registers, Target, Term, Update, Value,
};
use turbonop_powerpc::{EncodedInstruction, Features, PowerPc, Register};

const AT: u64 = 0x1000;

fn ppc() -> PowerPc {
    PowerPc {
        features: Features::standard(true),
        big_endian: true,
    }
}

fn insn(w: u32) -> EncodedInstruction {
    ppc()
        .decode(&(), &w.to_be_bytes(), AT)
        .unwrap_or_else(|e| panic!("{w:08x}: {e}"))
}

fn flow(w: u32) -> ControlFlow {
    ppc().flow(&(), &insn(w), AT)
}

#[test]
fn decoding() {
    assert_eq!(
        ppc().decode(&(), &[0x60, 0, 0], AT),
        Err(DecodeError::Truncated { needed: 4 })
    );
    assert_eq!(ppc().decode(&(), &[0; 4], AT), Err(DecodeError::Undefined));
    // Little-endian words too.
    let le = PowerPc {
        big_endian: false,
        ..ppc()
    };
    assert_eq!(
        PowerPc::bytes(&le.decode(&(), &0x6000_0000u32.to_le_bytes(), AT).unwrap()),
        &0x6000_0000u32.to_le_bytes()
    );
}

#[test]
fn control_flow() {
    let jump = |t| ControlFlow::new(FlowKind::Jump, t);
    let call = |t| ControlFlow::new(FlowKind::Call, t);
    assert_eq!(flow(0x4E80_0020), ControlFlow::RETURN); // blr
    assert_eq!(flow(0x4800_0011), call(Target::Direct(AT + 16))); // bl +16
    assert_eq!(flow(0x4800_0010), jump(Target::Direct(AT + 16))); // b +16
    assert_eq!(flow(0x4E80_0420), jump(Target::Indirect)); // bctr
    assert_eq!(flow(0x4E80_0421), call(Target::Indirect)); // bctrl
    assert_eq!(flow(0x4182_0008), jump(Target::Direct(AT + 8)).when(true)); // beq +8
    assert_eq!(flow(0x4200_0008), jump(Target::Direct(AT + 8)).when(true)); // bdnz +8
    assert_eq!(flow(0x4D82_0020), ControlFlow::RETURN.when(true)); // beqlr
    assert_eq!(flow(0x4400_0002), ControlFlow::SYSTEM_CALL); // sc
    assert_eq!(flow(0x7FE0_0008), ControlFlow::TRAP); // trap
    assert_eq!(flow(0x7C81_1008), ControlFlow::TRAP.when(true)); // tw 4, r1, r2
    assert_eq!(flow(0x6000_0000), ControlFlow::NEXT); // nop
}

fn has(w: u32, r: Register, access: Access) -> bool {
    ppc()
        .register_accesses(&(), &insn(w), AT)
        .any(|a| a.register == r && a.access == access)
}

#[test]
fn registers() {
    // addic r3, r3, 1: writes CA.
    assert!(has(0x3063_0001, Register::Carry, Access::WRITE));
    assert!(has(0x3063_0001, Register::R(3), Access::READ_WRITE));
    // mflr r0 reads LR; bl writes it; bdnz reads and writes CTR.
    assert!(has(0x7C08_02A6, Register::Lr, Access::READ));
    assert!(has(0x4800_0011, Register::Lr, Access::WRITE));
    assert!(has(0x4200_0008, Register::Ctr, Access::READ_WRITE));
    // fadd f1, f2, f3: FPSCR.
    assert!(has(0xFC22_182A, Register::Fpscr, Access::READ_WRITE));
    assert!(has(0xFC22_182A, Register::Vs(1), Access::WRITE));
}

#[test]
fn memory_accesses() {
    let m = |w| ppc().memory_accesses(&(), &insn(w), AT).collect::<Vec<_>>();
    // lwz r3, 8(r1).
    let lwz = m(0x8061_0008);
    assert_eq!(lwz.len(), 1);
    assert_eq!(
        (lwz[0].access, lwz[0].base, lwz[0].displacement, lwz[0].size),
        (Access::READ, Base::Register(Register::R(1)), 8, Some(4))
    );
    // lwz r3, 8(0): no base.
    assert_eq!(m(0x8060_0008)[0].base, Base::None);
    // stwu r1, -16(r1): written back.
    let stwu = m(0x9421_FFF0);
    assert_eq!(
        (stwu[0].access, stwu[0].displacement, stwu[0].update),
        (Access::WRITE, -16, Update::Pre)
    );
    // lwarx r3, 0, r4: no base, r4 the index.
    let lwarx = m(0x7C60_2028);
    assert_eq!(lwarx[0].base, Base::None);
    assert_eq!(
        lwarx[0].index,
        Some(Index {
            register: Register::R(4),
            extend: turbonop_isa::Extend::None,
            shift: 0
        })
    );
}

#[test]
fn attributes() {
    let a = |w| ppc().attributes(&insn(w));
    assert!(a(0x7C60_2028).contains(Attributes::ATOMIC | Attributes::BARRIER)); // lwarx
    assert!(a(0x7C00_04AC).contains(Attributes::BARRIER)); // sync
    assert!(a(0xFC22_182A).contains(Attributes::FP_EXCEPTION)); // fadd
    assert!(a(0x6000_0000).contains(Attributes::NOP));
}

#[test]
fn operands() {
    let ops: Vec<_> = ppc().operands(&(), &insn(0x4800_0011), AT).collect();
    assert_eq!(ops, [Operand::Target(AT + 16)]);
    let lwz: Vec<_> = ppc().operands(&(), &insn(0x8061_0008), AT).collect();
    assert_eq!(lwz[0], Operand::Register(Register::R(3), Access::WRITE));
    assert!(matches!(lwz[1], Operand::Memory(m) if m.displacement == 8));
}

/// A sweep of encodings (each primary opcode with fields varied): the
/// traits answer, and what an access writes, the write set has.
#[test]
fn a_sweep() {
    let mut checked = 0;
    let p = ppc();
    for hi in 0u32..1 << 12 {
        for lo in [
            0u32, 0x1234, 0xF_FFFF, 0xA_AAAA, 0x5_5555, 0x0_0020, 0x0_0420,
        ] {
            let w = hi << 20 | lo;
            let Ok(i) = p.decode(&(), &w.to_be_bytes(), AT) else {
                continue;
            };
            checked += 1;
            let (reads, writes) = p.register_sets(&(), &i, AT);
            // (The sets, built directly, are the accesses'.)
            let (mut from_reads, mut from_writes) = (reads, writes);
            from_reads = from_reads.difference(&reads);
            from_writes = from_writes.difference(&writes);
            for a in p.register_accesses(&(), &i, AT) {
                if a.access.may_read() {
                    from_reads.insert(a.register);
                }
                if a.access.may_write() {
                    from_writes.insert(a.register);
                }
            }
            assert_eq!((from_reads, from_writes), (reads, writes), "{i:?}");
            for a in p.register_accesses(&(), &i, AT) {
                if a.access.may_write() {
                    assert!(writes.contains(a.register), "{w:08x}: {a:?}");
                }
            }
            let _ = (p.flow(&(), &i, AT), p.attributes(&i));
            let _ = p.memory_accesses(&(), &i, AT).count();
            let _ = p.operands(&(), &i, AT).count();
            // (What it assigns a register, it writes.)
            for a in p.assignments(&(), &i, AT) {
                if let Destination::Register(r) = a.destination {
                    assert!(writes.contains(r), "{w:08x}: {a:?}");
                }
            }
        }
    }
    assert!(checked > 5_000, "too few: {checked}");
}

/// The prefixed instructions' PC-relative forms: a load's memory at the
/// PC (the address resolved), `paddi`'s an address; their R = 0 forms
/// neither.
#[test]
fn pc_relative() {
    let p = ppc();
    let decode = |prefix: u32, suffix: u32| {
        let mut b = prefix.to_be_bytes().to_vec();
        b.extend(suffix.to_be_bytes());
        p.decode(&(), &b, AT).unwrap()
    };
    // pld 3, 8(0), 1.
    let pld = decode(0x0410_0000, 0xe460_0008);
    let m: Vec<_> = p.memory_accesses(&(), &pld, AT).collect();
    assert_eq!(
        (m[0].access, m[0].base, m[0].displacement, m[0].size),
        (Access::READ, Base::Pc, 0x1008, Some(8))
    );
    assert!(
        p.operands(&(), &pld, AT)
            .any(|o| matches!(o, Operand::Memory(m) if m.base == Base::Pc))
    );
    // pld 3, 8(4), 0: from r4.
    let pld0 = decode(0x0400_0000, 0xe464_0008);
    assert_eq!(
        p.memory_accesses(&(), &pld0, AT).next().map(|m| m.base),
        Some(Base::Register(Register::R(4)))
    );
    // paddi 3, 0, 16, 1.
    let paddi = decode(0x0610_0000, 0x3860_0010);
    assert!(
        p.operands(&(), &paddi, AT)
            .any(|o| o == Operand::Address(0x1010))
    );
}

/// What instructions compute: arithmetic (`li` as `addi` from RA's 0),
/// loads' and stores' values, the PC-relative instructions' addresses,
/// LR and CTR, and the calls' links and `bctrl`'s target.
#[test]
fn assignments() {
    let p = ppc();
    let of = |i: &EncodedInstruction| p.assignments(&(), i, AT).collect::<Vec<_>>();
    // lwz r3, 8(r1): zero-extended (no sign extension said).
    assert!(matches!(
        of(&insn(0x8061_0008))[..],
        [Assignment { destination: Destination::Register(Register::R(3)), value: Value::Load(m), sign_extended_from: None }]
            if m.size == Some(4)
    ));
    // lha r3, 8(r1): sign-extended from 16.
    assert!(matches!(
        of(&insn(0xa861_0008))[..],
        [Assignment {
            value: Value::Load(_),
            sign_extended_from: Some(16),
            ..
        }]
    ));
    // stw r3, 8(r1).
    assert!(matches!(
        of(&insn(0x9061_0008))[..],
        [Assignment {
            destination: Destination::Memory(_),
            value: Value::Term(Term::Register(Register::R(3))),
            ..
        }]
    ));
    // paddi 3, 0, 16, 1: an address.
    let mut b = 0x0610_0000u32.to_be_bytes().to_vec();
    b.extend(0x3860_0010u32.to_be_bytes());
    let paddi = p.decode(&(), &b, AT).unwrap();
    assert_eq!(
        of(&paddi),
        [Assignment::new(
            Destination::Register(Register::R(3)),
            Value::Term(Term::Address(0x1010))
        )]
    );
    let to = |r, v| Assignment::new(Destination::Register(r), v);
    // li r3, 5: 5; addi r3, r1, 8; lis r3, 0x1234.
    assert_eq!(
        of(&insn(0x3860_0005)),
        [to(Register::R(3), Value::Term(Term::Constant(5)))]
    );
    assert_eq!(
        of(&insn(0x3861_0008)),
        [to(
            Register::R(3),
            Value::Binary(
                turbonop_isa::BinaryOperator::Add,
                Term::Register(Register::R(1)),
                Term::Constant(8)
            )
        )]
    );
    assert_eq!(
        of(&insn(0x3c60_1234)),
        [to(Register::R(3), Value::Term(Term::Constant(0x1234_0000)))]
    );
    // mtlr r0; bl: LR; bctrl: LR, and CTR its target.
    assert_eq!(
        of(&insn(0x7c08_03a6)),
        [to(
            Register::Lr,
            Value::Term(Term::Register(Register::R(0)))
        )]
    );
    assert_eq!(
        of(&insn(0x4800_0011)),
        [to(Register::Lr, Value::Term(Term::Address(AT + 4)))]
    );
    assert_eq!(
        of(&insn(0x4e80_0421)),
        [
            to(Register::Lr, Value::Term(Term::Address(AT + 4))),
            Assignment::new(Destination::Pc, Value::Term(Term::Register(Register::Ctr)))
        ]
    );
}
