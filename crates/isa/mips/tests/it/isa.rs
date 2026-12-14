//! MIPS through `turbonop_isa`'s traits: control flow (delay slots among
//! it), attributes, registers, memory, and operands of known instructions
//! (big-endian words); and over a sweep of encodings, the traits' answers.

use turbonop_isa::{
    Access, Assignment, Assignments, Attributes, Base, BinaryOperator, ControlFlow, DecodeError,
    Delay, Destination, FlowKind, Isa, Memory, Operand, Operands, Registers, Target, Term, Value,
};
use turbonop_mips::{EncodedInstruction, Features, Mips, Register};

const AT: u64 = 0x1000;

fn mips(names: &[&str]) -> Mips {
    Mips {
        features: Features::of(names),
        big_endian: true,
    }
}

fn r2() -> Mips {
    mips(&["mips32", "mips32r2"])
}

fn insn(m: &Mips, w: u32) -> EncodedInstruction {
    m.decode(&(), &w.to_be_bytes(), AT)
        .unwrap_or_else(|e| panic!("{w:08x}: {e}"))
}

fn flow(w: u32) -> ControlFlow {
    let m = r2();
    m.flow(&(), &insn(&m, w), AT)
}

#[test]
fn decoding() {
    let m = r2();
    assert_eq!(
        m.decode(&(), &[0, 0, 0], AT),
        Err(DecodeError::Truncated { needed: 4 })
    );
    assert_eq!(m.decode(&(), &[0xff; 4], AT), Err(DecodeError::Undefined));
    let le = Mips {
        big_endian: false,
        ..r2()
    };
    let w = 0x27bd_ffe0u32;
    assert_eq!(
        Mips::bytes(&le.decode(&(), &w.to_le_bytes(), AT).unwrap()),
        &w.to_le_bytes()
    );
}

#[test]
fn control_flow() {
    let jump = |t| ControlFlow::new(FlowKind::Jump, t);
    let call = |t| ControlFlow::new(FlowKind::Call, t);
    let slot = |f: ControlFlow| f.delayed(Delay::Slot);
    assert_eq!(flow(0x03e0_0008), slot(ControlFlow::RETURN)); // jr $ra
    assert_eq!(flow(0x0060_0008), slot(jump(Target::Indirect))); // jr $3
    assert_eq!(flow(0x0320_f809), slot(call(Target::Indirect))); // jalr $25
    assert_eq!(
        flow(0x0c10_0040),
        slot(call(Target::Direct(0x0040_0100))) // jal 0x400100
    );
    // b (beq $zero, $zero): always; beq $4, $5: if.
    assert_eq!(flow(0x1000_0003), slot(jump(Target::Direct(0x1010))));
    assert_eq!(
        flow(0x1085_0005),
        slot(jump(Target::Direct(0x1018)).when(true))
    );
    // beql $4, $5: its delay slot only if it's taken.
    assert_eq!(
        flow(0x5085_0005),
        jump(Target::Direct(0x1018))
            .when(true)
            .delayed(Delay::SlotIfTaken)
    );
    assert_eq!(flow(0x0000_000c), ControlFlow::SYSTEM_CALL); // syscall
    assert_eq!(flow(0x0000_000d), ControlFlow::TRAP); // break
    assert_eq!(flow(0x0085_0034), ControlFlow::TRAP.when(true)); // teq $4, $5
    assert_eq!(flow(0x0000_0000), ControlFlow::NEXT); // nop
    // Release 6's beqc: no delay slot.
    let m = mips(&["mips32", "mips32r6"]);
    let f = m.flow(&(), &insn(&m, 0x2064_0000), AT);
    assert_eq!((f.kind, f.delay), (FlowKind::Jump, Delay::None));
}

fn has(w: u32, r: Register, access: Access) -> bool {
    let m = r2();
    m.register_accesses(&(), &insn(&m, w), AT)
        .any(|a| a.register == r && a.access == access)
}

#[test]
fn registers() {
    // addiu $sp, $sp, -32.
    assert!(has(0x27bd_ffe0, Register::Gpr(29), Access::READ_WRITE));
    // jal writes $ra.
    assert!(has(0x0c10_0040, Register::Gpr(31), Access::WRITE));
    // add.s $f0, $f1, $f2: FCSR.
    assert!(has(0x4602_0800, Register::Fcr(31), Access::READ_WRITE));
    assert!(has(0x4602_0800, Register::Fpr(0), Access::WRITE));
    // move $2, $zero: $zero isn't accessed.
    let m = r2();
    assert!(
        m.register_accesses(&(), &insn(&m, 0x0000_1025), AT)
            .all(|a| a.register != Register::Gpr(0))
    );
}

#[test]
fn memory_accesses() {
    let m = r2();
    let mem = |w| m.memory_accesses(&(), &insn(&m, w), AT).collect::<Vec<_>>();
    // lw $4, 8($sp).
    let lw = mem(0x8fa4_0008);
    assert_eq!(lw.len(), 1);
    assert_eq!(
        (lw[0].access, lw[0].base, lw[0].displacement, lw[0].size),
        (Access::READ, Base::Register(Register::Gpr(29)), 8, Some(4))
    );
    // sw $4, 8($zero): no base.
    let sw = mem(0xac04_0008);
    assert_eq!((sw[0].access, sw[0].base), (Access::WRITE, Base::None));
    // addu: none.
    assert!(mem(0x0085_1021).is_empty());
}

#[test]
fn attributes() {
    let m = r2();
    let a = |w| m.attributes(&insn(&m, w));
    assert!(a(0x0000_000f).contains(Attributes::BARRIER)); // sync
    assert!(a(0xc0a4_0000).contains(Attributes::ATOMIC)); // ll $4, 0($5)
    assert!(a(0x4002_6000).contains(Attributes::PRIVILEGED)); // mfc0
    assert!(a(0x4602_0800).contains(Attributes::FP_EXCEPTION)); // add.s
    assert!(a(0x0000_0000).contains(Attributes::NOP));
    assert!(!a(0x0085_1021).contains(Attributes::NOP)); // addu
}

#[test]
fn operands() {
    let m = r2();
    let jal: Vec<_> = m.operands(&(), &insn(&m, 0x0c10_0040), AT).collect();
    assert_eq!(jal, [Operand::Target(0x0040_0100)]);
    let lw: Vec<_> = m.operands(&(), &insn(&m, 0x8fa4_0008), AT).collect();
    assert_eq!(lw[0], Operand::Register(Register::Gpr(4), Access::WRITE));
    assert!(matches!(lw[1], Operand::Memory(a) if a.displacement == 8));
    assert_eq!(lw.len(), 2);
}

/// microMIPS through the traits: 16-bit instructions, and their flow.
#[test]
fn micromips() {
    let m = Mips {
        features: Features::from_elf(0x7000_0000 | 0x0200_0000, false),
        big_endian: true,
    };
    // jrc $ra (16 bits): returns, no delay slot.
    let i = m.decode(&(), &[0x45, 0xbf], AT).unwrap();
    assert_eq!(Mips::bytes(&i).len(), 2);
    assert_eq!(m.flow(&(), &i, AT), ControlFlow::RETURN);
}

/// A sweep of encodings (each 12 high bits with the rest varied), MIPS's
/// and microMIPS's: the traits answer, and what an access writes, the
/// write set has.
#[test]
fn a_sweep() {
    let configs = [
        mips(&["mips64", "mips64r2", "msa", "dsp", "dspr2", "cnmips"]),
        mips(&["mips64", "mips64r6", "msa", "crc", "ginv"]),
        Mips {
            features: Features::from_elf(0x7000_0000 | 0x0200_0000, false),
            big_endian: true,
        },
    ];
    let mut checked = 0;
    for m in &configs {
        for hi in 0u32..1 << 12 {
            for lo in [
                0u32, 0x1234, 0xF_FFFF, 0xA_AAAA, 0x5_5555, 0x0_0008, 0x0_f809,
            ] {
                let w = hi << 20 | lo;
                let Ok(i) = m.decode(&(), &w.to_be_bytes(), AT) else {
                    continue;
                };
                checked += 1;
                let (reads, writes) = m.register_sets(&(), &i, AT);
                // (The sets, built directly, are the accesses'.)
                let (mut from_reads, mut from_writes) = (reads, writes);
                from_reads = from_reads.difference(&reads);
                from_writes = from_writes.difference(&writes);
                for a in m.register_accesses(&(), &i, AT) {
                    if a.access.may_read() {
                        from_reads.insert(a.register);
                    }
                    if a.access.may_write() {
                        from_writes.insert(a.register);
                    }
                }
                assert_eq!((from_reads, from_writes), (reads, writes), "{i:?}");
                for a in m.register_accesses(&(), &i, AT) {
                    if a.access.may_write() {
                        assert!(writes.contains(a.register), "{w:08x}: {a:?}");
                    }
                }
                let _ = (m.flow(&(), &i, AT), m.attributes(&i));
                let _ = m.memory_accesses(&(), &i, AT).count();
                let _ = m.operands(&(), &i, AT).count();
                // (What it assigns a register, it writes.)
                for a in m.assignments(&(), &i, AT) {
                    if let Destination::Register(r) = a.destination {
                        assert!(writes.contains(r), "{w:08x}: {a:?}");
                    }
                }
            }
        }
    }
    assert!(checked > 10_000, "too few: {checked}");
}

/// Release 6's PC-relative instructions: `auipc`'s and `addiupc`'s
/// operands are addresses; `lwpc`'s and `ldpc`'s memory is at the PC (the
/// address resolved; `ldpc`'s from its doubleword).
#[test]
fn pc_relative() {
    let m = mips(&["mips64", "mips64r6"]);
    let address = |w: u32, at: u64| {
        m.operands(&(), &insn(&m, w), at)
            .find_map(|o| match o {
                Operand::Address(a) => Some(a),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{w:08x}: no address"))
    };
    // ($4; immediates 1.)
    assert_eq!(address(0xec9e_0001, AT), AT + 0x1_0000); // auipc $4, 1
    assert_eq!(address(0xec9f_0001, 0x1_1234), 0x2_0000); // aluipc $4, 1
    assert_eq!(address(0xec80_0001, AT), AT + 4); // addiupc $4, 4
    let memory = |w: u32, at: u64| m.memory_accesses(&(), &insn(&m, w), at).next().unwrap();
    let lwpc = memory(0xec88_0002, AT); // lwpc $4, 8
    assert_eq!(
        (lwpc.access, lwpc.base, lwpc.displacement, lwpc.size),
        (Access::READ, Base::Pc, 0x1008, Some(4))
    );
    let ldpc = memory(0xec98_0001, 0x1004); // ldpc $4, 8
    assert_eq!(
        (ldpc.base, ldpc.displacement, ldpc.size),
        (Base::Pc, 0x1008, Some(8))
    );
}

/// What instructions compute: arithmetic (in 32 bits, sign-extended),
/// upper parts, loads and stores, and the calls' links (past their delay
/// slots) and `jalr`'s target.
#[test]
fn assignments() {
    let m = r2();
    let of = |w: u32| m.assignments(&(), &insn(&m, w), AT).collect::<Vec<_>>();
    let g = Register::Gpr;
    let to = |reg, value| Assignment::new(Destination::Register(reg), value);
    // addiu $sp, $sp, -32.
    assert_eq!(
        of(0x27bd_ffe0),
        [to(
            g(29),
            Value::Binary(
                BinaryOperator::Add,
                Term::Register(g(29)),
                Term::Constant(-32)
            )
        )
        .sign_extended_from(32)]
    );
    // lui $4, 0x1234; ori $4, $4, 0x8000 (zero-extended).
    assert_eq!(
        of(0x3c04_1234),
        [to(g(4), Value::Term(Term::Constant(0x1234_0000))).sign_extended_from(32)]
    );
    assert_eq!(
        of(0x3484_8000),
        [to(
            g(4),
            Value::Binary(
                BinaryOperator::Or,
                Term::Register(g(4)),
                Term::Constant(0x8000)
            )
        )]
    );
    // jal: $ra past its delay slot; jalr $25: that, and its target.
    assert_eq!(
        of(0x0c10_0040),
        [to(g(31), Value::Term(Term::Address(AT + 8)))]
    );
    assert_eq!(
        of(0x0320_f809),
        [
            to(g(31), Value::Term(Term::Address(AT + 8))),
            Assignment::new(Destination::Pc, Value::Term(Term::Register(g(25))))
        ]
    );
    // lw $4, 8($sp): sign-extended from 32; sw $4, 8($zero).
    assert!(matches!(
        of(0x8fa4_0008)[..],
        [Assignment {
            destination: Destination::Register(Register::Gpr(4)),
            value: Value::Load(_),
            sign_extended_from: Some(32)
        }]
    ));
    assert!(matches!(
        of(0xac04_0008)[..],
        [Assignment { destination: Destination::Memory(a), value: Value::Term(Term::Register(Register::Gpr(4))), .. }]
            if a.base == Base::None
    ));
    // auipc $4, 1 (Release 6): an upper part; addiupc $4, 4: an address.
    let r6 = mips(&["mips32", "mips32r6"]);
    let of6 = |w: u32| r6.assignments(&(), &insn(&r6, w), AT).collect::<Vec<_>>();
    assert_eq!(
        of6(0xec9e_0001),
        [to(g(4), Value::Term(Term::UpperPart(AT + 0x1_0000)))]
    );
    assert_eq!(
        of6(0xec80_0001),
        [to(g(4), Value::Term(Term::Address(AT + 4)))]
    );
}
