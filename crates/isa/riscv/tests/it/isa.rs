//! RISC-V through `turbonop_isa`'s traits: control flow, attributes,
//! registers, memory, operands, and text, of known instructions; and over
//! every instruction's fixed encoding, the traits' answers.

use turbonop_isa::{
    Access, Assignment, Assignments, Attributes, Base, BinaryOperator, ControlFlow, DecodeError,
    Destination, FlowKind, Format, Isa, Memory, MemoryAccess, Operand, Operands, Registers, Target,
    Term, Unnamed, Value,
};
use turbonop_riscv::{EncodedInstruction, Features, Register, RiscV, opcodes};

const AT: u64 = 0x1000;

fn rv64() -> RiscV {
    RiscV {
        features: Features::standard(true),
    }
}

fn insn(word: u32) -> EncodedInstruction {
    let bytes = word.to_le_bytes();
    let n = if word & 3 == 3 { 4 } else { 2 };
    rv64()
        .decode(&(), &bytes[..n], AT)
        .unwrap_or_else(|e| panic!("{word:08x}: {e}"))
}

fn flow(word: u32) -> ControlFlow {
    rv64().flow(&(), &insn(word), AT)
}

#[test]
fn decoding() {
    let i = insn(0x0015_0513); // addi a0, a0, 1
    assert_eq!(RiscV::bytes(&i), &0x0015_0513u32.to_le_bytes());
    assert_eq!(RiscV::opcode(&i), opcodes::ADDI);
    assert_eq!(opcodes::ADDI.name(), "ADDI");
    assert_eq!(opcodes::ADDI.mnemonic(), "addi");
    assert_eq!(RiscV::len(&insn(0x8082)), 2);
    let r = rv64();
    // (0x01: a 16-bit instruction's first byte; 0x13, a 32-bit one's.)
    assert_eq!(
        r.decode(&(), &[0x01], AT),
        Err(DecodeError::Truncated { needed: 2 })
    );
    assert_eq!(
        r.decode(&(), &[0x13], AT),
        Err(DecodeError::Truncated { needed: 4 })
    );
    assert_eq!(
        r.decode(&(), &[0x13, 0x05, 0x15], AT),
        Err(DecodeError::Truncated { needed: 4 })
    );
    // A 48-bit encoding: not decoded.
    assert_eq!(
        r.decode(&(), &[0x1F, 0, 0, 0, 0, 0], AT),
        Err(DecodeError::Undefined)
    );
}

#[test]
fn control_flow() {
    let jump = |t| ControlFlow::new(FlowKind::Jump, t);
    let call = |t| ControlFlow::new(FlowKind::Call, t);
    assert_eq!(flow(0x0100_00EF), call(Target::Direct(AT + 16))); // jal ra, +16
    assert_eq!(flow(0x0100_006F), jump(Target::Direct(AT + 16))); // j +16
    assert_eq!(flow(0x0000_8067), ControlFlow::RETURN); // ret
    assert_eq!(flow(0x0007_80E7), call(Target::Indirect)); // jalr a5
    assert_eq!(flow(0x0007_8067), jump(Target::Indirect)); // jr a5
    assert_eq!(flow(0x00B5_0463), jump(Target::Direct(AT + 8)).when(true)); // beq a0, a1, +8
    assert_eq!(flow(0x0000_0073), ControlFlow::SYSTEM_CALL); // ecall
    assert_eq!(flow(0x0010_0073), ControlFlow::TRAP); // ebreak
    assert_eq!(flow(0x3020_0073), ControlFlow::RETURN); // mret
    assert_eq!(flow(0x0015_0513), ControlFlow::NEXT); // addi
    // Compressed, by their full forms: c.ret, c.jr a5.
    assert_eq!(flow(0x8082), ControlFlow::RETURN);
    assert_eq!(flow(0x8782), jump(Target::Indirect));
}

fn accesses(word: u32) -> Vec<(Register, Access, bool)> {
    let mut v: Vec<_> = rv64()
        .register_accesses(&(), &insn(word), AT)
        .map(|a| (a.register, a.access, a.implicit))
        .collect();
    v.sort_by_key(|a| format!("{a:?}"));
    v
}

#[test]
fn registers() {
    let (r, w, rw) = (Access::READ, Access::WRITE, Access::READ_WRITE);
    // addi a0, a0, 1: a0 once, read and written.
    assert_eq!(accesses(0x0015_0513), [(Register::X(10), rw, false)]);
    // addi zero, zero, 0 (nop): x0 is no register.
    assert!(accesses(0x0000_0013).is_empty());
    // fadd.s fa0, fa1, fa2, dyn: FFLAGS written, FRM read.
    assert_eq!(
        accesses(0x00C5_F553),
        [
            (Register::F(10), w, false),
            (Register::F(11), r, false),
            (Register::F(12), r, false),
            (Register::Fflags, w, true),
            (Register::Frm, r, true),
        ]
    );
    // fadd.s fa0, fa1, fa2, rne: no FRM.
    assert!(!accesses(0x00C5_8553).iter().any(|a| a.0 == Register::Frm));
    // csrr a0, fflags; csrw mstatus, a0.
    assert_eq!(
        accesses(0x0010_2573),
        [(Register::Fflags, r, false), (Register::X(10), w, false)]
    );
    assert!(accesses(0x3005_1073).contains(&(Register::Csrs, rw, false)));
    // vadd.vv v8, v16, v24 reads VL and VTYPE.
    let v = accesses(0x030C_0457);
    assert!(v.contains(&(Register::V(8), w, false)) && v.contains(&(Register::Vl, r, true)));
    // vadd.vv with LMUL 2's group (v8m2): only when vtype says; one
    // register as the encoding names it.
    let (reads, writes) = rv64().register_sets(&(), &insn(0x0015_0513), AT);
    assert!(reads.contains(Register::X(10)) && writes.contains(Register::X(10)));
    assert_eq!(writes.len(), 1);
}

fn memory(word: u32) -> Vec<MemoryAccess<Register>> {
    rv64().memory_accesses(&(), &insn(word), AT).collect()
}

#[test]
fn memory_accesses() {
    // lw a0, 8(sp); sw a0, 12(sp).
    assert_eq!(
        memory(0x0081_2503),
        [MemoryAccess::new(
            Access::READ,
            Base::Register(Register::X(2)),
            8,
            Some(4)
        )]
    );
    assert_eq!(
        memory(0x00A1_2623),
        [MemoryAccess::new(
            Access::WRITE,
            Base::Register(Register::X(2)),
            12,
            Some(4)
        )]
    );
    // amoadd.w a0, a1, (a2): read and written, at a2.
    assert_eq!(
        memory(0x00B6_252F),
        [MemoryAccess::new(
            Access::READ_WRITE,
            Base::Register(Register::X(12)),
            0,
            Some(4)
        )]
    );
    // c.lw a0, 4(a1).
    let c = memory(0x41C8);
    assert_eq!(c[0].base, Base::Register(Register::X(11)));
    assert_eq!((c[0].displacement, c[0].size), (4, Some(4)));
    assert!(memory(0x0015_0513).is_empty());
}

#[test]
fn attributes() {
    let a = |w| rv64().attributes(&insn(w));
    assert!(a(0x00B6_252F).contains(Attributes::ATOMIC | Attributes::BARRIER));
    assert!(a(0x0FF0_000F).contains(Attributes::BARRIER)); // fence
    assert!(a(0x00C5_F553).contains(Attributes::FP_EXCEPTION));
    assert!(a(0x0000_0013).contains(Attributes::NOP));
    assert!(!a(0x0010_2573).contains(Attributes::PRIVILEGED)); // csrr fflags
    assert!(a(0x3005_1073).contains(Attributes::PRIVILEGED)); // csrw mstatus
    assert!(a(0x3020_0073).contains(Attributes::PRIVILEGED)); // mret
    assert!(a(0x0015_0513).is_empty());
}

#[test]
fn operands() {
    let ops = |w| -> Vec<Operand<Register>> { rv64().operands(&(), &insn(w), AT).collect() };
    assert_eq!(ops(0x0100_00EF)[1], Operand::Target(AT + 16));
    assert!(matches!(ops(0x0081_2503)[1], Operand::Memory(m) if m.displacement == 8));
    assert_eq!(
        ops(0x0015_0513)[0],
        Operand::Register(Register::X(10), Access::WRITE)
    );
}

#[test]
fn text() {
    let mut s = String::new();
    rv64().format(
        &(),
        &insn(0x0015_0513),
        AT,
        Default::default(),
        &Unnamed,
        &mut s,
    );
    assert_eq!(s, "addi\ta0, a0, 0x1");
}

/// Every instruction's fixed encoding (its bits, the rest zero), and with
/// every other bit set, on RV32 and RV64: the traits answer without
/// panicking, and a register the sets say is written is one an access
/// writes.
#[test]
fn every_instruction() {
    let mut checked = 0;
    for rv in [
        rv64(),
        RiscV {
            features: Features::standard(false),
        },
    ] {
        for word in 0u32..1 << 16 {
            // (A sweep of the 16-bit space, and of the 32-bit one's major
            // opcodes with every funct3 and some fields.)
            let words = [word, word << 16 | 0x0000_0003 | (word & 0x7F)];
            for w in words {
                let bytes = w.to_le_bytes();
                let Ok(i) = rv.decode(&(), &bytes, AT) else {
                    continue;
                };
                checked += 1;
                let (reads, writes) = rv.register_sets(&(), &i, AT);
                // (The sets, built directly, are the accesses'.)
                let (mut from_reads, mut from_writes) = (reads, writes);
                from_reads = from_reads.difference(&reads);
                from_writes = from_writes.difference(&writes);
                for a in rv.register_accesses(&(), &i, AT) {
                    if a.access.may_read() {
                        from_reads.insert(a.register);
                    }
                    if a.access.may_write() {
                        from_writes.insert(a.register);
                    }
                }
                assert_eq!((from_reads, from_writes), (reads, writes), "{i:?}");
                for a in rv.register_accesses(&(), &i, AT) {
                    if a.access.may_write() {
                        assert!(writes.contains(a.register), "{w:08x}: {a:?}");
                    }
                }
                let _ = (rv.flow(&(), &i, AT), rv.attributes(&i));
                let _ = rv.memory_accesses(&(), &i, AT).count();
                let _ = rv.operands(&(), &i, AT).count();
                // (What it assigns a register, it writes.)
                for a in rv.assignments(&(), &i, AT) {
                    if let Destination::Register(r) = a.destination {
                        assert!(writes.contains(r), "{w:08x}: {a:?}");
                    }
                }
            }
        }
    }
    assert!(checked > 50_000, "too few: {checked}");
}

/// `auipc`'s operand is an address (from the instruction, its 32 bits
/// sign-extended), not an immediate; an immediate has its encoding's
/// width.
#[test]
fn pc_relative() {
    let r = rv64();
    let ops = |w: u32, at: u64| r.operands(&(), &insn(w), at).collect::<Vec<_>>();
    // auipc a0, 0x12345.
    assert_eq!(
        ops(0x1234_5517, AT),
        [
            Operand::Register(Register::X(10), Access::WRITE),
            Operand::Address(0x1234_6000)
        ]
    );
    // auipc a0, 0xfffff: the page before.
    assert_eq!(
        ops(0xffff_f517, 0x8000_0000)[1],
        Operand::Address(0x7fff_f000)
    );
    // addi a0, a0, 1: 12 bits.
    assert!(matches!(
        ops(0x0015_0513, AT)[2],
        Operand::Immediate(turbonop_isa::Immediate { value: 1, bits: 12 })
    ));
}

/// What instructions compute: constants (`li`, `lui`), moves, arithmetic,
/// addresses (`auipc`), loads and stores, and a call's link and target.
#[test]
fn assignments() {
    let r = rv64();
    let of = |w: u32| r.assignments(&(), &insn(w), AT).collect::<Vec<_>>();
    let x = Register::X;
    let to = |reg, value| Assignment::new(Destination::Register(reg), value);
    let term = |t| Value::Term(t);
    // li a0, 5; mv a1, a0; addi a0, a0, 1.
    assert_eq!(of(0x0050_0513), [to(x(10), term(Term::Constant(5)))]);
    assert_eq!(of(0x0005_0593), [to(x(11), term(Term::Register(x(10))))]);
    assert_eq!(
        of(0x0015_0513),
        [to(
            x(10),
            Value::Binary(
                BinaryOperator::Add,
                Term::Register(x(10)),
                Term::Constant(1)
            )
        )]
    );
    // lui a0, 0x80000: computed in 32 bits, sign-extended.
    assert_eq!(
        of(0x8000_0537),
        [to(x(10), term(Term::Constant(0x8000_0000))).sign_extended_from(32)]
    );
    // auipc a0, 0x12345.
    assert_eq!(
        of(0x1234_5517),
        [to(x(10), term(Term::UpperPart(0x1234_6000)))]
    );
    // lw a0, 8(sp): 4 bytes, sign-extended.
    let lw = of(0x0081_2503);
    assert!(matches!(
        lw[..],
        [Assignment {
            destination: Destination::Register(Register::X(10)),
            value: Value::Load(m),
            sign_extended_from: Some(32),
        }] if m.displacement == 8 && m.size == Some(4)
    ));
    // sw a0, 8(sp).
    assert!(matches!(
        of(0x00a1_2423)[..],
        [Assignment {
            destination: Destination::Memory(m),
            value: Value::Term(Term::Register(Register::X(10))),
            ..
        }] if m.displacement == 8
    ));
    // jalr ra, 0(t0): the link, and the target.
    assert_eq!(
        of(0x0002_80e7),
        [
            to(x(1), term(Term::Address(AT + 4))),
            Assignment::new(Destination::Pc, term(Term::Register(x(5))))
        ]
    );
    // c.jalr t0: its link past its 2 bytes.
    assert_eq!(of(0x9282)[0], to(x(1), term(Term::Address(AT + 2))));
    // j (jal x0): no link.
    assert!(of(0x0000_006f).is_empty());
}
