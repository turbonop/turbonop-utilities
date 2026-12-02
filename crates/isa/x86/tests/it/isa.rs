//! x86 through `turbonop_isa`'s traits: control flow, attributes,
//! registers (flags among them), memory, operands, and text, of known
//! instructions; and over every opcode table form, the register accesses
//! agree with the read and write sets.

use turbonop_isa::{
    Access, Assignment, Assignments, Attributes, Base, BinaryOperation, ControlFlow, DecodeError,
    Destination, FlowKind, Format, Index, Isa, Memory, MemoryAccess, Operand, Operands, OtherBits,
    Reference, Registers, Resolver, Target, Term, TokenKind, TokenSink, Unresolved, Value,
};
use turbonop_x86::{Instruction, Mnemonic, Mode, Register, RegisterClass, X86};

const AT: u64 = 0x1000;
const X64: X86 = X86 { mode: Mode::Bits64 };

fn bytes(hex: &str) -> Vec<u8> {
    hex.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn insn(hex: &str) -> Instruction {
    X64.decode(&(), &bytes(hex), AT)
        .unwrap_or_else(|e| panic!("{hex}: {e}"))
}

fn gpr(size: u8, n: u8) -> Register {
    Register::gpr(size, n, true)
}

#[test]
fn decoding() {
    let i = insn("48 8B 05 10 00 00 00");
    assert_eq!(X86::bytes(&i), &bytes("48 8B 05 10 00 00 00")[..]);
    assert_eq!(X86::len(&i), 7);
    assert_eq!(X86::opcode(&i), Mnemonic::Mov);
    assert_eq!(
        X64.decode(&(), &bytes("48 8B"), AT),
        Err(DecodeError::Truncated { needed: 3 })
    );
    assert_eq!(
        X64.decode(&(), &bytes("0F FF"), AT),
        Err(DecodeError::Undefined)
    );
    // Sixteen prefixes: longer than any instruction is.
    assert_eq!(
        X64.decode(&(), &[0x66; 16], AT),
        Err(DecodeError::Undefined)
    );
}

#[test]
fn control_flow() {
    let f = |hex| X64.flow(&(), &insn(hex), AT);
    let jump = |t| ControlFlow::new(FlowKind::Jump, t);
    assert_eq!(f("EB 02"), jump(Target::Direct(AT + 4)));
    assert_eq!(f("74 02"), jump(Target::Direct(AT + 4)).when(true));
    assert_eq!(
        f("E8 00 00 00 00"),
        ControlFlow::new(FlowKind::Call, Target::Direct(AT + 5))
    );
    assert_eq!(
        f("FF D0"),
        ControlFlow::new(FlowKind::Call, Target::Indirect)
    );
    assert_eq!(f("FF 25 00 00 00 00"), jump(Target::Indirect));
    assert_eq!(f("C3"), ControlFlow::RETURN);
    assert_eq!(f("CC"), ControlFlow::TRAP);
    assert_eq!(f("0F 0B"), ControlFlow::TRAP);
    assert_eq!(f("F4"), ControlFlow::TRAP);
    assert_eq!(f("0F 05"), ControlFlow::SYSTEM_CALL);
    assert_eq!(f("90"), ControlFlow::NEXT);
    // A loop is conditional.
    assert!(f("E2 FE").conditional);
}

#[test]
fn attributes() {
    let a = |hex| X64.attributes(&insn(hex));
    assert!(a("90").contains(Attributes::NOP));
    assert!(a("48 01 C8").is_empty());
    // lock add [rax], ecx; xchg [rax], ecx (locked without the prefix).
    assert!(a("F0 01 08").contains(Attributes::ATOMIC | Attributes::BARRIER));
    assert!(a("87 08").contains(Attributes::ATOMIC | Attributes::BARRIER));
    // xchg of registers isn't atomic memory.
    assert!(!a("87 C8").contains(Attributes::ATOMIC));
    assert!(a("0F AE F0").contains(Attributes::BARRIER));
    // mov cr3, rax; wrmsr; cli; in al, dx.
    assert!(a("0F 22 D8").contains(Attributes::PRIVILEGED | Attributes::SYSTEM));
    assert!(a("0F 30").contains(Attributes::PRIVILEGED));
    assert!(a("FA").contains(Attributes::PRIVILEGED));
    assert!(a("EC").contains(Attributes::PRIVILEGED));
    assert!(a("0F A2").contains(Attributes::SYSTEM));
    assert!(!a("0F A2").contains(Attributes::PRIVILEGED));
    // addss xmm0, xmm1 (MXCSR's rounding, and its sticky flags).
    assert!(a("F3 0F 58 C1").contains(Attributes::FP_EXCEPTION));
}

fn accesses(hex: &str) -> Vec<(Register, Access, OtherBits, bool)> {
    let mut v: Vec<_> = X64
        .register_accesses(&(), &insn(hex), AT)
        .map(|a| (a.register, a.access, a.other_bits, a.implicit))
        .collect();
    v.sort_by_key(|a| format!("{a:?}"));
    v
}

#[test]
fn registers() {
    let (r, w, rw) = (Access::READ, Access::WRITE, Access::READ_WRITE);
    let (keep, zero) = (OtherBits::Preserved, OtherBits::Zeroed);
    // add eax, ecx: eax (zeroing rax's top), and the status flags.
    let add = accesses("01 C8");
    assert!(add.contains(&(gpr(4, 0), rw, zero, false)));
    assert!(add.contains(&(gpr(4, 1), r, keep, false)));
    for f in [
        Register::CF,
        Register::PF,
        Register::AF,
        Register::ZF,
        Register::SF,
        Register::OF,
    ] {
        assert!(add.contains(&(f, w, keep, true)), "{f:?}");
    }
    assert_eq!(add.len(), 8);
    // add ax, cx keeps the rest of rax.
    assert!(accesses("66 01 C8").contains(&(gpr(2, 0), rw, keep, false)));
    // add rax, rax: rax once.
    assert_eq!(
        accesses("48 01 C0")
            .iter()
            .filter(|a| a.0 == gpr(8, 0))
            .count(),
        1
    );
    // je reads ZF; push rbx reads rbx and rsp, and writes rsp.
    assert_eq!(accesses("74 02"), [(Register::ZF, r, keep, true)]);
    let push = accesses("53");
    assert!(push.contains(&(gpr(8, 3), r, keep, false)));
    assert!(push.contains(&(gpr(8, 4), rw, keep, true)));
    // mov eax, [rbx + rcx*4]: the address's registers are read.
    let load = accesses("8B 04 8B");
    assert!(load.contains(&(gpr(8, 3), r, keep, false)));
    assert!(load.contains(&(gpr(8, 1), r, keep, false)));
    // vaddps ymm0, ymm1, ymm2 zeroes zmm0's top; addps xmm0, xmm1 keeps it.
    let ymm = Register::new(RegisterClass::Ymm, 0);
    assert!(accesses("C5 F4 58 C2").contains(&(ymm, w, zero, false)));
    let xmm = Register::new(RegisterClass::Xmm, 0);
    assert!(accesses("0F 58 C1").contains(&(xmm, rw, keep, false)));
    // The sets, by storage: eax is rax's; the flags are each their own.
    let (reads, writes) = X64.register_sets(&(), &insn("01 C8"), AT);
    assert!(writes.contains(gpr(8, 0)) && writes.contains(Register::ZF));
    assert!(reads.contains(gpr(1, 1)) && !reads.contains(Register::ZF));
}

#[test]
fn memory_accesses() {
    let m =
        |hex| -> Vec<MemoryAccess<Register>> { X64.memory_accesses(&(), &insn(hex), AT).collect() };
    // mov rax, [rip+10h]: PC-relative, resolved (from the next
    // instruction, at AT + 7).
    let rip = m("48 8B 05 10 00 00 00");
    assert_eq!(rip.len(), 1);
    assert_eq!(rip[0].base, Base::Pc);
    assert_eq!(rip[0].address(), Some(AT + 7 + 0x10));
    assert_eq!(rip[0].size, Some(8));
    // mov [rbx + rcx*4 + 8], eax.
    let store = m("89 44 8B 08");
    assert_eq!(store[0].access, Access::WRITE);
    assert_eq!(store[0].base, Base::Register(gpr(8, 3)));
    assert_eq!(
        store[0].index,
        Some(Index {
            register: gpr(8, 1),
            extend: turbonop_isa::Extend::None,
            shift: 2,
        })
    );
    assert_eq!((store[0].displacement, store[0].size), (8, Some(4)));
    // push rbx: an implicit store, at rsp - 8.
    let push = m("53");
    assert_eq!(push.len(), 1);
    assert!(push[0].implicit && push[0].access == Access::WRITE);
    assert_eq!(
        (push[0].base, push[0].displacement),
        (Base::Register(gpr(8, 4)), -8)
    );
    // lea: an address, not an access.
    assert_eq!(m("48 8D 04 8B")[0].access, Access::NONE);
    // mov eax, fs:[0]: an absolute address, in a segment.
    let fs = m("64 8B 04 25 00 00 00 00");
    assert_eq!(
        fs[0].segment,
        Some(Register::new(RegisterClass::Segment, 4))
    );
    assert_eq!(fs[0].address(), None);
}

#[test]
fn operands() {
    let ops = |hex| -> Vec<Operand<Register>> { X64.operands(&(), &insn(hex), AT).collect() };
    assert_eq!(ops("EB 02"), [Operand::Target(AT + 4)]);
    let mov = ops("B8 2A 00 00 00");
    assert_eq!(mov[0], Operand::Register(gpr(4, 0), Access::WRITE));
    assert!(matches!(mov[1], Operand::Immediate(i) if i.value == 42 && i.bits == 32));
    assert!(matches!(ops("48 8B 05 10 00 00 00")[1], Operand::Memory(m) if m.base == Base::Pc));
}

#[test]
fn text() {
    struct Names;
    impl Resolver for Names {
        fn resolve(&self, r: Reference, out: &mut dyn TokenSink) -> bool {
            if r == Reference::Address(AT + 5) {
                out.token(TokenKind::Name, "helper");
                return true;
            }
            false
        }
    }
    #[derive(Default)]
    struct Kinds(Vec<(TokenKind, String)>);
    impl TokenSink for Kinds {
        fn token(&mut self, kind: TokenKind, text: &str) {
            self.0.push((kind, text.to_string()));
        }
    }
    let call = insn("E8 00 00 00 00");
    let mut s = String::new();
    X64.format(&(), &call, AT, Default::default(), &Unresolved, &mut s);
    assert_eq!(s, "call        0000000000001005");
    let mut k = Kinds::default();
    X64.format(&(), &call, AT, Default::default(), &Names, &mut k);
    assert_eq!(
        k.0.first(),
        Some(&(TokenKind::Mnemonic, "call".to_string()))
    );
    assert_eq!(k.0.last(), Some(&(TokenKind::Name, "helper".to_string())));
    // Moved, the same bytes go elsewhere.
    let mut moved = String::new();
    X64.format(
        &(),
        &call,
        0x2000,
        Default::default(),
        &Unresolved,
        &mut moved,
    );
    assert_eq!(moved, "call        0000000000002005");
}

/// Over every opcode table form (its first encoding that decodes, from
/// the form's origin; and a sweep of the one- and two-byte maps): the
/// register sets name exactly the registers of the read and write sets
/// (and the flags), and the traits' other answers don't panic.
#[test]
fn sets_agree_with_the_accesses() {
    let mut checked = 0;
    for a in 0u8..=0xFF {
        for b in [0x00u8, 0xC0, 0x05, 0x44, 0xFF] {
            for prefix in [None, Some(0x48), Some(0x66), Some(0xF3), Some(0x0F)] {
                let mut code: Vec<u8> = prefix.into_iter().collect();
                code.extend([a, b, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70]);
                let Ok(i) = X64.decode(&(), &code, AT) else {
                    continue;
                };
                checked += 1;
                let (reads, writes) = X64.register_sets(&(), &i, AT);
                for r in i.read_registers().registers() {
                    assert!(reads.contains(r), "{code:02x?}: reads {r:?}");
                }
                for r in i.written_registers().registers() {
                    assert!(writes.contains(r), "{code:02x?}: writes {r:?}");
                }
                for x in X64.register_accesses(&(), &i, AT) {
                    if x.access.may_write() && x.register.class() != RegisterClass::Ip {
                        assert!(writes.contains(x.register), "{code:02x?}: {x:?}");
                    }
                }
                let _ = (X64.flow(&(), &i, AT), X64.attributes(&i));
                let _ = X64.memory_accesses(&(), &i, AT).count();
                let _ = X64.operands(&(), &i, AT).count();
                // (What it assigns a register, it writes.)
                for x in X64.assignments(&(), &i, AT) {
                    if let Destination::Register(r) = x.destination {
                        assert!(writes.contains(r), "{code:02x?}: {x:?}");
                    }
                }
                let mut s = String::new();
                X64.format(&(), &i, AT, Default::default(), &Unresolved, &mut s);
            }
        }
    }
    assert!(checked > 5_000, "too few: {checked}");
}

/// What instructions compute: moves, `lea` (RIP-relative: an address),
/// zeroing, arithmetic, loads and stores, pushes and pops, and the calls'
/// pushed return addresses and the indirect targets.
#[test]
fn assignments() {
    let of = |hex: &str| X64.assignments(&(), &insn(hex), AT).collect::<Vec<_>>();
    let (rax, rbx, rsp, rbp) = (gpr(8, 0), gpr(8, 3), gpr(8, 4), gpr(8, 5));
    let to = |r, v| Assignment::new(Destination::Register(r), v);
    let term = Value::Term;
    assert_eq!(
        of("b8 05 00 00 00"),
        [to(gpr(4, 0), term(Term::Constant(5)))]
    ); // mov eax, 5
    assert_eq!(of("48 89 d8"), [to(rax, term(Term::Register(rbx)))]); // mov rax, rbx
    // lea rax, [rip + 0x10]: from the next instruction.
    assert_eq!(
        of("48 8d 05 10 00 00 00"),
        [to(rax, term(Term::Address(AT + 7 + 0x10)))]
    );
    assert_eq!(of("31 c0"), [to(gpr(4, 0), term(Term::Constant(0)))]); // xor eax, eax
    assert_eq!(
        of("48 83 c4 08"), // add rsp, 8
        [to(
            rsp,
            Value::Binary(BinaryOperation::Add, Term::Register(rsp), Term::Constant(8))
        )]
    );
    // mov rax, [rbx + 8]; mov [rsp + 8], rax.
    assert!(matches!(
        of("48 8b 43 08")[..],
        [Assignment { value: Value::Load(m), .. }] if m.displacement == 8
    ));
    assert!(matches!(
        of("48 89 44 24 08")[..],
        [Assignment { destination: Destination::Memory(_), value: Value::Term(Term::Register(r)), .. }]
            if r == rax
    ));
    // push rbp; pop rbp.
    assert!(matches!(
        of("55")[..],
        [Assignment { destination: Destination::Memory(_), value: Value::Term(Term::Register(r)), .. }]
            if r == rbp
    ));
    assert!(matches!(
        of("5d")[..],
        [Assignment { destination: Destination::Register(r), value: Value::Load(_), .. }] if r == rbp
    ));
    // call: its return address pushed; call rax: and its target.
    assert!(matches!(
        of("e8 00 00 00 00")[..],
        [Assignment { destination: Destination::Memory(_), value: Value::Term(Term::Address(a)), .. }]
            if a == AT + 5
    ));
    let call_rax = of("ff d0");
    assert_eq!(call_rax.len(), 2);
    assert_eq!(
        call_rax[1],
        Assignment::new(Destination::Pc, term(Term::Register(rax)))
    );
    // jmp [rip]: a load its target.
    assert!(matches!(
        of("ff 25 00 00 00 00")[..],
        [Assignment { destination: Destination::Pc, value: Value::Load(m), .. }]
            if m.base == turbonop_isa::Base::Pc && m.displacement == 0x1006
    ));
}
