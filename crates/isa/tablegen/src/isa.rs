//! What [`turbonop_isa`]'s traits ask of an instruction, from its tables:
//! its registers (its operands', by their roles, and its implicit ones),
//! its memory operand, its attributes, and how control leaves it as
//! LLVM's flags say. A target's crate adds what the tables don't say (a
//! register's storage; RISC-V's `jal`, a call by its link register).

use turbonop_isa::{
    Access, Assignment, Attributes, Base, BinaryOperator, ControlFlow, Destination, FlowKind,
    Immediate, Index, MemoryAccess, Operand as IsaOperand, OtherBits, RegisterAccess, RegisterSet,
    Target, Term, Update, Value,
};

use crate::{Instruction, MAX_OPERANDS, Operand, Place, Reg, TermSpec, ValueSpec, flag};

/// The most assignments one instruction has.
const MAX_ASSIGNMENTS: usize = 4;

/// Defines a target crate's numbers: [`Opcode`](self) (which instruction:
/// its number among the target's), `OperandName` (an operand's name, as a
/// number), and `FeatureId` (a feature, by number). The generated tables'
/// constants are of these.
#[macro_export]
macro_rules! numbers {
    () => {
        /// Which instruction an instruction is: its number among the
        /// target's ([`opcodes`] has a constant for each).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct Opcode(pub(crate) u16);

        /// An operand's name, as a number ([`operand_names`] has a
        /// constant for each): what an instruction's operand is asked for
        /// by.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct OperandName(pub(crate) u8);

        /// A feature (an extension), by number ([`feature_ids`] has a
        /// constant for each).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct FeatureId(pub(crate) u16);

        /// A group of instructions (alike in how control leaves them:
        /// [`groups`] has a constant for each).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct Group(pub(crate) u8);
    };
}

/// The most registers one instruction accesses: its operands (a register
/// group or pair counts as one) and its implicit ones.
const MAX_REGISTER_ACCESSES: usize = 16;

/// `i`'s register accesses: its operands' (those it defines written, the
/// rest read; a register both, once, read and written), then its implicit
/// ones; each register as `map` says it is (`None`: no register, such as
/// a zero register), and what a write does to the rest of it as
/// `other_bits` says.
pub fn register_accesses<R: Copy + Eq, M: Fn(Reg) -> Option<R>, O: Fn(R) -> OtherBits>(
    i: &Instruction,
    map: M,
    other_bits: O,
) -> impl Iterator<Item = RegisterAccess<R>> + use<R, M, O> {
    let inst = i.inst();
    let mut out = [None::<RegisterAccess<R>>; MAX_REGISTER_ACCESSES];
    let mut n = 0;
    let mut add = |reg: Reg, access: Access, implicit: bool| {
        if reg.is_none() {
            return;
        }
        let Some(register) = map(reg) else {
            return;
        };
        let rest = if access.may_write() {
            other_bits(register)
        } else {
            OtherBits::Preserved
        };
        if let Some(a) = out[..n]
            .iter_mut()
            .flatten()
            .find(|a| a.register == register)
        {
            a.access = a.access.union(access);
            a.implicit &= implicit;
            if access.may_write() {
                a.other_bits = rest;
            }
            return;
        }
        if n < MAX_REGISTER_ACCESSES {
            out[n] = Some(RegisterAccess {
                register,
                access,
                other_bits: rest,
                implicit,
            });
            n += 1;
        }
    };
    let defs = usize::from(inst.defs);
    let kinds = i.target().kinds;
    for (k, o) in i.operands().iter().enumerate() {
        if let Operand::Reg(r) = *o {
            let access = if k < defs {
                Access::WRITE
            } else {
                Access::READ
            };
            // (A register group, or a pair: each of its registers.)
            let count = match inst
                .ops
                .get(k)
                .and_then(|op| kinds.get(usize::from(op.kind)))
            {
                Some(kind) => match kind.decode {
                    crate::Decode::RegGroup(lmul) => lmul,
                    crate::Decode::RegPair(_) => 2,
                    _ => 1,
                },
                None => 1,
            };
            for j in 0..count {
                #[allow(clippy::cast_possible_truncation)] // A group's: < 8.
                add(Reg::new(r.file, r.n.wrapping_add(j as u8)), access, false);
            }
        }
    }
    for &r in inst.implicit_defs {
        add(r, Access::WRITE, true);
    }
    for &r in inst.implicit_uses {
        add(r, Access::READ, true);
    }
    out.into_iter().flatten()
}

/// `i`'s registers as sets, those it reads and those it writes (as
/// [`register_accesses`]'s, but built directly: no list, no merging), each
/// register as `map` says it is.
pub fn register_sets<R: turbonop_isa::Register, S: RegisterSet<R>, M: Fn(Reg) -> Option<R>>(
    i: &Instruction,
    map: M,
) -> (S, S) {
    let inst = i.inst();
    let (mut reads, mut writes) = (S::default(), S::default());
    let add = |set: &mut S, reg: Reg| {
        if !reg.is_none()
            && let Some(r) = map(reg)
        {
            set.insert(r);
        }
    };
    let defs = usize::from(inst.defs);
    let kinds = i.target().kinds;
    for (k, o) in i.operands().iter().enumerate() {
        if let Operand::Reg(r) = *o {
            // (A register group, or a pair: each of its registers.)
            let count = match inst
                .ops
                .get(k)
                .and_then(|op| kinds.get(usize::from(op.kind)))
            {
                Some(kind) => match kind.decode {
                    crate::Decode::RegGroup(lmul) => lmul,
                    crate::Decode::RegPair(_) => 2,
                    _ => 1,
                },
                None => 1,
            };
            let set = if k < defs { &mut writes } else { &mut reads };
            for j in 0..count {
                #[allow(clippy::cast_possible_truncation)] // A group's: < 8.
                add(set, Reg::new(r.file, r.n.wrapping_add(j as u8)));
            }
        }
    }
    for &r in inst.implicit_defs {
        add(&mut writes, r);
    }
    for &r in inst.implicit_uses {
        add(&mut reads, r);
    }
    (reads, writes)
}

/// Whether an instruction `inst` describes may access memory (by its
/// flags: what [`memory_access`] answers first).
#[inline]
#[must_use]
pub fn may_access_memory(inst: &crate::Inst) -> bool {
    inst.flags & (flag::LOAD | flag::STORE) != 0
}

/// `i`'s memory access (it at `address`), if it makes one: its memory
/// operand's (a register offset is an index), as `map` says its
/// registers are; a PC-relative one's at [`Base::Pc`], the address
/// resolved (MIPS's `lwpc`, PowerPC's `pld ..., 1`); or, if its flags say
/// it may load or store but no operand says where, an access at
/// [`Base::Unknown`]. Its size, where its target says it.
pub fn memory_access<R: Copy>(
    i: &Instruction,
    address: u64,
    map: impl Fn(Reg) -> Option<R>,
) -> Option<MemoryAccess<R>> {
    let inst = i.inst();
    let access = match (inst.flags & flag::LOAD != 0, inst.flags & flag::STORE != 0) {
        (true, true) => Access::READ_WRITE,
        (true, false) => Access::READ,
        (false, true) => Access::WRITE,
        (false, false) => return None,
    };
    let size = inst
        .memory
        .and_then(|(_, _, s)| (s != 0).then_some(u32::from(s)));
    if let Some((_, to)) = i.pc_relative(address) {
        return Some(MemoryAccess::new(access, Base::Pc, to.cast_signed(), size));
    }
    let ops = i.operands();
    let Some((base, offset, size)) = inst.memory else {
        return Some(MemoryAccess::new(access, Base::Unknown, 0, None));
    };
    let base = match ops.get(usize::from(base)) {
        Some(Operand::Reg(r)) if !r.is_none() => map(*r).map_or(Base::None, Base::Register),
        _ => Base::Unknown,
    };
    let (displacement, index) = match ops.get(usize::from(offset)) {
        Some(Operand::Imm(v)) => (*v, None),
        Some(Operand::Reg(r)) => (
            0,
            map(*r).map(|register| Index {
                register,
                extend: turbonop_isa::Extend::None,
                shift: 0,
            }),
        ),
        None => (0, None),
    };
    Some(MemoryAccess {
        index,
        update: Update::None,
        ..MemoryAccess::new(
            access,
            base,
            displacement,
            (size != 0).then_some(u32::from(size)),
        )
    })
}

/// `i`'s operands (it at `address`), in [`turbonop_isa`]'s common form,
/// its registers as `map` says they are: a register a register (written
/// if it's one `i` defines, else read); a branch's target operand its
/// `target` (the flow's direct one); its PC-relative operand an
/// [`Operand::Address`](IsaOperand::Address), or, if it accesses memory
/// so, its `memory`; its memory operand's base and offset, its `memory`;
/// any other immediate an immediate, with its encoding's width.
pub fn operands<R: Copy, M: Fn(Reg) -> Option<R>>(
    i: &Instruction,
    address: u64,
    map: M,
    target: Option<u64>,
    memory: Option<MemoryAccess<R>>,
) -> impl Iterator<Item = IsaOperand<R>> + use<R, M> {
    let inst = i.inst();
    let kinds = i.target().kinds;
    let pc_relative = i.pc_relative(address);
    let mem = inst.memory;
    let defs = usize::from(inst.defs);
    let mut out = [None; MAX_OPERANDS];
    let mut memory_done = false;
    let mut once = |out: &mut Option<IsaOperand<R>>| {
        if !memory_done {
            memory_done = true;
            *out = memory.map(IsaOperand::Memory);
        }
    };
    for (k, (o, op)) in i.operands().iter().zip(inst.ops).enumerate() {
        let in_memory = mem.is_some_and(|(b, off, _)| usize::from(b) == k || usize::from(off) == k);
        match (pc_relative, *o) {
            (Some((p, _)), _) if p == k && memory.is_some() => once(&mut out[k]),
            (Some((p, to)), _) if p == k => out[k] = Some(IsaOperand::Address(to)),
            _ if in_memory => once(&mut out[k]),
            (_, Operand::Reg(r)) => {
                let access = if k < defs {
                    Access::WRITE
                } else {
                    Access::READ
                };
                out[k] = map(r).map(|r| IsaOperand::Register(r, access));
            }
            (_, Operand::Imm(value)) => {
                let is_target = kinds
                    .get(usize::from(op.kind))
                    .is_some_and(|kind| kind.target);
                out[k] = Some(match target {
                    Some(t) if is_target => IsaOperand::Target(t),
                    _ => IsaOperand::Immediate(Immediate {
                        value,
                        bits: op.encoded_bits(),
                    }),
                });
            }
        }
    }
    out.into_iter().flatten()
}

/// `i`'s assignments (it at `address`, the next instruction at `next`),
/// as its tables say, its registers as `map` says they are: a register
/// `zero` says reads as 0 (a zero register, PowerPC's `ZERO`) read is the
/// constant 0, and written is no assignment; its memory operand's access
/// `memory`. A value of constants alone is folded (`li`: `addi` to the
/// zero register's), as is adding or or-ing 0 (`mv`).
pub fn assignments<R: Copy, M: Fn(Reg) -> Option<R>, Z: Fn(Reg) -> bool>(
    i: &Instruction,
    address: u64,
    next: u64,
    map: M,
    zero: Z,
    memory: Option<MemoryAccess<R>>,
) -> impl Iterator<Item = Assignment<R>> + use<R, M, Z> {
    let mut out = [None; MAX_ASSIGNMENTS];
    let ops = i.operands();
    let register = |r: Reg| {
        if zero(r) {
            Some(Term::Constant(0))
        } else {
            map(r).map(Term::Register)
        }
    };
    let term = |t: TermSpec| -> Option<Term<R>> {
        Some(match t {
            TermSpec::None | TermSpec::Memory => return None,
            TermSpec::Operand { index, shift, add } => match *ops.get(usize::from(index))? {
                Operand::Reg(r) => register(r)?,
                Operand::Imm(v) => Term::Constant(
                    v.wrapping_shl(u32::from(shift))
                        .wrapping_add(i64::from(add)),
                ),
            },
            TermSpec::Register(r) => register(r)?,
            // (Shifted 12 bits or more: an upper part, which the next
            // instructions complete.)
            TermSpec::PcRelative => {
                let to = i.pc_relative(address)?.1;
                match i.inst().pc_relative {
                    Some(pc) if pc.shift >= 12 => Term::UpperPart(to),
                    _ => Term::Address(to),
                }
            }
            TermSpec::Next(0) => Term::Address(next),
            TermSpec::Next(k) => Term::Address(address.wrapping_add(u64::from(k))),
        })
    };
    let written = |r: Reg| if zero(r) { None } else { map(r) };
    let mut n = 0;
    for spec in i.inst().assignments.iter().take(MAX_ASSIGNMENTS) {
        let destination = match spec.destination {
            Place::Operand(k) => match ops.get(usize::from(k)) {
                Some(Operand::Reg(r)) => written(*r).map(Destination::Register),
                _ => None,
            },
            Place::Register(r) => written(r).map(Destination::Register),
            Place::Memory => memory.map(Destination::Memory),
            Place::Pc => Some(Destination::Pc),
        };
        let value = match spec.value {
            ValueSpec::Term => term(spec.a).map(Value::Term),
            ValueSpec::Load => memory.map(Value::Load),
            ValueSpec::Binary(op) => match (term(spec.a), term(spec.b)) {
                (Some(a), Some(b)) => Some(fold(op, a, b)),
                _ => None,
            },
        };
        if let (Some(destination), Some(value)) = (destination, value) {
            out[n] = Some(Assignment {
                destination,
                value,
                sign_extended_from: (spec.sign_extended_from != 0)
                    .then_some(spec.sign_extended_from),
            });
            n += 1;
        }
    }
    out.into_iter().flatten()
}

/// `a op b`, folded where that loses nothing: two constants (the
/// operation done in 64 bits: an assignment's width then applies), or
/// adding, or-ing, or xor-ing 0.
fn fold<R: Copy>(op: BinaryOperator, a: Term<R>, b: Term<R>) -> Value<R> {
    use BinaryOperator as B;
    match (op, a, b) {
        (B::Add | B::Or | B::Xor | B::Subtract, t, Term::Constant(0))
        | (B::Add | B::Or | B::Xor, Term::Constant(0), t) => Value::Term(t),
        (_, Term::Constant(x), Term::Constant(y)) => {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // (Below 64.)
            let shift = (y & 63) as u32;
            let v = match op {
                B::Add => x.wrapping_add(y),
                B::Subtract => x.wrapping_sub(y),
                B::And => x & y,
                B::Or => x | y,
                B::Xor => x ^ y,
                B::ShiftLeft => x.wrapping_shl(shift),
                B::ShiftRightLogical => (x.cast_unsigned() >> shift).cast_signed(),
                B::ShiftRightArithmetic => x >> shift,
                B::Multiply => x.wrapping_mul(y),
                _ => return Value::Binary(op, a, b),
            };
            Value::Term(Term::Constant(v))
        }
        // (An address plus a constant: an address.)
        (B::Add, Term::Address(x), Term::Constant(y))
        | (B::Add, Term::Constant(y), Term::Address(x)) => {
            Value::Term(Term::Address(x.wrapping_add_signed(y)))
        }
        _ => Value::Binary(op, a, b),
    }
}

/// `i`'s attributes, as its flags say: one that may raise a
/// floating-point exception; one with effects its description doesn't
/// model (system state: `UnmodeledSideEffects`) is a system instruction
/// whose effects aren't all known here.
pub fn attributes(i: &Instruction) -> Attributes {
    attributes_of(i.inst())
}

/// The attributes of an instruction `inst` describes, as [`attributes`]
/// says.
pub fn attributes_of(inst: &crate::Inst) -> Attributes {
    let f = inst.flags;
    let t = inst.attributes;
    let mut a = Attributes::NONE;
    if t & crate::attribute::ATOMIC != 0 {
        a |= Attributes::ATOMIC;
    }
    if t & crate::attribute::ORDERED != 0 {
        a |= Attributes::BARRIER;
    }
    if t & crate::attribute::PRIVILEGED != 0 {
        a |= Attributes::PRIVILEGED;
    }
    if inst.may_raise_fp_exception() {
        a |= Attributes::FP_EXCEPTION;
    }
    if f & flag::SIDE_EFFECTS != 0 {
        a |= Attributes::SYSTEM | Attributes::UNMODELED;
    }
    a
}

/// How control leaves `i`, as LLVM's flags say (a target's crate says
/// more where they don't: they say what machine code needs, not every
/// instruction's role), its direct target `target` if it has one.
pub fn flow(i: &Instruction, target: Option<u64>) -> ControlFlow {
    flow_of(i.inst(), target)
}

/// How control leaves an instruction `inst` describes, as [`flow`] says.
pub fn flow_of(inst: &crate::Inst, target: Option<u64>) -> ControlFlow {
    let f = inst.flags;
    let to = match target {
        Some(t) => Target::Direct(t),
        None => Target::Indirect,
    };
    if f & flag::RETURN != 0 {
        ControlFlow::RETURN.when(f & flag::BARRIER == 0)
    } else if f & flag::CALL != 0 {
        ControlFlow::new(FlowKind::Call, to)
    } else if f & (flag::BRANCH | flag::INDIRECT) != 0 {
        ControlFlow::new(FlowKind::Jump, to).when(f & flag::BARRIER == 0)
    } else if f & flag::TRAP != 0 {
        ControlFlow::TRAP
    } else if f & flag::BARRIER != 0 {
        // (A barrier that's no branch: an indirect jump LLVM doesn't call
        // one, RISC-V's `c.jr`.)
        ControlFlow::new(FlowKind::Jump, Target::Indirect)
    } else {
        ControlFlow::NEXT
    }
}
