//! What an instruction reads and writes: its registers (the operands'
//! and the implicit ones: the flags, the stack pointer of a push, LR of a
//! call) and memory, as the tables' effects say ([`crate::effects`]).
//!
//! An instruction under a condition (A32's own, or an IT block's) may read
//! and write what it names, and reads the flags.

use turbonop_isa::{
    Access, Attributes, Base, BitSet, Bits, Extend, Index, MemoryAccess, Offset, OtherBits,
    RegisterAccess, Update,
};

use crate::effects::{Effects, Form, Named, What, flag};
use crate::operand::{Kind, Layout, bits, operand};
use crate::{
    Condition, EncodedInstruction, MachineOperand, Register, RegisterRange, ShiftKind, effects_of,
    opcodes, specs,
};

/// A set of registers, by storage.
pub type RegisterSet = BitSet<Register, 1>;

/// Storages: R0 to R15, then Q0 to Q15 (each two D registers, and Q0 to
/// Q7 four S registers), then the flags.
const VECTORS: u16 = 16;
const CONDITIONS: u16 = 32;

impl turbonop_isa::Register for Register {
    const STORAGE_COUNT: u16 = 36;

    #[inline]
    fn storage(self) -> Option<u16> {
        Some(match self {
            Register::R(n) => u16::from(n & 15),
            Register::S(n) => VECTORS + u16::from((n & 31) / 4),
            Register::D(n) => VECTORS + u16::from((n & 31) / 2),
            Register::Q(n) => VECTORS + u16::from(n & 15),
            Register::Conditions => CONDITIONS,
            Register::GreaterOrEqual => CONDITIONS + 1,
            Register::Saturation => CONDITIONS + 2,
            Register::Fpscr => CONDITIONS + 3,
        })
    }

    #[inline]
    fn bits(self) -> Bits {
        match self {
            Register::R(_) | Register::Fpscr => Bits::low(32),
            Register::S(n) => Bits {
                offset: 32 * u32::from(n % 4),
                width: 32,
            },
            Register::D(n) => Bits {
                offset: 64 * u32::from(n % 2),
                width: 64,
            },
            Register::Q(_) => Bits::low(128),
            Register::Conditions | Register::GreaterOrEqual => Bits::low(4),
            Register::Saturation => Bits::low(1),
        }
    }

    #[inline]
    fn from_storage(s: u16) -> Option<Self> {
        Some(match s {
            0..=15 => Register::R(s as u8),
            16..=31 => Register::Q((s - VECTORS) as u8),
            32 => Register::Conditions,
            33 => Register::GreaterOrEqual,
            34 => Register::Saturation,
            35 => Register::Fpscr,
            _ => return None,
        })
    }
}

/// `access`, if a condition holds.
fn when(access: Access) -> Access {
    let mut out = Access::NONE;
    if access.may_read() {
        out = out.union(Access::MAY_READ);
    }
    if access.may_write() {
        out = out.union(Access::MAY_WRITE);
    }
    out
}

/// The most registers one instruction accesses: VLDM's 32, its base, and
/// the flags.
const MOST: usize = 36;

/// An instruction's register accesses, each register once.
#[derive(Clone, Copy)]
struct Accesses {
    list: [RegisterAccess<Register>; MOST],
    len: usize,
}

impl Accesses {
    fn add(&mut self, register: Register, access: Access, implicit: bool) {
        for a in self.list.iter_mut().take(self.len) {
            if a.register == register {
                a.access = a.access.union(access);
                a.implicit &= implicit;
                return;
            }
        }
        if let Some(slot) = self.list.get_mut(self.len) {
            *slot = RegisterAccess {
                register,
                access,
                other_bits: OtherBits::Preserved,
                implicit,
            };
            self.len += 1;
        }
    }
}

/// The registers a [`Named`] is, in order.
#[derive(Clone, Copy)]
pub(crate) enum Expanded {
    One(Option<Register>),
    /// General-purpose registers, a bit each.
    List(u16),
    /// `count` registers from a D or S one, each `step` after the last.
    Range {
        first: Register,
        count: u8,
        step: u8,
    },
}

impl Iterator for Expanded {
    type Item = Register;

    fn next(&mut self) -> Option<Register> {
        match self {
            Expanded::One(r) => r.take(),
            Expanded::List(0) => None,
            Expanded::List(m) => {
                let n = m.trailing_zeros() as u8;
                *m &= *m - 1;
                Some(Register::R(n))
            }
            Expanded::Range { count: 0, .. } => None,
            Expanded::Range { first, count, step } => {
                let r = *first;
                *count -= 1;
                *first = match r {
                    Register::S(n) => Register::S((n + *step) & 31),
                    Register::D(n) => Register::D((n + *step) & 31),
                    r => r,
                };
                Some(r)
            }
        }
    }
}

impl EncodedInstruction {
    #[inline]
    pub(crate) fn effects(&self) -> &'static Effects {
        effects_of(self.opcode)
    }

    /// What the PC reads as, at `address`: two instructions on.
    #[inline]
    pub(crate) fn pc(&self, address: u64) -> u64 {
        let ahead = if self.thumb() { 4 } else { 8 };
        (address & !1).wrapping_add(ahead) & 0xFFFF_FFFF
    }

    /// Whether it runs only under a condition (`it`: the one an IT block
    /// gives it).
    #[inline]
    pub(crate) fn conditional(&self, it: Option<Condition>) -> bool {
        if self.thumb() {
            it.is_some_and(|c| (c as u8) < Condition::Al as u8)
        } else {
            self.word() >> 28 < 14
        }
    }

    /// The registers `named` is.
    pub(crate) fn expand(&self, named: &Named) -> Expanded {
        let w = self.word();
        let field = |k: usize| named.fields.get(k).map_or(0, |&(hi, lo)| bits(w, hi, lo));
        let all = || {
            named.fields.iter().fold(0u32, |v, &(hi, lo)| {
                v << (u32::from(hi.saturating_sub(lo)) + 1) | bits(w, hi, lo)
            }) as u8
        };
        let doubles = |first: u32, count: u32, step: u32| Expanded::Range {
            first: Register::D(first as u8 & 31),
            count: count as u8,
            step: step as u8,
        };
        let one = |r| Expanded::One(Some(r));
        match named.what {
            What::Register => one(Register::R(all() & 15)),
            What::Next => one(Register::R((all() + 1) & 15)),
            What::RegisterOrFlags => one(match all() & 15 {
                15 => Register::Conditions,
                n => Register::R(n),
            }),
            What::Sp => one(Register::SP),
            What::Single => one(Register::S(all() & 31)),
            What::SingleNext => one(Register::S((all() + 1) & 31)),
            What::Double => one(Register::D(all() & 31)),
            What::Quad => one(Register::Q((all() >> 1) & 15)),
            What::Scalar => one(Register::D(match field(0) {
                1 => field(1) as u8 & 7,
                _ => field(1) as u8 & 15,
            })),
            What::List => match specs(self.opcode).get(usize::from(named.operand)) {
                Some(s) => match operand(s, w, 0, self.thumb()) {
                    MachineOperand::List(l) => Expanded::List(l.0),
                    MachineOperand::Registers(RegisterRange { first, count }) => {
                        let step = 1;
                        Expanded::Range { first, count, step }
                    }
                    _ => Expanded::One(None),
                },
                None => Expanded::One(None),
            },
            What::Table => doubles(field(0) << 4 | field(1), field(2) + 1, 1),
            What::ElementsWhole(_) => {
                let (count, step) = match field(2) {
                    0b1010 | 0b1000 => (2, 1),
                    0b0110 | 0b0100 => (3, 1),
                    0b0010 | 0b0011 | 0b0000 => (4, 1),
                    0b1001 => (2, 2),
                    0b0101 => (3, 2),
                    0b0001 => (4, 2),
                    _ => (1, 1),
                };
                doubles(field(0) << 4 | field(1), count, step)
            }
            What::ElementsLane(n) => {
                let wide = match field(2) {
                    1 => field(3) >> 1 & 1,
                    2 => field(3) >> 2 & 1,
                    _ => 0,
                };
                let step = if n > 1 { 1 + wide } else { 1 };
                doubles(field(0) << 4 | field(1), u32::from(n), step)
            }
            What::ElementsAll(1) => doubles(field(0) << 4 | field(1), 1 + field(3), 1),
            What::ElementsAll(n) => doubles(field(0) << 4 | field(1), u32::from(n), 1 + field(3)),
        }
    }

    /// Every register it accesses; `it`, the condition an IT block gives
    /// it.
    pub(crate) fn registers(
        &self,
        it: Option<Condition>,
    ) -> impl Iterator<Item = RegisterAccess<Register>> + use<> {
        let e = self.effects();
        let has = |f: u32| e.flags & f != 0;
        let mut out = Accesses {
            list: [RegisterAccess {
                register: Register::R(0),
                access: Access::NONE,
                other_bits: OtherBits::Preserved,
                implicit: true,
            }; MOST],
            len: 0,
        };
        for named in e.registers {
            let access = match named.access {
                1 => Access::READ,
                2 => Access::WRITE,
                _ => Access::READ_WRITE,
            };
            // (An address's register, written back if it is.)
            let mut access = if named.address { Access::READ } else { access };
            if named.address && !out.list.iter().take(out.len).any(|a| a.implicit) {
                let first = e.registers.iter().find(|n| n.address);
                let base = first.is_some_and(|f| core::ptr::eq(f, named));
                if base && self.writes_back() {
                    access = Access::READ_WRITE;
                }
            }
            let implicit = named.what == What::Sp && e.form == Form::Multiple;
            for r in self.expand(named) {
                out.add(r, access, implicit);
            }
        }
        let mut implicit = |r: Register, access: Access| out.add(r, access, true);
        if has(flag::LINKS) {
            implicit(Register::LR, Access::WRITE);
        }
        if has(flag::SETS_CONDITIONS)
            || has(flag::SETS_CONDITIONS_OUTSIDE_IT) && it.is_none()
            // (`subs pc, lr`: the whole of CPSR, from SPSR.)
            || matches!(crate::flow_of(self.opcode).0, crate::isa::FlowKind::ExceptionReturn)
        {
            implicit(Register::Conditions, Access::WRITE);
        }
        if has(flag::READS_CONDITIONS) {
            implicit(Register::Conditions, Access::READ);
        }
        if has(flag::SETS_GREATER) {
            implicit(Register::GreaterOrEqual, Access::WRITE);
        }
        if has(flag::READS_GREATER) {
            implicit(Register::GreaterOrEqual, Access::READ);
        }
        if has(flag::MAY_SATURATE) {
            implicit(Register::Saturation, Access::MAY_WRITE);
        }
        if has(flag::FLOATING_POINT) {
            implicit(Register::Fpscr, Access::READ_MAY_WRITE);
        }
        if has(flag::MAY_SET_FP_STATUS) {
            implicit(Register::Fpscr, Access::MAY_WRITE);
        }
        if has(flag::SETS_FP_STATUS) {
            implicit(Register::Fpscr, Access::WRITE);
        }
        if has(flag::READS_FP_STATUS) {
            implicit(Register::Fpscr, Access::READ);
        }
        // Under a condition, all of it is; and the condition is read (a
        // conditional branch's, too).
        if self.conditional(it) {
            for a in out.list.iter_mut().take(out.len) {
                a.access = when(a.access);
            }
            out.add(Register::Conditions, Access::READ, true);
        } else if matches!(self.opcode, opcodes::B_T1 | opcodes::B_T3) {
            out.add(Register::Conditions, Access::READ, true);
        }
        out.list.into_iter().take(out.len)
    }

    /// Whether it writes its memory's base back.
    fn writes_back(&self) -> bool {
        let e = self.effects();
        match e.form {
            Form::Pre | Form::Post | Form::PostSize => true,
            Form::Multiple => {
                // (T16's LDM: unless its base is in its list.)
                if self.opcode == opcodes::LDM_T1 {
                    let w = self.word();
                    return w >> (w >> 8 & 7) & 1 == 0;
                }
                // (The user registers' forms, whose W should be zero.)
                let user = e.flags & flag::SYSTEM != 0 && self.word() >> 21 & 1 == 1;
                e.flags & flag::WRITES_BACK != 0
                    || user
                    || specs(self.opcode).iter().any(|s| {
                        s.kind == Kind::Writeback
                            && operand(s, self.word(), 0, false) == MachineOperand::Writeback(true)
                    })
            }
            _ => false,
        }
    }

    /// How many bytes of memory it accesses, if it's known.
    fn memory_size(&self) -> Option<u32> {
        let e = self.effects();
        if e.size != 0 {
            return Some(u32::from(e.size));
        }
        let w = self.word();
        let list = e
            .registers
            .iter()
            .find(|n| !n.address && n.what != What::Register)?;
        let element = |k: usize| list.fields.get(k).map(|&(hi, lo)| 1u32 << bits(w, hi, lo));
        match list.what {
            // (Four words from a lane of 32 bits with size 3: VLD4's.)
            What::ElementsLane(n) | What::ElementsAll(n) => Some(u32::from(n) * element(2)?.min(4)),
            _ => {
                let registers = self.expand(list);
                let each = match registers.clone().next()? {
                    Register::D(_) => 8,
                    _ => 4,
                };
                Some(each * registers.count() as u32)
            }
        }
    }

    /// Its access of memory (it makes one at most), at `address`; `it`, as
    /// [`registers`](Self::registers) has it.
    pub(crate) fn memory(
        &self,
        it: Option<Condition>,
        address: u64,
    ) -> Option<MemoryAccess<Register>> {
        let e = self.effects();
        let has = |f: u32| e.flags & f != 0;
        if e.form == Form::None {
            return None;
        }
        let w = self.word();
        let mut access = match (has(flag::LOADS), has(flag::STORES)) {
            (true, _) => Access::READ,
            // (A store exclusive's: if it still has the monitor.)
            (_, true) if has(flag::ATOMIC) => Access::MAY_WRITE,
            (_, true) => Access::WRITE,
            // (A preload.)
            _ => Access::NONE,
        };
        if self.conditional(it) {
            access = when(access);
        }
        let size = self.memory_size();
        if e.form == Form::Literal {
            let label = specs(self.opcode).iter().find(|s| s.kind == Kind::Label)?;
            let at = Layout::of(label.param).target(w, address & !1, self.thumb());
            return Some(MemoryAccess::new(access, Base::Pc, at as i64, size));
        }
        let mut named = e.registers.iter().filter(|n| n.address);
        let base = self.expand(named.next()?).next()?;
        let index = named.next().and_then(|n| self.expand(n).next());
        // Its offset: a constant, or a register (shifted, subtracted).
        let mut constant = 0i64;
        let mut shift = (ShiftKind::Lsl, 0u8);
        let mut subtracted = false;
        for s in specs(self.opcode) {
            if !matches!(
                s.kind,
                Kind::Immediate | Kind::SignedImmediate | Kind::Shift | Kind::Subtract
            ) {
                continue;
            }
            match operand(s, w, 0, self.thumb()) {
                // (T32's index's shift; SRS's mode is no offset.)
                MachineOperand::Immediate(v) if index.is_some() => shift.1 = v as u8,
                MachineOperand::Immediate(v) if e.form != Form::Multiple => constant = v,
                MachineOperand::Shift(s) => shift = (s.kind, s.amount),
                MachineOperand::Subtract(s) => subtracted = s,
                _ => {}
            }
        }
        if has(flag::NEGATIVE) {
            constant = -constant;
        }
        if self.opcode == opcodes::TBH_T1 {
            shift.1 = 1;
        }
        let plain = !subtracted && (shift.0 == ShiftKind::Lsl || shift.1 == 0);
        let mut out = MemoryAccess::new(access, Base::Register(base), 0, size);
        out.implicit =
            e.form == Form::Multiple && e.registers.iter().any(|n| n.address && n.what == What::Sp);
        match (e.form, index) {
            (Form::Offset | Form::Pre, Some(register)) => {
                if plain {
                    out.index = Some(Index {
                        register,
                        extend: Extend::None,
                        shift: shift.1,
                    });
                } else {
                    out.base = Base::Unknown;
                }
            }
            (Form::Offset | Form::Pre, None) => out.displacement = constant,
            (Form::Post | Form::PostSize, Some(register)) => {
                out.update = Update::Post(if plain && shift.1 == 0 {
                    Offset::Register(register)
                } else {
                    Offset::Other
                });
            }
            (Form::Post, None) => out.update = Update::Post(Offset::Immediate(constant)),
            (Form::PostSize, None) => {
                out.update = Update::Post(Offset::Immediate(i64::from(size.unwrap_or(0))));
            }
            _ => self.multiple(&mut out, i64::from(size.unwrap_or(0))),
        }
        if e.form == Form::Pre && out.base != Base::Unknown {
            out.update = Update::Pre;
        }
        if out.base == Base::Register(Register::PC) {
            out.base = Base::Pc;
            out.displacement = (self.pc(address) as i64).wrapping_add(out.displacement);
            if out.index.is_none() {
                out.displacement &= 0xFFFF_FFFF;
            }
        }
        Some(out)
    }

    /// Where a load or store of several registers is, from its base, and
    /// how it writes the base back.
    fn multiple(&self, out: &mut MemoryAccess<Register>, size: i64) {
        let w = self.word();
        let (before, up) = if self.opcode.is_narrow() {
            // (PUSH is down, before; all others up, after.)
            let push = self.opcode == opcodes::PUSH_T1;
            (push, !push)
        } else {
            let (p, u) = (w >> 24 & 1 == 1, w >> 23 & 1 == 1);
            // (T32's RFE and SRS: IA's bits are 11, DB's 00.)
            if self.thumb() && self.effects().size == 8 {
                (!u, u)
            } else {
                (p, u)
            }
        };
        out.displacement = match (before, up) {
            (false, true) => 0,
            (true, true) => 4,
            (true, false) => -size,
            (false, false) => 4 - size,
        };
        if self.writes_back() {
            out.update = match (before, up) {
                (true, false) => Update::Pre,
                (_, true) => Update::Post(Offset::Immediate(size)),
                (false, false) => Update::Post(Offset::Immediate(-size)),
            };
        }
    }

    /// Its attributes.
    pub(crate) fn attributes(&self) -> Attributes {
        let mut a = Attributes::NONE;
        if self.breaks_should_be() {
            a |= Attributes::UNPREDICTABLE;
        }
        if matches!(
            self.opcode,
            opcodes::NOP_A1 | opcodes::NOP_T1 | opcodes::NOP_T2
        ) {
            a |= Attributes::NOP;
        }
        for (f, attribute) in [
            (flag::SYSTEM, Attributes::SYSTEM),
            (flag::BARRIER, Attributes::BARRIER),
            (flag::ATOMIC, Attributes::ATOMIC),
            (flag::PRIVILEGED, Attributes::PRIVILEGED),
            (flag::FLOATING_POINT, Attributes::FP_EXCEPTION),
            (flag::UNMODELED, Attributes::UNMODELED),
        ] {
            if self.effects().flags & f != 0 {
                a |= attribute;
            }
        }
        a
    }
}
