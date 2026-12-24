//! What 32-bit ARM's instructions compute ([`turbonop_isa::Assignments`]):
//! moves of registers and constants (MOVW and MOVT, a constant's halves),
//! arithmetic and logic of two operands, the addresses made from the PC
//! (ADR, `add r0, pc`), each register of a load or a store of one, two, or
//! several, the calls' links, and what is put in the PC. An instruction
//! under a condition computes nothing always: none.

use turbonop_isa::{
    Assignment, Base, BinaryOperator, Destination, Extend, Index, MemoryAccess, Term, Update, Value,
};

use crate::effects::{Compute, flag};
use crate::operand::{Kind, Layout, operand};
use crate::{
    Condition, EncodedInstruction, MachineOperand, Register, Shift, ShiftKind, opcodes, specs,
};

/// `value` to `r`: a register, or the PC (a jump).
fn to(r: Register, value: Value<Register>) -> Assignment<Register> {
    Assignment::new(
        if r == Register::PC {
            Destination::Pc
        } else {
            Destination::Register(r)
        },
        value,
    )
}

/// The registers an instruction loads or stores, one at a time.
struct Transfers<R> {
    registers: R,
    /// The next one's word; none: nothing's transferred.
    next: Option<MemoryAccess<Register>>,
    stores: bool,
    signed: bool,
    thumb_pc: u64,
}

impl<R: Iterator<Item = Register>> Iterator for Transfers<R> {
    type Item = Assignment<Register>;

    fn next(&mut self) -> Option<Assignment<Register>> {
        let m = self.next?;
        let r = self.registers.next()?;
        let size = m.size?;
        self.next = Some(MemoryAccess {
            displacement: m.displacement.wrapping_add(i64::from(size)),
            ..m
        });
        Some(if self.stores {
            let value = if r == Register::PC {
                Term::Address(self.thumb_pc)
            } else {
                Term::Register(r)
            };
            Assignment::new(Destination::Memory(m), Value::Term(value))
        } else {
            let a = to(r, Value::Load(m));
            if self.signed {
                a.sign_extended_from(8 * size as u8)
            } else {
                a
            }
        })
    }
}

impl EncodedInstruction {
    /// What it computes, at `address`; `it`, the condition an IT block
    /// gives it.
    pub(crate) fn computes(
        &self,
        it: Option<Condition>,
        address: u64,
    ) -> impl Iterator<Item = Assignment<Register>> + use<> {
        self.computed_when(!self.conditional(it), address)
    }

    /// What it computes, at `address`, if its condition holds.
    pub(crate) fn computes_if_run(
        &self,
        address: u64,
    ) -> impl Iterator<Item = Assignment<Register>> + use<> {
        self.computed_when(true, address)
    }

    /// What it computes, if it `always` does.
    fn computed_when(
        &self,
        always: bool,
        address: u64,
    ) -> impl Iterator<Item = Assignment<Register>> + use<> {
        let one = if always { self.computed(address) } else { None };
        let e = self.effects();
        let link = (always && e.flags & flag::LINKS != 0).then(|| {
            // (The Thumb bit is the return address's.)
            let next = (address & !1).wrapping_add(u64::from(self.size()));
            let next = (next | u64::from(self.thumb())) & 0xFFFF_FFFF;
            to(Register::LR, Value::Term(Term::Address(next)))
        });
        one.into_iter()
            .chain(link)
            .chain(self.transfers(always, address))
    }

    /// Its loads and stores of general-purpose registers.
    fn transfers(
        &self,
        always: bool,
        address: u64,
    ) -> impl Iterator<Item = Assignment<Register>> + use<> {
        let e = self.effects();
        let i = *self;
        let stores = e.compute == Compute::Store;
        let moves = always
            && matches!(
                e.compute,
                Compute::Load | Compute::LoadSigned | Compute::Store
            );
        let registers = e
            .registers
            .iter()
            .filter(move |n| !n.address && n.access == if stores { 1 } else { 2 })
            .flat_map(move |n| i.expand(n));
        let count = if moves { registers.clone().count() } else { 0 };
        let first = self
            .memory(None, address)
            .filter(|_| count > 0)
            .map(|m| MemoryAccess {
                size: m.size.map(|s| s / count as u32),
                // (After the access, the base is another's to say; before
                // it, it's in the address.)
                update: if count == 1 { m.update } else { Update::None },
                ..m
            });
        Transfers {
            registers,
            next: first,
            stores,
            signed: e.compute == Compute::LoadSigned,
            thumb_pc: self.pc(address),
        }
    }

    /// A register read, as an expression's term: the PC is the address it
    /// reads as.
    fn term(&self, r: Register, address: u64) -> Term<Register> {
        if r == Register::PC {
            Term::Address(self.pc(address))
        } else {
            Term::Register(r)
        }
    }

    /// The one value it computes, if it is always the one.
    fn computed(&self, address: u64) -> Option<Assignment<Register>> {
        use BinaryOperator as B;
        let e = self.effects();
        let w = self.word();
        let named = |access: u8| {
            e.registers
                .iter()
                .filter(move |n| n.access & access != 0)
                .filter_map(|n| self.expand(n).next())
        };
        let mut sources = named(1).map(|r| self.term(r, address));
        // Its constant, and its last register's shift.
        let mut constant = None;
        let mut shift = Shift::NONE;
        for s in specs(self.opcode) {
            match s.kind {
                Kind::Immediate | Kind::Shift => {}
                _ => continue,
            }
            match operand(s, w, 0, self.thumb()) {
                MachineOperand::Immediate(v) => constant = Some(v),
                MachineOperand::Shift(s) => shift = s,
                _ => {}
            }
        }
        if e.flags & flag::READS_CONDITIONS != 0 {
            // (RRX: the carry's.)
            return None;
        }
        // (Extensions' rotation, MUL's and the rest's fields: only what's
        // plain.)
        let rotated = specs(self.opcode)
            .iter()
            .any(|s| s.kind == Kind::Field && operand(s, w, 0, false) != MachineOperand::Field(0));
        let bits32 = |v: i64| i64::from(v as u32);
        if e.compute == Compute::Jump {
            return Some(Assignment::new(
                Destination::Pc,
                Value::Term(sources.next()?),
            ));
        }
        let d = match e.compute {
            Compute::None | Compute::Load | Compute::LoadSigned | Compute::Store => return None,
            _ => named(2).next()?,
        };
        let unshifted = shift.amount == 0;
        let binary = |op, a, b| Some(Value::Binary(op, a, b));
        let mut signed = None;
        let value = match e.compute {
            Compute::Address => {
                let label = specs(self.opcode).iter().find(|s| s.kind == Kind::Label)?;
                let at = Layout::of(label.param).target(w, address & !1, self.thumb());
                Value::Term(Term::Address(at))
            }
            Compute::MoveTop => Value::Insert {
                into: Term::Register(d),
                value: Term::Constant(constant?),
                offset: 16,
                width: 16,
            },
            Compute::Move => match (sources.next(), constant) {
                (Some(m), None) if self.shifts_by_constant() => {
                    // (LSL, LSR, ASR by a constant, as MOV's aliases.)
                    match (shift.kind, shift.amount) {
                        (_, 0) => Value::Term(m),
                        (ShiftKind::Lsl, n) => {
                            Value::Binary(B::ShiftLeft, m, Term::Constant(n.into()))
                        }
                        (ShiftKind::Lsr, n @ 1..=31) => {
                            Value::Binary(B::ShiftRightLogical, m, Term::Constant(n.into()))
                        }
                        (ShiftKind::Asr, n @ 1..=31) => {
                            Value::Binary(B::ShiftRightArithmetic, m, Term::Constant(n.into()))
                        }
                        _ => return None,
                    }
                }
                (None, Some(v)) => Value::Term(Term::Constant(v)),
                _ => return None,
            },
            Compute::MoveNot => match (sources.next(), constant) {
                (Some(m), _) if unshifted => Value::Binary(B::Xor, m, Term::Constant(0xFFFF_FFFF)),
                (None, Some(v)) => Value::Term(Term::Constant(bits32(!v))),
                _ => return None,
            },
            Compute::ZeroExtend(n) | Compute::SignExtend(n) if !rotated => {
                let m = sources.next()?;
                if matches!(e.compute, Compute::SignExtend(_)) {
                    signed = Some(n);
                    Value::Term(m)
                } else {
                    Value::Binary(B::And, m, Term::Constant((1 << n) - 1))
                }
            }
            _ => {
                let a = sources.next()?;
                let b = match sources.next() {
                    Some(m) => {
                        // (`add r0, r1, r2, lsl #2`: as `lea`.)
                        if e.compute == Compute::Add
                            && !unshifted
                            && shift.kind == ShiftKind::Lsl
                            && let Term::Register(register) = m
                        {
                            return Some(to(d, scaled(a, register, shift.amount)?));
                        }
                        if !unshifted {
                            return None;
                        }
                        m
                    }
                    None if self.shifts_by_constant() => Term::Constant(constant?),
                    None => return None,
                };
                let not = |t: Term<Register>| match t {
                    Term::Constant(v) => Some(Term::Constant(bits32(!v))),
                    _ => None,
                };
                match e.compute {
                    Compute::Add => binary(B::Add, a, b),
                    Compute::Subtract => binary(B::Subtract, a, b),
                    Compute::ReverseSubtract => binary(B::Subtract, b, a),
                    Compute::And => binary(B::And, a, b),
                    Compute::Or => binary(B::Or, a, b),
                    Compute::Xor => binary(B::Xor, a, b),
                    Compute::AndNot => binary(B::And, a, not(b)?),
                    Compute::OrNot => binary(B::Or, a, not(b)?),
                    Compute::Multiply => binary(B::Multiply, a, b),
                    _ => None,
                }?
            }
        };
        let out = to(d, value);
        Some(match signed {
            Some(n) => out.sign_extended_from(n),
            None => out,
        })
    }

    /// Whether its operands are all this reads: not shifted by a register.
    fn shifts_by_constant(&self) -> bool {
        !specs(self.opcode)
            .iter()
            .any(|s| s.kind == Kind::RegisterShift)
            && !matches!(
                self.opcode,
                opcodes::MOV_RR_T1_ASR
                    | opcodes::MOV_RR_T1_LSL
                    | opcodes::MOV_RR_T1_LSR
                    | opcodes::MOV_RR_T1_ROR
            )
    }
}

/// `a + (register << shift)`.
fn scaled(a: Term<Register>, register: Register, shift: u8) -> Option<Value<Register>> {
    let (base, displacement) = match a {
        Term::Register(r) => (Base::Register(r), 0),
        Term::Address(pc) => (Base::Pc, pc as i64),
        _ => return None,
    };
    let mut m = MemoryAccess::new(turbonop_isa::Access::NONE, base, displacement, None);
    m.index = Some(Index {
        register,
        extend: Extend::None,
        shift,
    });
    Some(Value::AddressOf(m))
}
