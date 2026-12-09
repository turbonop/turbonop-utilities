//! What x86's instructions compute ([`turbonop_isa::Assignments`]): `mov`
//! (registers, constants, loads, stores), `lea` (a RIP-relative one's
//! address resolved), the two-operand arithmetic with a register or a
//! constant (`xor` and `sub` of a register from itself: 0), `movzx`'s and
//! `movsxd`'s loads, `push` and `pop`, a call's pushed return address,
//! and the indirect jumps' and calls' targets. Flags, and the stack
//! pointer's updates, aren't listed.

use turbonop_isa::{Access, Assignment, BinaryOperator, Destination, MemoryAccess, Term, Value};

use crate::isa::memory_access;
use crate::{EncodedInstruction, Mnemonic, Operand, Register};

/// The most assignments one instruction has.
const MAX: usize = 2;

impl EncodedInstruction {
    /// What it computes, at `address` (see the module's documentation).
    pub fn assignments(&self, address: u64) -> impl Iterator<Item = Assignment<Register>> + use<> {
        use Mnemonic as M;
        let next = self.next_address(address);
        let ops = self.operands();
        let mut out = [None; MAX];
        let memory = |o: &Operand, access| match o {
            Operand::Memory(m) => Some(memory_access(m, access, false, next)),
            _ => None,
        };
        let term = |o: &Operand| -> Option<Term<Register>> {
            Some(match *o {
                Operand::Register(r) => Term::Register(r),
                Operand::Immediate(i) => Term::Constant(i.value.cast_signed()),
                _ => return None,
            })
        };
        // A value an operand's read as: a register's, a constant, or what
        // memory holds there.
        let value = |o: &Operand| -> Option<Value<Register>> {
            match o {
                Operand::Memory(_) => memory(o, Access::READ).map(Value::Load),
                _ => term(o).map(Value::Term),
            }
        };
        // A target's value: a register, or a load (`call [rip + x]`).
        let target = |o: &Operand| value(o).map(|v| Assignment::new(Destination::Pc, v));
        // The return address a call pushes, at its implicit push.
        let pushed = |v: Value<Register>| {
            self.memory_accesses(address)
                .find(|m| m.implicit && m.access.writes())
                .map(|m| Assignment::new(Destination::Memory(m), v))
        };
        let (first, second) = (ops.first(), ops.get(1));
        match (self.mnemonic(), first, second) {
            (M::Mov, Some(Operand::Register(d)), Some(s)) => {
                out[0] = value(s).map(|v| Assignment::new(Destination::Register(*d), v));
            }
            (M::Mov, Some(d @ Operand::Memory(_)), Some(s)) => {
                if let (Some(m), Some(t)) = (memory(d, Access::WRITE), term(s)) {
                    out[0] = Some(Assignment::new(Destination::Memory(m), Value::Term(t)));
                }
            }
            (M::Lea, Some(Operand::Register(d)), Some(s @ Operand::Memory(_))) => {
                out[0] = memory(s, Access::NONE).map(|m| {
                    let v = match m {
                        MemoryAccess {
                            base: turbonop_isa::Base::Pc,
                            index: None,
                            displacement,
                            ..
                        } => Value::Term(Term::Address(displacement.cast_unsigned())),
                        m => Value::AddressOf(m),
                    };
                    Assignment::new(Destination::Register(*d), v)
                });
            }
            (
                M::Add | M::Sub | M::And | M::Or | M::Xor,
                Some(Operand::Register(d)),
                Some(s @ (Operand::Register(_) | Operand::Immediate(_))),
            ) => {
                let v = match (self.mnemonic(), s) {
                    (M::Xor | M::Sub, Operand::Register(r)) if r == d => {
                        Value::Term(Term::Constant(0))
                    }
                    (m, s) => {
                        let operation = match m {
                            M::Add => BinaryOperator::Add,
                            M::Sub => BinaryOperator::Subtract,
                            M::And => BinaryOperator::And,
                            M::Or => BinaryOperator::Or,
                            _ => BinaryOperator::Xor,
                        };
                        match term(s) {
                            Some(t) => Value::Binary(operation, Term::Register(*d), t),
                            None => return out.into_iter().flatten(),
                        }
                    }
                };
                out[0] = Some(Assignment::new(Destination::Register(*d), v));
            }
            (M::Movzx, Some(Operand::Register(d)), Some(s @ Operand::Memory(_))) => {
                out[0] = memory(s, Access::READ)
                    .map(|m| Assignment::new(Destination::Register(*d), Value::Load(m)));
            }
            (M::Movsxd, Some(Operand::Register(d)), Some(s @ Operand::Memory(_))) => {
                out[0] = memory(s, Access::READ).map(|m| {
                    Assignment::new(Destination::Register(*d), Value::Load(m))
                        .sign_extended_from(32)
                });
            }
            (M::Push, Some(s), _) => {
                if let Some(t) = term(s) {
                    out[0] = pushed(Value::Term(t));
                }
            }
            (M::Pop, Some(Operand::Register(d)), _) => {
                out[0] = self
                    .memory_accesses(address)
                    .find(|m| m.implicit && m.access.reads())
                    .map(|m| Assignment::new(Destination::Register(*d), Value::Load(m)));
            }
            (M::Call, Some(o), _) => {
                out[0] = pushed(Value::Term(Term::Address(next)));
                if !matches!(o, Operand::Relative(_) | Operand::Absolute(_)) {
                    out[1] = target(o);
                }
            }
            (M::Jmp, Some(o), _) if !matches!(o, Operand::Relative(_) | Operand::Absolute(_)) => {
                out[0] = target(o);
            }
            _ => {}
        }
        out.into_iter().flatten()
    }
}
