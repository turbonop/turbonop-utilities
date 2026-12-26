//! What ARM64's instructions compute ([`turbonop_isa::Assignments`]): the
//! address-forming ones (`adrp`, `adr`), immediate arithmetic (`add`,
//! `sub`), moves of constants and registers (`movz`, `movn`, `mov`'s
//! `orr`), the integer loads and stores, and the calls' links and the
//! indirect branches' targets. Register 31 is the stack pointer or the
//! zero register as each encoding has it; the zero register read is 0,
//! and written is no assignment.

use turbonop_isa::{Assignment, BinaryOperator, Destination, Term, Value};

use crate::access::Register;
use crate::{EncodedInstruction, opcodes as op};

/// The most assignments one instruction has.
const MAX: usize = 2;

/// How register 31 reads in a field.
#[derive(Clone, Copy)]
enum Thirty1 {
    StackPointer,
    Zero,
}

/// The register a 5-bit field names, in 64 bits or 32.
fn register(field: u32, wide: bool, thirty1: Thirty1) -> Register {
    #[allow(clippy::cast_possible_truncation)] // (5 bits.)
    let n = (field & 31) as u8;
    match (n, wide, thirty1) {
        (31, true, Thirty1::StackPointer) => Register::Sp,
        (31, false, Thirty1::StackPointer) => Register::Wsp,
        (31, true, Thirty1::Zero) => Register::Xzr,
        (31, false, Thirty1::Zero) => Register::Wzr,
        (n, true, _) => Register::X(n),
        (n, false, _) => Register::W(n),
    }
}

fn is_zero(r: Register) -> bool {
    matches!(r, Register::Xzr | Register::Wzr)
}

/// A register read: the zero register is the constant 0.
fn read(r: Register) -> Term<Register> {
    if is_zero(r) {
        Term::Constant(0)
    } else {
        Term::Register(r)
    }
}

/// `value` to `r`, unless `r` is the zero register.
fn to(r: Register, value: Value<Register>) -> Option<Assignment<Register>> {
    (!is_zero(r)).then(|| Assignment::new(Destination::Register(r), value))
}

impl EncodedInstruction {
    /// What it computes, at `address` (see the module's documentation).
    pub fn assignments(&self, address: u64) -> impl Iterator<Item = Assignment<Register>> + use<> {
        let w = self.word();
        let mut out = [None; MAX];
        let rd = |wide, thirty1| register(w, wide, thirty1);
        let rn = |wide, thirty1| register(w >> 5, wide, thirty1);
        let rm = |wide| register(w >> 16, wide, Thirty1::Zero);
        let imm12 = || {
            let shift = if (w >> 22) & 1 == 1 { 12 } else { 0 };
            i64::from((w >> 10) & 0xFFF) << shift
        };
        // (movz's and movn's 16 bits, at their halfword.)
        let wide_immediate = || u64::from((w >> 5) & 0xFFFF) << (16 * ((w >> 21) & 3));
        let link = Assignment::new(
            Destination::Register(Register::X(30)),
            Value::Term(Term::Address(address.wrapping_add(4))),
        );
        let opcode = self.opcode();
        match opcode {
            op::ADRP_ONLY_PCRELADDR | op::ADR_ONLY_PCRELADDR => {
                // (immhi:immlo, 21 bits signed: bytes, or 4 KiB pages.)
                let imm = (i64::from(((w >> 5) & 0x7_FFFF) << 2 | ((w >> 29) & 3)) << 43) >> 43;
                let at = if opcode == op::ADRP_ONLY_PCRELADDR {
                    (address & !0xFFF).wrapping_add_signed(imm << 12)
                } else {
                    address.wrapping_add_signed(imm)
                };
                // (`adrp`'s page: an upper part; `adr`'s, an address.)
                let term = if opcode == op::ADRP_ONLY_PCRELADDR {
                    Term::UpperPart(at)
                } else {
                    Term::Address(at)
                };
                out[0] = to(rd(true, Thirty1::Zero), Value::Term(term));
            }
            op::ADD_64_ADDSUB_IMM
            | op::MOV_ADD_64_ADDSUB_IMM
            | op::ADD_32_ADDSUB_IMM
            | op::MOV_ADD_32_ADDSUB_IMM
            | op::SUB_64_ADDSUB_IMM
            | op::SUB_32_ADDSUB_IMM => {
                let wide = w >> 31 == 1;
                let operation = if (w >> 30) & 1 == 1 {
                    BinaryOperator::Subtract
                } else {
                    BinaryOperator::Add
                };
                let n = Term::Register(rn(wide, Thirty1::StackPointer));
                // (`mov` to or from SP is a copy; `add x0, x0, #0`, an
                // addition: `adrp`'s page completed, a page-aligned
                // object's address.)
                let copy = matches!(
                    opcode,
                    op::MOV_ADD_64_ADDSUB_IMM | op::MOV_ADD_32_ADDSUB_IMM
                );
                let value = match imm12() {
                    0 if copy => Value::Term(n),
                    k => Value::Binary(operation, n, Term::Constant(k)),
                };
                out[0] = to(rd(wide, Thirty1::StackPointer), value);
            }
            op::MOVZ_64_MOVEWIDE | op::MOV_MOVZ_64_MOVEWIDE => {
                out[0] = to(
                    rd(true, Thirty1::Zero),
                    Value::Term(Term::Constant(wide_immediate().cast_signed())),
                );
            }
            op::MOVZ_32_MOVEWIDE | op::MOV_MOVZ_32_MOVEWIDE => {
                out[0] = to(
                    rd(false, Thirty1::Zero),
                    Value::Term(Term::Constant(wide_immediate().cast_signed())),
                );
            }
            op::MOVN_64_MOVEWIDE | op::MOV_MOVN_64_MOVEWIDE => {
                out[0] = to(
                    rd(true, Thirty1::Zero),
                    Value::Term(Term::Constant((!wide_immediate()).cast_signed())),
                );
            }
            // (Unshifted: `mov xd, xm` is `orr xd, xzr, xm`.)
            op::ORR_64_LOG_SHIFT
            | op::MOV_ORR_64_LOG_SHIFT
            | op::ORR_32_LOG_SHIFT
            | op::MOV_ORR_32_LOG_SHIFT
                if (w >> 10) & 0x3F == 0 && (w >> 22) & 3 == 0 =>
            {
                let wide = w >> 31 == 1;
                let (n, m) = (read(rn(wide, Thirty1::Zero)), read(rm(wide)));
                let value = match (n, m) {
                    (Term::Constant(0), t) | (t, Term::Constant(0)) => Value::Term(t),
                    (n, m) => Value::Binary(BinaryOperator::Or, n, m),
                };
                out[0] = to(rd(wide, Thirty1::Zero), value);
            }
            op::LDR_64_LDST_POS
            | op::LDR_64_LOADLIT
            | op::LDR_32_LDST_POS
            | op::LDR_32_LOADLIT
            | op::LDRSW_64_LDST_POS => {
                let wide = !matches!(opcode, op::LDR_32_LDST_POS | op::LDR_32_LOADLIT);
                if let Some(m) = self.memory_accesses(address).next() {
                    out[0] = to(rd(wide, Thirty1::Zero), Value::Load(m)).map(|a| {
                        if opcode == op::LDRSW_64_LDST_POS {
                            a.sign_extended_from(32)
                        } else {
                            a
                        }
                    });
                }
            }
            op::STR_64_LDST_POS
            | op::STR_32_LDST_POS
            | op::STUR_64_LDST_UNSCALED
            | op::STUR_32_LDST_UNSCALED => {
                let wide = matches!(opcode, op::STR_64_LDST_POS | op::STUR_64_LDST_UNSCALED);
                if let Some(m) = self.memory_accesses(address).next() {
                    out[0] = Some(Assignment::new(
                        Destination::Memory(m),
                        Value::Term(read(rd(wide, Thirty1::Zero))),
                    ));
                }
            }
            // (Two stores, one after the other in memory.)
            op::STP_64_LDSTPAIR_OFF | op::STP_32_LDSTPAIR_OFF => {
                let wide = opcode == op::STP_64_LDSTPAIR_OFF;
                let size: u32 = if wide { 8 } else { 4 };
                if let Some(mut m) = self.memory_accesses(address).next() {
                    m.size = Some(size);
                    let store = |m, field| {
                        let r = register(field, wide, Thirty1::Zero);
                        Assignment::new(Destination::Memory(m), Value::Term(read(r)))
                    };
                    let first = store(m, w);
                    m.displacement = m.displacement.wrapping_add(i64::from(size));
                    out = [Some(first), Some(store(m, w >> 10))];
                }
            }
            op::BL_ONLY_BRANCH_IMM => out[0] = Some(link),
            op::BLR_64_BRANCH_REG | op::BR_64_BRANCH_REG => {
                let target =
                    Assignment::new(Destination::Pc, Value::Term(read(rn(true, Thirty1::Zero))));
                if opcode == op::BLR_64_BRANCH_REG {
                    out = [Some(link), Some(target)];
                } else {
                    out[0] = Some(target);
                }
            }
            _ => {}
        }
        out.into_iter().flatten()
    }
}
