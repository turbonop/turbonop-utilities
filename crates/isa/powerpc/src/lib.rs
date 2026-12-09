//! PowerPC instruction decoding: what LLVM's disassembler decodes for the
//! CPU llvm-objdump takes PowerPC code to be for (`future`: 32- and 64-bit
//! instructions, Altivec, VSX, ISA 3.1's prefixed instructions, MMA, and
//! what follows them; not SPE's or BookE's), from LLVM's TableGen records
//! (see `tools/powerpc/extract.py`, which writes `tables.rs`, and
//! `turbonop-tablegen`, which decodes by them).
//!
//! [`decode`] finds the instruction at an address, big- or little-endian:
//! a prefixed (8-byte) one first, as LLVM does, then a 4-byte one.
//! [`format`] writes it as llvm-objdump does (aliases: `li`, `mr`, `blr`,
//! `bt`, `mflr`, ...; and those LLVM's printer writes by hand: `slwi`,
//! `srwi`, `sldi`, `dcbt`, `dcbf`). Neither panics.
//!
//! It encodes too ([`turbonop_isa::Encode`]): a [`MachineInstruction`]
//! (an opcode, its operands, a branch's target or a prefixed PC-relative
//! instruction's address a [`turbonop_isa::Reference`]) encodes to its
//! bytes in either byte order, canonically (as llvm-mc does) or, from a
//! decoded one, exactly. An [`EncodedInstruction`] is its bytes, its
//! instruction, and its byte order (12 bytes); its operands are decoded
//! when asked.

#![no_std]

extern crate alloc;

#[path = "generated/tables.rs"]
mod tables;

mod encode;
pub mod format;
mod isa;

pub use encode::{Field, MachineInstruction};
pub use isa::{PowerPc, Register, Syntax};
pub use tables::{feature_ids, groups, opcodes, operand_names};
pub use turbonop_isa::DecodeError;
pub use turbonop_tablegen::encode::{MachineOperand, MachineOperands};
pub use turbonop_tablegen::{Inst, Op, Operand, Reg};

turbonop_tablegen::numbers!();

/// A decoded instruction: its bytes (4, or a prefixed one's 8), which
/// instruction they are, and their byte order; its operands are decoded
/// from its bytes when asked ([`EncodedInstruction::decoded`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodedInstruction {
    bytes: [u8; 8],
    index: u16,
    size: u8,
    big: bool,
}

const _: () = assert!(core::mem::size_of::<EncodedInstruction>() == 12);

impl EncodedInstruction {
    /// Which instruction it is.
    #[inline]
    pub fn opcode(&self) -> Opcode {
        Opcode(self.index)
    }

    /// Its bytes, as encoded (in the code's byte order).
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.size)]
    }

    /// How many bytes it is: 4, or a prefixed one's 8.
    #[inline]
    pub fn size(&self) -> u8 {
        self.size
    }

    /// Whether its words are big-endian.
    #[inline]
    pub fn is_big_endian(&self) -> bool {
        self.big
    }

    /// Its encoding: its word, or a prefixed one's prefix (the high word)
    /// and suffix.
    #[inline]
    pub fn word(&self) -> u64 {
        let word = |at: usize| {
            let b = [
                self.bytes[at],
                self.bytes[at + 1],
                self.bytes[at + 2],
                self.bytes[at + 3],
            ];
            u64::from(if self.big {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            })
        };
        if self.size == 8 {
            word(0) << 32 | word(4)
        } else {
            word(0)
        }
    }

    /// Its description in the tables.
    #[inline]
    pub fn inst(&self) -> &'static Inst {
        &tables::TARGET.instructions[usize::from(self.index)]
    }

    /// It decoded: its operands, and the tables' description.
    #[inline]
    pub fn decoded(&self) -> turbonop_tablegen::Instruction {
        let mut d = blank();
        self.decoded_into(&mut d);
        d
    }

    /// It decoded, into `d` (no copy made of it: what queries use).
    #[inline]
    pub fn decoded_into(&self, d: &mut turbonop_tablegen::Instruction) {
        turbonop_tablegen::redecode_into(
            d,
            &tables::TARGET,
            self.index,
            self.word(),
            self.size,
            None,
        );
    }

    /// Its operand named `name`, if it has one.
    #[inline]
    pub fn operand(&self, name: OperandName) -> Option<Operand> {
        let mut d = blank();
        self.decoded_into(&mut d);
        d.operand(name.0)
    }

    /// Its group (how control leaves it), if it's in one.
    #[inline]
    pub fn group(&self) -> Option<Group> {
        let g = self.inst().group;
        (g != 0).then_some(Group(g))
    }
}

/// An instruction of the tables, no operands yet (for
/// [`EncodedInstruction::decoded_into`]).
#[inline]
pub(crate) fn blank() -> turbonop_tablegen::Instruction {
    turbonop_tablegen::Instruction::empty(&tables::TARGET)
}

impl Opcode {
    /// The opcode numbered `index` (a [`turbonop_isa::Opcode::index`]), if
    /// one is.
    pub fn from_index(index: u16) -> Option<Opcode> {
        (usize::from(index) < tables::TARGET.instructions.len()).then_some(Opcode(index))
    }

    /// Its name in LLVM's records (`LWZ`).
    pub fn name(self) -> &'static str {
        tables::TARGET.instructions[usize::from(self.0)].name()
    }

    /// Its mnemonic, as LLVM's syntax writes it.
    pub fn mnemonic(self) -> &'static str {
        let asm = tables::TARGET.instructions[usize::from(self.0)].asm();
        asm.split(['\t', ' ']).next().unwrap_or(asm)
    }
}

/// The register files (as the tables number them).
pub mod files {
    /// The GPRs (32- and 64-bit alike; `r0` read as 0 too).
    pub const R: u8 = 0;
    /// The 64 VSX registers: the FPRs 0 to 31, Altivec's 32 to 63.
    pub const VS: u8 = 1;
    /// The condition register's fields (`cr0` to `cr7`).
    pub const CR: u8 = 2;
    /// The condition register's bits (0 to 31).
    pub const CRBIT: u8 = 3;
    /// FPR pairs, by their first.
    pub const FP: u8 = 4;
    /// VSX register pairs (`vsp0`: 0 and 1).
    pub const VSP: u8 = 5;
    /// MMA's accumulators.
    pub const ACC: u8 = 6;
    /// The wide accumulators, and their high halves.
    pub const WACC: u8 = 7;
    pub const WACC_HI: u8 = 8;
    /// The dense math registers, their row pairs, pairs, and rows.
    pub const DMR: u8 = 9;
    pub const DMRROWP: u8 = 10;
    pub const DMRP: u8 = 11;
    pub const DMRROW: u8 = 12;
}

/// GPR `n` (`r0` to `r31`).
pub const fn r(n: u8) -> Reg {
    Reg::new(files::R, n)
}

/// A GPR's number, if `reg` is one.
pub fn gpr(reg: Reg) -> Option<u8> {
    // (`ZERO`, r0 read as 0, as r0.)
    (reg.file == files::R).then_some(if reg.is_zero_gpr() { 0 } else { reg.n })
}

/// `ZERO`'s number in the GPRs' file: r0 read as 0 (where an operand's
/// class says: RA's in `addi`, a base's), not a read of r0.
pub const ZERO: u8 = 32;

/// Whether a register is `ZERO`.
trait ZeroGpr {
    fn is_zero_gpr(&self) -> bool;
}

impl ZeroGpr for Reg {
    fn is_zero_gpr(&self) -> bool {
        self.file == files::R && self.n == ZERO
    }
}

/// An operand's GPR's number, if it's one.
pub fn gpr_of(o: Operand) -> Option<u8> {
    o.reg().and_then(gpr)
}

/// The most operands an instruction has.
pub const MAX_OPERANDS: usize = turbonop_tablegen::MAX_OPERANDS;

/// The features code may use, and whether it is 64-bit code (whose
/// branch targets don't wrap at 32 bits).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Features {
    set: turbonop_tablegen::Features,
    ppc64: bool,
}

impl Features {
    /// The features of LLVM's `future` CPU (as llvm-objdump takes PowerPC
    /// code), for 64-bit code (`ppc64`) or 32-bit.
    pub fn standard(ppc64: bool) -> Self {
        let mut f = Self::of(tables::FUTURE, ppc64);
        if ppc64 {
            f.set.add_named(&tables::TARGET, "64bit");
        }
        f
    }

    /// The features named (as LLVM names them), and what they imply.
    /// Names it doesn't know are left out.
    pub fn of(names: &[&str], ppc64: bool) -> Self {
        Self {
            set: turbonop_tablegen::Features::of(&tables::TARGET, names),
            ppc64,
        }
    }

    /// Whether a feature named so (as LLVM names it: input's) is on;
    /// [`Features::has`] asks by number.
    pub fn contains(&self, name: &str) -> bool {
        self.set.contains(&tables::TARGET, name)
    }

    /// Whether feature `f` is on.
    #[inline]
    pub fn has(&self, f: FeatureId) -> bool {
        self.set.has(usize::from(f.0))
    }

    /// Whether the code is 64-bit.
    pub fn is_64_bit(&self) -> bool {
        self.ppc64
    }
}

/// The instruction at the start of `bytes`, its words big-endian (`big`)
/// or little-endian, with `features` on: a prefixed instruction (a prefix
/// word, then its suffix) if the prefixed instructions are on and it is
/// one, else a word's.
///
/// # Errors
///
/// [`DecodeError::Truncated`]: `bytes` is shorter than a word (or a
/// prefix's two); [`DecodeError::Undefined`]: no instruction (with
/// `features` on) is encoded so.
pub fn decode(
    bytes: &[u8],
    big: bool,
    features: &Features,
) -> Result<EncodedInstruction, DecodeError> {
    let word = |at: usize| -> Option<u64> {
        let b: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
        Some(u64::from(if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }))
    };
    let t = &tables::TARGET;
    let first = word(0).ok_or(DecodeError::Truncated { needed: 4 })?;
    let with = |index: u16, size: u8| {
        let mut b = [0; 8];
        let n = usize::from(size);
        b[..n].copy_from_slice(&bytes[..n]);
        EncodedInstruction {
            bytes: b,
            index,
            size,
            big,
        }
    };
    // (A prefix's primary opcode is 1.)
    if first >> 26 == 1 && features.has(feature_ids::PREFIX_INSTRS) {
        let second = word(4).ok_or(DecodeError::Truncated { needed: 8 })?;
        if let Some(index) =
            turbonop_tablegen::decode_index(t, first << 32 | second, 8, &features.set, false, false)
        {
            return Ok(with(index, 8));
        }
    }
    turbonop_tablegen::decode_index(t, first, 4, &features.set, false, false)
        .map(|index| with(index, 4))
        .ok_or(DecodeError::Undefined)
}

/// Where a branch goes, if `i` is one with a target (`b`, `bl`, `bc`,
/// `bdnz`, ...; not `blr` or `bctr`): its address plus its offset, or its
/// absolute target (`ba`, `bla`, `bca`).
pub fn branch_target(i: &EncodedInstruction, address: u64, features: &Features) -> Option<u64> {
    let t = &tables::TARGET;
    // (Only an instruction with a target operand: decoded only then.)
    if !i.inst().ops.iter().any(|op| {
        t.kinds.get(usize::from(op.kind)).is_some_and(|kind| {
            matches!(
                kind.print,
                turbonop_tablegen::Print::Branch | turbonop_tablegen::Print::AbsBranch
            )
        })
    }) {
        return None;
    }
    let mut d = blank();
    i.decoded_into(&mut d);
    branch_target_of(&d, address, features)
}

/// [`branch_target`] of an instruction decoded.
pub(crate) fn branch_target_of(
    i: &turbonop_tablegen::Instruction,
    address: u64,
    features: &Features,
) -> Option<u64> {
    let t = i.target();
    i.inst().ops.iter().enumerate().find_map(|(k, op)| {
        let kind = t.kinds.get(usize::from(op.kind))?;
        let to = match kind.print {
            turbonop_tablegen::Print::Branch => {
                address.wrapping_add_signed(i.operands().get(k)?.imm()?)
            }
            turbonop_tablegen::Print::AbsBranch => i.operands().get(k)?.imm()?.cast_unsigned(),
            _ => return None,
        };
        Some(if features.is_64_bit() {
            to
        } else {
            to & 0xFFFF_FFFF
        })
    })
}

/// A displacement memory operand's displacement and base register (`8(1)`:
/// 8 and r1; a load's, a store's, a prefixed one's), if `i` has one.
pub fn memory(i: &EncodedInstruction) -> Option<(i64, Reg)> {
    let t = &tables::TARGET;
    let k = i.inst().ops.iter().position(|op| {
        t.kinds
            .get(usize::from(op.kind))
            .is_some_and(|kind| kind.print == turbonop_tablegen::Print::MemRegImm)
    })?;
    let mut d = crate::blank();
    i.decoded_into(&mut d);
    let i = d;
    let ops = i.operands();
    Some((ops.get(k)?.imm()?, ops.get(k + 1)?.reg()?))
}

/// The register class of `i`'s operand `k`, by name (`GPRC`, `VSRC`, ...;
/// empty for an immediate).
pub fn class_of(i: &EncodedInstruction, k: usize) -> &'static str {
    class_of_inst(i.inst(), k)
}

/// [`class_of`] of an instruction decoded.
pub(crate) fn class_of_decoded(i: &turbonop_tablegen::Instruction, k: usize) -> &'static str {
    class_of_inst(i.inst(), k)
}

fn class_of_inst(inst: &Inst, k: usize) -> &'static str {
    let t = &tables::TARGET;
    inst.ops
        .get(k)
        .and_then(|o| t.kinds.get(usize::from(o.kind)))
        .and_then(|kind| kind.class)
        .and_then(|c| t.classes.get(usize::from(c)))
        .map_or("", |c| c.name)
}

/// Whether its operands decoded by the fast path are those the checked one
/// gives (for tests).
#[doc(hidden)]
#[must_use]
pub fn redecodes_faithfully(i: &EncodedInstruction) -> bool {
    turbonop_tablegen::redecodes_as_decoded(&tables::TARGET, i.index, i.word(), i.size)
}
