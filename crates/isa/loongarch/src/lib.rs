//! LoongArch instruction decoding: what LLVM's disassembler decodes (LA32
//! and LA64's base, the F and D floating point instructions, the LSX and
//! LASX vector extensions, LVZ's virtualization instructions, LBT's binary
//! translation ones, and LA v1.1's and v1.2's additions), from LLVM's
//! TableGen records (see `tools/loongarch/extract.py`, which writes
//! `tables.rs`, and `turbonop-tablegen`, which decodes by them).
//!
//! [`decode`] finds the instruction a 32-bit word is, as LLVM does; LA64's
//! own instructions (`ld.d`, `add.d`, ...) only with [`Features::standard`]
//! (LLVM decodes the others' with none of their features on).
//! [`format`] writes it as LLVM's disassembler does (aliases: `nop`,
//! `move`, `ret`, `jr`, `bltz`, ...). Neither panics.
//!
//! It encodes too ([`turbonop_isa::Encode`]): a [`MachineInstruction`]
//! (an opcode, its operands, a branch's target or a PC-relative
//! instruction's address a [`turbonop_isa::Reference`]) encodes to its
//! word, canonically (as llvm-mc does) or, from a decoded one, exactly. An
//! [`EncodedInstruction`] is its bytes and its instruction (6 bytes); its
//! operands are decoded when asked.

#![no_std]

extern crate alloc;

#[path = "generated/tables.rs"]
mod tables;

mod encode;
pub mod format;
mod isa;

pub use encode::{Field, MachineInstruction};
pub use isa::{LoongArch, Register, Syntax};
pub use tables::{feature_ids, opcodes, operand_names};
pub use turbonop_isa::DecodeError;
pub use turbonop_tablegen::encode::{MachineOperand, MachineOperands};
pub use turbonop_tablegen::{Inst, Op, Operand, Reg};

turbonop_tablegen::numbers!();

/// A decoded instruction: its bytes and which instruction they are; its
/// operands are decoded from its bytes when asked
/// ([`EncodedInstruction::decoded`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodedInstruction {
    bytes: [u8; 4],
    index: u16,
}

const _: () = assert!(core::mem::size_of::<EncodedInstruction>() == 6);

impl EncodedInstruction {
    /// Which instruction it is.
    #[inline]
    pub fn opcode(&self) -> Opcode {
        Opcode(self.index)
    }

    /// Its bytes, as encoded.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// How many bytes it is: 4.
    #[inline]
    pub fn size(&self) -> u8 {
        4
    }

    /// Its word.
    #[inline]
    pub fn word(&self) -> u32 {
        u32::from_le_bytes(self.bytes)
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
            u64::from(self.word()),
            4,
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

    /// Its name in LLVM's records (`ADD_W`).
    pub fn name(self) -> &'static str {
        tables::TARGET.instructions[usize::from(self.0)].name()
    }

    /// Its mnemonic, as LLVM's syntax writes it.
    pub fn mnemonic(self) -> &'static str {
        let asm = tables::TARGET.instructions[usize::from(self.0)].asm();
        asm.split(['\t', ' ']).next().unwrap_or(asm)
    }
}

/// The integer registers' file.
pub const R: u8 = 0;
/// The floating point registers' file (32- and 64-bit views alike).
pub const F: u8 = 1;
/// LSX's 128-bit vector registers' file.
pub const VR: u8 = 2;
/// LASX's 256-bit vector registers' file.
pub const XR: u8 = 3;
/// The condition flag registers' file (`$fcc0` to `$fcc7`).
pub const FCC: u8 = 4;
/// The floating point control and status registers' file.
pub const FCSR: u8 = 5;
/// LBT's scratch registers' file.
pub const SCR: u8 = 6;

/// Integer register `n` (`$r0` to `$r31`).
pub const fn r(n: u8) -> Reg {
    Reg::new(R, n)
}

/// The return address register, `$ra` (`$r1`).
pub const RA: Reg = r(1);
/// The stack pointer, `$sp` (`$r3`).
pub const SP: Reg = r(3);

/// An integer register's number, if `reg` is one.
pub fn gpr(reg: Reg) -> Option<u8> {
    (reg.file == R).then_some(reg.n)
}

/// An operand's integer register's number, if it's one.
pub fn gpr_of(o: Operand) -> Option<u8> {
    o.reg().and_then(gpr)
}

/// The most operands an instruction has.
pub const MAX_OPERANDS: usize = turbonop_tablegen::MAX_OPERANDS;

/// A set of features: what an image's code may use. Of LLVM's, only
/// `64bit` changes what decodes (its disassembler checks no other).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Features(turbonop_tablegen::Features);

impl Features {
    /// The standard extensions': LA32's, or (`la64`) LA64's (LA32's and
    /// LA64's own instructions).
    pub fn standard(la64: bool) -> Self {
        let mut f = Self::of(&["32bit", "f", "d", "lsx", "lasx", "lvz", "lbt"]);
        if la64 {
            f.0.extend(&Self::of(&["64bit"]).0);
        }
        f
    }

    /// The features named (as LLVM names them), and what they imply.
    /// Names it doesn't know are left out.
    pub fn of(names: &[&str]) -> Self {
        Self(turbonop_tablegen::Features::of(&tables::TARGET, names))
    }

    /// Whether a feature named so (as LLVM names it: input's) is on;
    /// [`Features::has`] asks by number.
    pub fn contains(&self, name: &str) -> bool {
        self.0.contains(&tables::TARGET, name)
    }

    /// Whether feature `f` is on.
    #[inline]
    pub fn has(&self, f: FeatureId) -> bool {
        self.0.has(usize::from(f.0))
    }

    /// Whether the code is LA64's.
    #[inline]
    pub fn is_64_bit(&self) -> bool {
        self.has(feature_ids::_64BIT)
    }
}

/// The instruction at the start of `bytes` (a little-endian word), with
/// `features` on.
///
/// # Errors
///
/// [`DecodeError::Truncated`]: `bytes` is shorter than a word;
/// [`DecodeError::Undefined`]: no instruction (with `features` on) is
/// encoded so.
pub fn decode(bytes: &[u8], features: &Features) -> Result<EncodedInstruction, DecodeError> {
    let b = bytes
        .first_chunk::<4>()
        .ok_or(DecodeError::Truncated { needed: 4 })?;
    let w = u64::from(u32::from_le_bytes(*b));
    let t = &tables::TARGET;
    let index = turbonop_tablegen::decode_index(t, w, 4, &features.0, false, false)
        .ok_or(DecodeError::Undefined)?;
    // `ud` is `amswap.w` with rk 1 and rd rj: otherwise it's `amswap.w`
    // (as LLVM's DecodeAMOrUDInstruction decides, whatever the features).
    let index = if index == opcodes::UD.0 && (w >> 5) & 31 != w & 31 {
        if !turbonop_tablegen::decodes_as(t, opcodes::AMSWAP_W.0, w, false, false) {
            return Err(DecodeError::Undefined);
        }
        opcodes::AMSWAP_W.0
    } else {
        index
    };
    Ok(EncodedInstruction { bytes: *b, index })
}

/// Where a branch goes, if `i` is one with a target (`b`, `bl`, `beq`,
/// `beqz`, `bceqz`, ...; not `jirl`): its address plus its offset.
pub fn branch_target(i: &EncodedInstruction, address: u64) -> Option<u64> {
    let t = &tables::TARGET;
    let k = i.inst().ops.iter().position(|op| {
        t.kinds
            .get(usize::from(op.kind))
            .is_some_and(|kind| kind.print == turbonop_tablegen::Print::Branch)
    })?;
    let mut d = blank();
    i.decoded_into(&mut d);
    let off = d.operands().get(k)?.imm()?;
    Some(address.wrapping_add_signed(off))
}

/// [`branch_target`] of an instruction decoded.
pub(crate) fn branch_target_of(i: &turbonop_tablegen::Instruction, address: u64) -> Option<u64> {
    let t = i.target();
    i.inst().ops.iter().enumerate().find_map(|(k, op)| {
        let kind = t.kinds.get(usize::from(op.kind))?;
        if kind.print != turbonop_tablegen::Print::Branch {
            return None;
        }
        let off = i.operands().get(k)?.imm()?;
        Some(address.wrapping_add_signed(off))
    })
}

/// Whether its operands decoded by the fast path are those the checked one
/// gives (for tests).
#[doc(hidden)]
#[must_use]
pub fn redecodes_faithfully(i: &EncodedInstruction) -> bool {
    turbonop_tablegen::redecodes_as_decoded(&tables::TARGET, i.index, u64::from(i.word()), 4)
}
