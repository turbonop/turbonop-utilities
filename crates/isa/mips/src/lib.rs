//! MIPS instruction decoding: what LLVM's disassembler decodes in MIPS's
//! standard encoding (MIPS I to MIPS64 Release 6, with MSA, the DSP ASE,
//! the virtualization and microcontroller ASEs, and Cavium's Octeon
//! instructions) and in microMIPS's (its 16- and 32-bit instructions, and
//! Release 6's), from LLVM's TableGen records (see `tools/mips/extract.py`,
//! which writes `tables.rs` and `micromips.rs`, and `turbonop-tablegen`,
//! which decodes by them). MIPS16 code, which LLVM doesn't decode, isn't.
//!
//! [`decode`] finds the instruction a word is, big- or little-endian, as
//! LLVM does: its decoder tables in the order it tries them, each with the
//! features it needs (Release 6's, 64-bit's, Octeon's); and, as LLVM's
//! decoder does by hand, Release 6's compact branches by their fields, and
//! `dext` and `dins` by their sizes. With `micromips` on, it decodes
//! microMIPS code ([`decode_micromips`]). [`format`] writes it as LLVM does
//! (aliases: `nop`, `move`, `b`, `beqz`, `jr`, `not`, ...). Neither panics.
//!
//! It encodes too ([`turbonop_isa::Encode`]): a [`MachineInstruction`]
//! (an opcode, its operands, a branch's or jump's target a
//! [`turbonop_isa::Reference`]; a delay slot is the next machine
//! instruction) encodes to its bytes, canonically (as llvm-mc does) or,
//! from a decoded one, exactly; `dext`, `dins`, and microMIPS R6's compact
//! branches by hand, as they decode. An [`EncodedInstruction`] is its
//! bytes, its instruction, and its byte order (8 bytes); its operands are
//! decoded when asked.

#![no_std]

extern crate alloc;

// (Its feature and system register ids are MIPS's, the same numbers.)
#[allow(dead_code)]
#[path = "generated/micromips.rs"]
mod micromips;
// (Its operand names and groups are microMIPS's, which continue them.)
#[allow(dead_code)]
#[path = "generated/tables.rs"]
mod tables;

/// The microMIPS tables number the features as MIPS's do (one [`Features`]
/// serves both): checked as it builds.
const _: () = {
    const fn same(a: &str, b: &str) -> bool {
        let (a, b) = (a.as_bytes(), b.as_bytes());
        if a.len() != b.len() {
            return false;
        }
        let mut k = 0;
        while k < a.len() {
            if a[k] != b[k] {
                return false;
            }
            k += 1;
        }
        true
    }
    let (a, b) = (tables::FEATURES, micromips::FEATURES);
    assert!(a.len() == b.len());
    let mut k = 0;
    while k < a.len() {
        assert!(same(a[k].name, b[k].name));
        k += 1;
    }
};

mod encode;
pub mod format;
mod isa;

pub use encode::{Field, MachineInstruction};
pub use isa::{Mips, Register, Syntax};
pub use micromips::{groups, operand_names};
pub use tables::feature_ids;
pub use turbonop_isa::DecodeError;
pub use turbonop_tablegen::encode::{MachineOperand, MachineOperands};
pub use turbonop_tablegen::{Inst, Op, Operand, Reg};

turbonop_tablegen::numbers!();

/// Every opcode: MIPS's (from 0) and, in [`opcodes::micromips`],
/// microMIPS's (from 0x8000), named for their instructions in LLVM's
/// records (each target has some of the same names: MIPS's tables have
/// some microMIPS R6 instructions too).
pub mod opcodes {
    pub use crate::tables::opcodes::*;
    /// microMIPS's opcodes.
    pub mod micromips {
        pub use crate::micromips::opcodes::*;
    }
}

/// What microMIPS's opcodes are numbered from (MIPS's below).
pub(crate) const MICROMIPS: u16 = 0x8000;

/// A decoded instruction: its bytes (4, or a 16-bit microMIPS
/// instruction's 2), which instruction they are, and their byte order;
/// its operands are decoded from its bytes when asked
/// ([`EncodedInstruction::decoded`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodedInstruction {
    bytes: [u8; 4],
    /// Its opcode's number (a microMIPS one's from 0x8000).
    index: u16,
    size: u8,
    big: bool,
}

const _: () = assert!(core::mem::size_of::<EncodedInstruction>() == 8);

impl EncodedInstruction {
    fn new(inner: &turbonop_tablegen::Instruction, bytes: &[u8], big: bool) -> Self {
        let mut b = [0; 4];
        let n = usize::from(inner.size);
        b[..n].copy_from_slice(&bytes[..n]);
        let micro = if is_micromips_decoded(inner) {
            MICROMIPS
        } else {
            0
        };
        EncodedInstruction {
            bytes: b,
            index: inner.index() | micro,
            size: inner.size,
            big,
        }
    }

    /// Opcode `index` (a microMIPS one's from 0x8000), `size` bytes of
    /// `bytes`.
    #[inline]
    fn at(index: u16, size: u8, bytes: &[u8], big: bool) -> Self {
        let mut b = [0; 4];
        let n = usize::from(size);
        b[..n].copy_from_slice(&bytes[..n]);
        EncodedInstruction {
            bytes: b,
            index,
            size,
            big,
        }
    }

    /// Which instruction it is (a microMIPS one's from 0x8000).
    #[inline]
    pub fn opcode(&self) -> Opcode {
        Opcode(self.index)
    }

    /// Its bytes, as encoded (in the code's byte order).
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.size)]
    }

    /// How many bytes it is: 4, or a 16-bit microMIPS instruction's 2.
    #[inline]
    pub fn size(&self) -> u8 {
        self.size
    }

    /// Whether its bytes are big-endian.
    #[inline]
    pub fn is_big_endian(&self) -> bool {
        self.big
    }

    /// Whether it's a microMIPS instruction.
    #[inline]
    pub fn is_micromips(&self) -> bool {
        self.index & MICROMIPS != 0
    }

    /// Its encoding: its word (a microMIPS one's first halfword its high
    /// one), or its halfword.
    #[inline]
    pub fn word(&self) -> u32 {
        let half = |k: usize| {
            let b = [self.bytes[k], self.bytes[k + 1]];
            u32::from(if self.big {
                u16::from_be_bytes(b)
            } else {
                u16::from_le_bytes(b)
            })
        };
        match (self.size, self.is_micromips()) {
            (2, _) => half(0),
            (_, true) => half(0) << 16 | half(2),
            _ if self.big => u32::from_be_bytes(self.bytes),
            _ => u32::from_le_bytes(self.bytes),
        }
    }

    /// Its description in the tables.
    #[inline]
    pub fn inst(&self) -> &'static Inst {
        self.opcode().inst()
    }

    /// It decoded: its operands (as LLVM's decoder computes those it
    /// computes by hand), and the tables' description.
    #[inline]
    pub fn decoded(&self) -> turbonop_tablegen::Instruction {
        let mut d = blank();
        self.decoded_into(&mut d);
        d
    }

    /// It, its operands not decoded, into `d`.
    #[inline]
    pub(crate) fn undecoded_into(&self, d: &mut turbonop_tablegen::Instruction) {
        let t = if self.is_micromips() {
            &micromips::TARGET
        } else {
            &tables::TARGET
        };
        turbonop_tablegen::undecoded_into(
            d,
            t,
            self.index & !MICROMIPS,
            u64::from(self.word()),
            self.size,
        );
    }

    /// It decoded, into `d` (no copy made of it: what queries use).
    #[inline]
    pub fn decoded_into(&self, d: &mut turbonop_tablegen::Instruction) {
        decode_word_into(d, self.index, self.word(), self.size, None);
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

/// Opcode `opcode` (a microMIPS one's from 0x8000) encoded `w` (of
/// `size` bytes), decoded as it decodes (operand `skip`, if any, left
/// out): its operands as LLVM's decoder computes those it computes by
/// hand.
pub(crate) fn decode_word(
    opcode: u16,
    w: u32,
    size: u8,
    skip: Option<usize>,
) -> turbonop_tablegen::Instruction {
    let mut d = blank();
    decode_word_into(&mut d, opcode, w, size, skip);
    d
}

/// [`decode_word`] into `d`.
#[inline]
pub(crate) fn decode_word_into(
    d: &mut turbonop_tablegen::Instruction,
    opcode: u16,
    w: u32,
    size: u8,
    skip: Option<usize>,
) {
    let index = opcode & !MICROMIPS;
    if opcode & MICROMIPS != 0 {
        turbonop_tablegen::redecode_into(d, &micromips::TARGET, index, u64::from(w), size, skip);
        // (Release 6's compact branches, by hand: rare.)
        if MICROMIPS_BY_HAND.contains(&Opcode(opcode))
            && let Some(Some(j)) = micromips_by_hand(d, u64::from(w))
        {
            *d = j;
        }
    } else {
        // (`dext` and `dins` are each three instructions: which, the word
        // says.)
        let table = DEXT_DINS
            .iter()
            .find(|(o, _)| o.0 == index)
            .and_then(|(_, forms)| {
                forms.iter().find(|f| {
                    let inst = f.inst();
                    u64::from(w) & inst.mask == inst.value
                })
            })
            .map_or(index, |f| f.0);
        turbonop_tablegen::redecode_into(d, &tables::TARGET, table, u64::from(w), 4, skip);
        match by_hand_choice(table, w) {
            Some(ByHand::As(o)) => {
                turbonop_tablegen::redecode_into(d, &tables::TARGET, o.0, u64::from(w), 4, skip);
            }
            Some(ByHand::Built(o, ops)) => {
                if let Some(j) =
                    turbonop_tablegen::build(&tables::TARGET, o.0, u64::from(w), 4, &ops)
                {
                    *d = j;
                }
            }
            Some(ByHand::Next) | None => {}
        }
    }
}

/// An instruction of MIPS's tables, no operands yet.
#[inline]
pub(crate) fn blank() -> turbonop_tablegen::Instruction {
    turbonop_tablegen::Instruction::empty(&tables::TARGET)
}

/// The instructions LLVM's decoder decodes by hand (`by_hand_choice`'s).
const BY_HAND: [Opcode; 32] = {
    use opcodes as op;
    [
        op::BOVC,
        op::BEQZALC,
        op::BEQC,
        op::BEQC64,
        op::BNVC,
        op::BNEZALC,
        op::BNEC,
        op::BNEC64,
        op::BLEZC,
        op::BGEZC,
        op::BGEC,
        op::BLEZC64,
        op::BGEC64,
        op::BGTZC,
        op::BLTZC,
        op::BLTC,
        op::BGTZC64,
        op::BLTC64,
        op::BLEZALC,
        op::BGEZALC,
        op::BGEUC,
        op::BGEUC64,
        op::BGTZALC,
        op::BLTZALC,
        op::BLTUC,
        op::BLTUC64,
        op::DEXT,
        op::DEXTM,
        op::DEXTU,
        op::DINS,
        op::DINSM,
        op::DINSU,
    ]
};

/// [`BY_HAND`], a bit for each opcode.
const BY_HAND_BITS: [u64; 64] = {
    let mut bits = [0u64; 64];
    let mut k = 0;
    while k < BY_HAND.len() {
        let n = BY_HAND[k].0 as usize;
        bits[n / 64] |= 1 << (n % 64);
        k += 1;
    }
    bits
};

/// microMIPS's (`micromips_by_hand`'s).
const MICROMIPS_BY_HAND: [Opcode; 18] = {
    use opcodes::micromips as op;
    [
        op::BOVC_MMR6,
        op::BEQC_MMR6,
        op::BEQZALC_MMR6,
        op::BNVC_MMR6,
        op::BNEC_MMR6,
        op::BNEZALC_MMR6,
        op::BGTZC_MMR6,
        op::BLTZC_MMR6,
        op::BLTC_MMR6,
        op::BLEZC_MMR6,
        op::BGEZC_MMR6,
        op::BGEC_MMR6,
        op::BLEZALC_MMR6,
        op::BGEZALC_MMR6,
        op::BGEUC_MMR6,
        op::BGTZALC_MMR6,
        op::BLTZALC_MMR6,
        op::BLTUC_MMR6,
    ]
};

/// `dext` and `dins`, and the instructions each is decoded from.
pub(crate) const DEXT_DINS: [(Opcode, [Opcode; 3]); 2] = [
    (
        opcodes::DEXT,
        [opcodes::DEXT, opcodes::DEXTM, opcodes::DEXTU],
    ),
    (
        opcodes::DINS,
        [opcodes::DINS, opcodes::DINSM, opcodes::DINSU],
    ),
];

impl Opcode {
    /// The opcode numbered `index` (MIPS's from 0, microMIPS's from
    /// 0x8000), if one is.
    pub fn from_index(index: u16) -> Option<Opcode> {
        let t = if index & MICROMIPS != 0 {
            &micromips::TARGET
        } else {
            &tables::TARGET
        };
        (usize::from(index & !MICROMIPS) < t.instructions.len()).then_some(Opcode(index))
    }

    fn inst(self) -> &'static Inst {
        let t = if self.0 & MICROMIPS != 0 {
            &micromips::TARGET
        } else {
            &tables::TARGET
        };
        &t.instructions[usize::from(self.0 & !MICROMIPS)]
    }

    /// Its name in LLVM's records (`ADDIU`, `ADDIU_MM`).
    pub fn name(self) -> &'static str {
        self.inst().name()
    }

    /// Its mnemonic, as LLVM's syntax writes it.
    pub fn mnemonic(self) -> &'static str {
        let asm = self.inst().asm();
        asm.split(['\t', ' ']).next().unwrap_or(asm)
    }
}

/// The register files (as the tables number them).
pub mod files {
    /// The GPRs (32- and 64-bit alike).
    pub const GPR: u8 = 0;
    /// The FPRs (single, double, and paired alike).
    pub const FPR: u8 = 1;
    /// MSA's vector registers.
    pub const MSA: u8 = 2;
    /// The DSP accumulators, and their high and low halves.
    pub const AC: u8 = 3;
    pub const HI: u8 = 4;
    pub const LO: u8 = 5;
    /// The floating point condition codes.
    pub const FCC: u8 = 6;
    /// The floating point control registers.
    pub const FCR: u8 = 7;
    /// Coprocessor 0's registers, by select * 32 + register.
    pub const COP0: u8 = 8;
    /// Coprocessors 2's and 3's.
    pub const COP2: u8 = 9;
    pub const COP3: u8 = 10;
    /// The hardware registers (`rdhwr`'s).
    pub const HWR: u8 = 11;
    /// MSA's control registers.
    pub const MSACTRL: u8 = 12;
}

/// GPR `n`.
pub const fn r(n: u8) -> Reg {
    Reg::new(files::GPR, n)
}

/// A GPR's number, if `reg` is one.
pub fn gpr(reg: Reg) -> Option<u8> {
    (reg.file == files::GPR).then_some(reg.n)
}

/// An operand's GPR's number, if it's one.
pub fn gpr_of(o: Operand) -> Option<u8> {
    o.reg().and_then(gpr)
}

/// The most operands an instruction has.
pub const MAX_OPERANDS: usize = turbonop_tablegen::MAX_OPERANDS;

/// The features code may use (an ISA level, its ASEs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Features(turbonop_tablegen::Features);

/// ELF's `e_flags`: the ISA level, the machine, and the ASEs.
const EF_MIPS_ARCH: u32 = 0xF000_0000;
const EF_MIPS_MACH: u32 = 0x00FF_0000;
const EF_MIPS_MACH_OCTEON: u32 = 0x008B_0000;
const EF_MIPS_MICROMIPS: u32 = 0x0200_0000;
const EF_MIPS_ARCH_ASE_M16: u32 = 0x0400_0000;

impl Features {
    /// The features named (as LLVM names them: `mips32r2`, `msa`,
    /// `cnmips`, ...), and what they imply.
    pub fn of(names: &[&str]) -> Self {
        Self(turbonop_tablegen::Features::of(&tables::TARGET, names))
    }

    /// The features llvm-objdump takes an ELF image's code to have: its
    /// default CPU's (`mips32`, or `mips64` for 64-bit code), and those
    /// its `e_flags` name (the ISA level, Octeon's, microMIPS, MIPS16).
    pub fn from_elf(flags: u32, mips64: bool) -> Self {
        let mut names = alloc::vec![if mips64 { "mips64" } else { "mips32" }];
        let arch = match flags & EF_MIPS_ARCH {
            0x1000_0000 => Some("mips2"),
            0x2000_0000 => Some("mips3"),
            0x3000_0000 => Some("mips4"),
            0x4000_0000 => Some("mips5"),
            0x5000_0000 => Some("mips32"),
            0x6000_0000 => Some("mips64"),
            0x7000_0000 => Some("mips32r2"),
            0x8000_0000 => Some("mips64r2"),
            0x9000_0000 => Some("mips32r6"),
            0xA000_0000 => Some("mips64r6"),
            _ => None,
        };
        names.extend(arch);
        if flags & EF_MIPS_MACH == EF_MIPS_MACH_OCTEON {
            names.push("cnmips");
        }
        if flags & EF_MIPS_MICROMIPS != 0 {
            names.push("micromips");
        }
        if flags & EF_MIPS_ARCH_ASE_M16 != 0 {
            names.push("mips16");
        }
        Self::of(&names)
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
}

/// The table a decoded instruction is from, as an index (to go on past).
fn space_of(i: &turbonop_tablegen::Instruction) -> u8 {
    i.inst().space
}

/// The instruction at the start of `bytes` (big-endian if `big`), with
/// `features` on: a word's, or with `micromips` on, a microMIPS
/// instruction's ([`decode_micromips`]).
///
/// # Errors
///
/// [`DecodeError::Truncated`]: `bytes` is shorter than the instruction;
/// [`DecodeError::Undefined`]: no instruction (with `features` on) is
/// encoded so; [`DecodeError::Unsupported`]: MIPS16 code (not decoded).
pub fn decode(
    bytes: &[u8],
    big: bool,
    features: &Features,
) -> Result<EncodedInstruction, DecodeError> {
    if features.has(feature_ids::MICROMIPS) {
        return decode_micromips(bytes, big, features);
    }
    if features.has(feature_ids::MIPS16) {
        return Err(DecodeError::Unsupported);
    }
    let b = bytes
        .first_chunk::<4>()
        .ok_or(DecodeError::Truncated { needed: 4 })?;
    let w = if big {
        u32::from_be_bytes(*b)
    } else {
        u32::from_le_bytes(*b)
    };
    let t = &tables::TARGET;
    let mut first = 0u8;
    loop {
        let index = turbonop_tablegen::decode_index_from(
            t,
            u64::from(w),
            4,
            &features.0,
            first,
            false,
            false,
        )
        .ok_or(DecodeError::Undefined)?;
        // (By hand only a few: the rest as the tables say.)
        let next = t
            .instructions
            .get(usize::from(index))
            .map_or(u8::MAX, |inst| inst.space)
            .saturating_add(1);
        match by_hand_choice(index, w) {
            None => return Ok(EncodedInstruction::at(index, 4, bytes, big)),
            Some(ByHand::As(o)) => {
                if turbonop_tablegen::decodes_as(t, o.0, u64::from(w), false, false) {
                    return Ok(EncodedInstruction::at(o.0, 4, bytes, big));
                }
                first = next;
            }
            Some(ByHand::Next) => first = next,
            Some(ByHand::Built(o, _)) => return Ok(EncodedInstruction::at(o.0, 4, bytes, big)),
        }
    }
}

/// What LLVM's decoder does by hand for an instruction the tables say,
/// instruction `index` decoded from `w`.
#[derive(Clone, Copy)]
enum ByHand {
    /// It's this instruction instead (if its operands decode).
    As(Opcode),
    /// It isn't one here (LLVM goes on to its next table).
    Next,
    /// It's this instruction, with these operands (`dext`'s, `dins`').
    Built(Opcode, [Operand; 4]),
}

/// What LLVM's decoder does by hand for instruction `index` (MIPS's)
/// decoded from `w`, if anything.
fn by_hand_choice(index: u16, w: u32) -> Option<ByHand> {
    use opcodes as op;
    // (Most aren't: a bit each says.)
    if BY_HAND_BITS
        .get(usize::from(index / 64))
        .is_none_or(|b| b >> (index % 64) & 1 == 0)
    {
        return None;
    }
    let rs = (w >> 21) & 31;
    let rt = (w >> 16) & 31;
    let is = |ops: &[Opcode]| ops.iter().any(|o| o.0 == index);
    // Release 6's compact branches: each group's encoding, its fields
    // compared (LLVM's Decode*GroupBranch).
    let group = if is(&[op::BOVC, op::BEQZALC, op::BEQC, op::BEQC64]) {
        Some(if rs >= rt {
            op::BOVC
        } else if rs != 0 {
            op::BEQC
        } else {
            op::BEQZALC
        })
    } else if is(&[op::BNVC, op::BNEZALC, op::BNEC, op::BNEC64]) {
        Some(if rs >= rt {
            op::BNVC
        } else if rs != 0 {
            op::BNEC
        } else {
            op::BNEZALC
        })
    } else if is(&[op::BLEZC, op::BGEZC, op::BGEC, op::BLEZC64, op::BGEC64]) {
        if rt == 0 {
            return Some(ByHand::Next);
        }
        Some(if rs == 0 {
            op::BLEZC
        } else if rs == rt {
            op::BGEZC
        } else {
            op::BGEC
        })
    } else if is(&[op::BGTZC, op::BLTZC, op::BLTC, op::BGTZC64, op::BLTC64]) {
        if rt == 0 {
            return Some(ByHand::Next);
        }
        Some(if rs == 0 {
            op::BGTZC
        } else if rs == rt {
            op::BLTZC
        } else {
            op::BLTC
        })
    } else if is(&[op::BLEZALC, op::BGEZALC, op::BGEUC, op::BGEUC64]) {
        if rt == 0 {
            return Some(ByHand::Next);
        }
        Some(if rs == 0 {
            op::BLEZALC
        } else if rs == rt {
            op::BGEZALC
        } else {
            op::BGEUC
        })
    } else if is(&[op::BGTZALC, op::BLTZALC, op::BLTUC, op::BLTUC64]) {
        Some(if rt == 0 {
            op::BGTZ
        } else if rs == 0 {
            op::BGTZALC
        } else if rs == rt {
            op::BLTZALC
        } else {
            op::BLTUC
        })
    } else {
        None
    };
    if let Some(o) = group {
        return Some(ByHand::As(o));
    }
    // `dext` and `dins` and their forms for high bits: always written as
    // `dext` and `dins`, their position and size computed (LLVM's
    // DecodeDEXT and DecodeDINS).
    let msbd = i64::from((w >> 11) & 31);
    let lsb = i64::from((w >> 6) & 31);
    let (o, pos, size) = match index {
        x if x == op::DEXT.0 => (op::DEXT, lsb, msbd + 1),
        x if x == op::DEXTM.0 => (op::DEXT, lsb, msbd + 33),
        x if x == op::DEXTU.0 => (op::DEXT, lsb + 32, msbd + 1),
        x if x == op::DINS.0 => (op::DINS, lsb, msbd + 1 - lsb),
        x if x == op::DINSM.0 => (op::DINS, lsb, msbd + 33 - lsb),
        x if x == op::DINSU.0 => (op::DINS, lsb + 32, msbd + 33 - (lsb + 32)),
        _ => return None,
    };
    Some(ByHand::Built(
        o,
        [
            Operand::Reg(r(u8::try_from(rt).ok()?)),
            Operand::Reg(r(u8::try_from(rs).ok()?)),
            Operand::Imm(pos),
            Operand::Imm(size),
        ],
    ))
}

/// The microMIPS instruction at the start of `bytes` (big-endian if
/// `big`), with `features` on, as LLVM decodes microMIPS code: a 16-bit
/// instruction, if the first halfword is one; else a 32-bit one, its
/// first halfword its high one.
///
/// # Errors
///
/// [`DecodeError::Truncated`]: `bytes` is shorter than the instruction;
/// [`DecodeError::Undefined`]: it is neither (LLVM goes on 2 bytes later).
pub fn decode_micromips(
    bytes: &[u8],
    big: bool,
    features: &Features,
) -> Result<EncodedInstruction, DecodeError> {
    let half = |k: usize| -> Option<u64> {
        let b: [u8; 2] = bytes.get(k..k + 2)?.try_into().ok()?;
        Some(u64::from(if big {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        }))
    };
    let t = &micromips::TARGET;
    let high = half(0).ok_or(DecodeError::Truncated { needed: 2 })?;
    if let Some(index) =
        turbonop_tablegen::decode_index_from(t, high, 2, &features.0, 0, false, false)
    {
        return Ok(EncodedInstruction::at(index | MICROMIPS, 2, bytes, big));
    }
    let w = high << 16 | half(2).ok_or(DecodeError::Truncated { needed: 4 })?;
    let mut first = 0u8;
    loop {
        let index = turbonop_tablegen::decode_index_from(t, w, 4, &features.0, first, false, false)
            .ok_or(DecodeError::Undefined)?;
        if !MICROMIPS_BY_HAND.contains(&Opcode(index | MICROMIPS)) {
            return Ok(EncodedInstruction::at(index | MICROMIPS, 4, bytes, big));
        }
        let i = turbonop_tablegen::redecode(t, index, w, 4);
        match micromips_by_hand(&i, w) {
            Some(Some(j)) => return Ok(EncodedInstruction::new(&j, bytes, big)),
            Some(None) => first = space_of(&i) + 1,
            None => return Ok(EncodedInstruction::new(&i, bytes, big)),
        }
    }
}

/// What LLVM's microMIPS decoder does by hand for `i` (decoded from the
/// 32 bits `w`): Release 6's compact branches, by their fields (its
/// Decode*GroupBranchMMR6), their offsets in halfwords or words as it
/// has them. As [`by_hand`] says.
fn micromips_by_hand(
    i: &turbonop_tablegen::Instruction,
    w: u64,
) -> Option<Option<turbonop_tablegen::Instruction>> {
    use opcodes::micromips as op;
    let t = &micromips::TARGET;
    let rt = u8::try_from((w >> 21) & 31).ok()?;
    let rs = u8::try_from((w >> 16) & 31).ok()?;
    let offset = i64::from((w & 0xFFFF) as u16 as i16);
    let (half, word) = (Operand::Imm(offset * 2 + 4), Operand::Imm(offset * 4 + 4));
    let (rt_, rs_) = (Operand::Reg(r(rt)), Operand::Reg(r(rs)));
    let build = |o: Opcode, ops: &[Operand]| {
        Some(Some(turbonop_tablegen::build(
            t,
            o.0 & !MICROMIPS,
            w,
            4,
            ops,
        )?))
    };
    let me = i.index() | MICROMIPS;
    let either = |a: Opcode, b: Opcode, c: Opcode| me == a.0 || me == b.0 || me == c.0;
    let eq = either(op::BOVC_MMR6, op::BEQC_MMR6, op::BEQZALC_MMR6);
    if eq || either(op::BNVC_MMR6, op::BNEC_MMR6, op::BNEZALC_MMR6) {
        return if rs >= rt {
            build(
                if eq { op::BOVC_MMR6 } else { op::BNVC_MMR6 },
                &[rt_, rs_, half],
            )
        } else if rs != 0 {
            build(
                if eq { op::BEQC_MMR6 } else { op::BNEC_MMR6 },
                &[rs_, rt_, word],
            )
        } else {
            build(
                if eq {
                    op::BEQZALC_MMR6
                } else {
                    op::BNEZALC_MMR6
                },
                &[rt_, half],
            )
        };
    }
    // (Each group: its form without rs, with rs equal to rt, and with
    // both; none if rt is 0.)
    let groups: [(Opcode, Opcode, Opcode, bool); 4] = [
        (op::BGTZC_MMR6, op::BLTZC_MMR6, op::BLTC_MMR6, false),
        (op::BLEZC_MMR6, op::BGEZC_MMR6, op::BGEC_MMR6, false),
        (op::BLEZALC_MMR6, op::BGEZALC_MMR6, op::BGEUC_MMR6, true),
        (op::BGTZALC_MMR6, op::BLTZALC_MMR6, op::BLTUC_MMR6, true),
    ];
    let &(none, same, both, linked) = groups.iter().find(|g| either(g.0, g.1, g.2))?;
    // (A linking one's single register offset is in halfwords.)
    let one = if linked { half } else { word };
    if rt == 0 {
        Some(None)
    } else if rs == 0 {
        build(none, &[rt_, one])
    } else if rs == rt {
        build(
            same,
            &[if none == op::BGTZALC_MMR6 { rs_ } else { rt_ }, one],
        )
    } else {
        build(both, &[rs_, rt_, word])
    }
}

/// Whether `i` is a microMIPS instruction (from [`decode_micromips`]).
pub fn is_micromips(i: &EncodedInstruction) -> bool {
    i.is_micromips()
}

/// Whether an instruction decoded is microMIPS's.
fn is_micromips_decoded(i: &turbonop_tablegen::Instruction) -> bool {
    core::ptr::eq(i.target(), &micromips::TARGET)
}

/// How many bytes `i` is: 4, or a 16-bit microMIPS instruction's 2.
pub fn size(i: &EncodedInstruction) -> usize {
    usize::from(i.size)
}

/// Whether `i` has a delay slot: the instruction after it runs before it
/// takes effect (a branch's or jump's but Release 6's compact ones).
pub fn has_delay_slot(i: &EncodedInstruction) -> bool {
    let slots = if i.is_micromips() {
        micromips::DELAY_SLOT
    } else {
        tables::DELAY_SLOT
    };
    slots.binary_search(&(i.index & !MICROMIPS)).is_ok()
}

/// Where a branch or jump goes, if `i` is one with a target: a branch's
/// address plus its offset (from its delay slot, or the instruction after
/// it), a jump's region (its delay slot's top bits) and its 28 bits (a
/// microMIPS jump's 27).
pub fn branch_target(i: &EncodedInstruction, address: u64) -> Option<u64> {
    if !has_target(i) {
        return None;
    }
    let mut d = blank();
    i.decoded_into(&mut d);
    branch_target_of(&d, address)
}

/// Whether `i` has a target operand (a branch's or a jump's).
pub(crate) fn has_target(i: &EncodedInstruction) -> bool {
    let t = i.decoded_target();
    i.inst().ops.iter().any(|op| {
        t.kinds.get(usize::from(op.kind)).is_some_and(|kind| {
            matches!(
                kind.print,
                turbonop_tablegen::Print::Branch | turbonop_tablegen::Print::AbsBranch
            )
        })
    })
}

impl EncodedInstruction {
    /// Its tables.
    fn decoded_target(&self) -> &'static turbonop_tablegen::Target {
        if self.is_micromips() {
            &micromips::TARGET
        } else {
            &tables::TARGET
        }
    }
}

/// [`branch_target`] of an instruction decoded.
pub(crate) fn branch_target_of(i: &turbonop_tablegen::Instruction, address: u64) -> Option<u64> {
    use turbonop_tablegen::Decode;
    let t = i.target();
    let micro = is_micromips_decoded(i);
    i.inst().ops.iter().enumerate().find_map(|(k, op)| {
        let kind = t.kinds.get(usize::from(op.kind))?;
        let v = i.operands().get(k)?.imm()?;
        match kind.print {
            // (A microMIPS branch's offset LLVM has from the branch, but
            // the instruction after it is what it is from: but those
            // whose offsets LLVM gives from 4 on, from the next 32 bits.)
            turbonop_tablegen::Print::Branch => {
                let next = if micro && !matches!(kind.decode, Decode::BranchPlus4 { .. }) {
                    u64::from(i.size)
                } else {
                    0
                };
                Some(address.wrapping_add_signed(v).wrapping_add(next))
            }
            turbonop_tablegen::Print::AbsBranch => {
                let bits = match kind.decode {
                    Decode::UImmLsl { bits, arg } => bits + u32::try_from(arg).ok()?,
                    _ => 28,
                };
                let region = !((1u64 << bits) - 1);
                Some((address.wrapping_add(4) & region) | v.cast_unsigned())
            }
            _ => None,
        }
    })
}

/// Whether its operands decoded by the fast path are those the checked one
/// gives (for tests).
#[doc(hidden)]
#[must_use]
pub fn redecodes_faithfully(i: &EncodedInstruction) -> bool {
    let t = if i.is_micromips() {
        &micromips::TARGET
    } else {
        &tables::TARGET
    };
    turbonop_tablegen::redecodes_as_decoded(t, i.index & !MICROMIPS, u64::from(i.word()), i.size)
}
