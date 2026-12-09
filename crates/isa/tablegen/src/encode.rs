//! Encoding: machine instructions back to words, by the same tables that
//! decode them ([`turbonop_isa::Encode`], each target's crate implementing
//! it by the functions here).
//!
//! Each operand's [`Decode`] kind is inverted (a register's number less
//! its class's base, an immediate's range, scaling and sign checked, a
//! table looked up backwards; the few kinds that pack two operands in one
//! field searched), its value placed in its fields (instruction bit, field
//! bit, length), and the word is the instruction's fixed bits and those.
//! The word must then decode, as the same instruction, to the same
//! operands: a tied operand, a constant, a value one encoding can't hold,
//! are refused so.
//!
//! A [`MachineInstruction`] keeps its word: its operands are read from it
//! (as an encoded instruction's are), and the bits no operand reads (where
//! the tables let a word differ from the canonical one) are its encoding
//! choices, kept through edits where they still decode the same. The one
//! operand that may be a [`Reference`] (a branch's target, a PC-relative
//! address, a relocated immediate) is held beside the word, its field 0
//! there.

pub use turbonop_isa::EncodeError;
use turbonop_isa::{Fixup, Part, Reference, Relation, Resolver, Symbolizer};

use crate::{
    ANDI16, Decode, Inst, Instruction, Kind, MAX_OPERANDS, MOVEP, Operand, PcRelative, Reg, Target,
    decode_operands_into, in_class, redecode_skipping,
};

/// An operand of a machine instruction: a register, an immediate, or a
/// reference (what a number names: a branch's target, an address, a
/// relocation's value).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MachineOperand {
    /// A register (or [`Reg::NONE`]: an unmasked vector operation's mask).
    Register(Reg),
    /// An immediate, as decoding gives it (a branch's offset, if built so).
    Immediate(i64),
    /// What the operand's number names.
    Reference(Reference),
}

impl MachineOperand {
    /// The operand an instruction's decoded operand is.
    #[inline]
    pub fn of(o: Operand) -> Self {
        match o {
            Operand::Reg(r) => MachineOperand::Register(r),
            Operand::Imm(v) => MachineOperand::Immediate(v),
        }
    }
}

impl From<Reg> for MachineOperand {
    #[inline]
    fn from(r: Reg) -> Self {
        MachineOperand::Register(r)
    }
}

impl From<i64> for MachineOperand {
    #[inline]
    fn from(v: i64) -> Self {
        MachineOperand::Immediate(v)
    }
}

impl From<Reference> for MachineOperand {
    #[inline]
    fn from(r: Reference) -> Self {
        MachineOperand::Reference(r)
    }
}

/// No operand is a reference.
const NO_REFERENCE: u8 = u8::MAX;

/// An instruction as a value: its opcode (the target crate's number), its
/// word (its operands' fields, and its encoding choices: the bits no
/// operand reads), and the one operand that is a reference, if any (its
/// field 0 in the word). Built by [`new`](MachineInstruction::new) in a
/// target's crate, or from a decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MachineInstruction {
    word: u64,
    reference: Option<Reference>,
    opcode: u16,
    operand: u8,
}

const _: () = assert!(core::mem::size_of::<MachineInstruction>() <= 56);

impl MachineInstruction {
    /// Its opcode (the target crate's number).
    #[inline]
    pub fn opcode(&self) -> u16 {
        self.opcode
    }

    /// Its word: its operands' fields (a reference's 0), and its choices.
    #[inline]
    pub fn word(&self) -> u64 {
        self.word
    }

    /// Its operand that is a reference, and the reference.
    #[inline]
    pub fn reference(&self) -> Option<(usize, Reference)> {
        self.reference.map(|r| (usize::from(self.operand), r))
    }

    /// From its parts (as [`machine_instruction`] and [`new`] build it).
    #[inline]
    fn from_parts(opcode: u16, word: u64, reference: Option<(usize, Reference)>) -> Self {
        MachineInstruction {
            word,
            reference: reference.map(|(_, r)| r),
            opcode,
            operand: reference.map_or(NO_REFERENCE, |(k, _)| {
                u8::try_from(k).unwrap_or(NO_REFERENCE)
            }),
        }
    }
}

/// How an operand's value is an address (it at `place`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    /// A branch's offset: the target is `place + value + bias` (MIPS's
    /// microMIPS branches: from the next instruction), wrapped at 32 bits
    /// if `wrap32` (32-bit PowerPC's).
    Relative {
        /// What the offset is from, past the instruction's address.
        bias: i64,
        /// Whether the target wraps at 32 bits.
        wrap32: bool,
    },
    /// An absolute target (PowerPC's `ba`), wrapped at 32 bits if
    /// `wrap32`.
    Absolute {
        /// Whether the target wraps at 32 bits.
        wrap32: bool,
    },
    /// MIPS's jumps: the target is in the region (of `2^bits` bytes) of
    /// the instruction after the jump, the value its offset there.
    Region {
        /// The region's size, in bits.
        bits: u8,
    },
    /// An address computed from the instruction's (`auipc`, `pcaddi`,
    /// `pcalau12i`, PowerPC's prefixed PC-relative loads, MIPS's `lwpc`).
    Computed(PcRelative),
}

impl Address {
    /// The target the value `value` names, the instruction at `place`.
    #[must_use]
    pub fn target(self, place: u64, value: i64) -> u64 {
        match self {
            Address::Relative { bias, wrap32 } => {
                let t = place.wrapping_add_signed(value).wrapping_add_signed(bias);
                if wrap32 { t & 0xFFFF_FFFF } else { t }
            }
            Address::Absolute { wrap32 } => {
                let t = value.cast_unsigned();
                if wrap32 { t & 0xFFFF_FFFF } else { t }
            }
            Address::Region { bits } => {
                let region = !mask(u32::from(bits));
                (place.wrapping_add(4) & region) | value.cast_unsigned()
            }
            Address::Computed(pc) => pc.address(place, value),
        }
    }

    /// The value naming `target` (as `part` says of it), the instruction
    /// at `place`; operand `operand`'s, for errors.
    ///
    /// # Errors
    ///
    /// [`EncodeError::OutOfRange`]: the target isn't where the field can
    /// reach (a region's: another region); [`EncodeError::Misaligned`]: an
    /// address computed exactly isn't a multiple of its scale;
    /// [`EncodeError::InvalidOperands`]: a part the field can't hold.
    pub fn value(
        self,
        place: u64,
        target: u64,
        part: Part,
        operand: u8,
    ) -> Result<i64, EncodeError> {
        let out = EncodeError::OutOfRange { operand };
        match (self, part) {
            (Address::Relative { bias, wrap32 }, Part::Whole) => {
                let v = target.wrapping_sub(place).cast_signed().wrapping_sub(bias);
                #[allow(clippy::cast_possible_truncation)] // (Its low 32 bits.)
                Ok(if wrap32 { i64::from(v as i32) } else { v })
            }
            // (Wrapping at 32 bits, sign-extended from them: the field's
            // high addresses are its negative values.)
            #[allow(clippy::cast_possible_truncation)] // (Its low 32 bits.)
            (Address::Absolute { wrap32 }, Part::Whole) => Ok(if wrap32 {
                i64::from(target as i32)
            } else {
                target.cast_signed()
            }),
            (Address::Region { bits }, Part::Whole) => {
                let m = mask(u32::from(bits));
                if (place.wrapping_add(4) & !m) != (target & !m) {
                    return Err(out);
                }
                Ok((target & m).cast_signed())
            }
            (Address::Computed(pc), _) => {
                let base = place & !mask(u32::from(pc.align));
                let target = match part {
                    Part::Whole => target,
                    Part::Page if pc.align == 12 => target & !0xFFF,
                    Part::Bits { shift, .. } if shift == pc.shift => target,
                    _ => return Err(EncodeError::InvalidOperands),
                };
                let mut offset = target.wrapping_sub(base).cast_signed();
                let scale = 1i64.checked_shl(u32::from(pc.shift)).unwrap_or(0);
                match part {
                    Part::Bits { adjusted: true, .. } if pc.shift > 0 => {
                        offset = offset.wrapping_add(scale >> 1);
                        offset &= !(scale - 1);
                    }
                    Part::Bits { .. } => offset &= !(scale - 1),
                    _ => {
                        if scale > 1 && offset & (scale - 1) != 0 {
                            return Err(EncodeError::Misaligned { operand });
                        }
                    }
                }
                if pc.sign_extend_32 && i32::try_from(offset).is_err() {
                    return Err(out);
                }
                Ok(offset >> pc.shift)
            }
            _ => Err(EncodeError::InvalidOperands),
        }
    }
}

/// The low `bits` bits.
#[inline]
fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// Whether `v` fits in `bits` bits, signed.
#[inline]
fn fits_signed(v: i64, bits: u32) -> bool {
    if bits == 0 || bits >= 64 {
        return bits != 0;
    }
    let half = 1i64 << (bits - 1);
    (-half..half).contains(&v)
}

/// Whether `v` fits in `bits` bits, unsigned.
#[inline]
fn fits_unsigned(v: i64, bits: u32) -> bool {
    v >= 0 && (bits >= 63 || v >> bits == 0)
}

/// An address's value `v` for an operand of `kind`: a 32-bit
/// sign-extended computation's upper bits are its field's unsigned bits
/// where the field is unsigned (RISC-V's `auipc`), as they are where it's
/// signed (MIPS's).
#[must_use]
pub fn computed_value(a: Address, v: i64, kind: &Kind) -> i64 {
    match a {
        Address::Computed(pc) if pc.sign_extend_32 && signed_bits(kind).is_none() => {
            let bits = 32 - u32::from(pc.shift).min(31);
            v & mask(bits).cast_signed()
        }
        _ => v,
    }
}

/// The bits a field's pieces cover, in the word.
#[must_use]
pub fn word_mask(fields: &[(u8, u8, u8)]) -> u64 {
    fields.iter().fold(0, |m, &(at, _, len)| {
        m | mask(u32::from(len)).checked_shl(u32::from(at)).unwrap_or(0)
    })
}

/// `word` with field value `f` placed in `fields` (their bits cleared
/// first); operand `operand`'s, for errors.
///
/// # Errors
///
/// [`EncodeError::OutOfRange`]: `f` has bits no piece holds.
pub fn place(word: u64, fields: &[(u8, u8, u8)], f: u64, operand: u8) -> Result<u64, EncodeError> {
    let mut covered = 0u64;
    let mut w = word & !word_mask(fields);
    for &(at, to, len) in fields {
        let m = mask(u32::from(len));
        covered |= m.checked_shl(u32::from(to)).unwrap_or(0);
        let piece = f.checked_shr(u32::from(to)).unwrap_or(0) & m;
        w |= piece.checked_shl(u32::from(at)).unwrap_or(0);
    }
    if f & !covered != 0 {
        return Err(EncodeError::OutOfRange { operand });
    }
    Ok(w)
}

/// The bits of `kind`'s operands a signed field holds, if it's one (a
/// reference's low part is sign-extended from them).
#[must_use]
pub fn signed_bits(kind: &Kind) -> Option<u32> {
    match kind.decode {
        Decode::SImm { bits, .. }
        | Decode::SImmNonZero { bits, .. }
        | Decode::SImmLsl { bits, .. }
        | Decode::BranchPlus4 { bits, .. } => Some(bits),
        _ => None,
    }
}

/// The field holding operand value `o` as `kind` decodes it (its operands
/// before it `before`); operand `k`'s, for errors. (A field two operands
/// share, microMIPS's `movep` pair's, is found with both: see
/// [`encode_operands`].)
///
/// # Errors
///
/// [`EncodeError`]: a register of no class the kind takes, a register for
/// an immediate or the reverse, a value out of the field's range or
/// misaligned.
#[allow(clippy::too_many_lines)] // One arm per kind.
pub fn invert(
    t: &Target,
    kind: &Kind,
    o: Operand,
    before: &[Operand],
    k: u8,
) -> Result<u64, EncodeError> {
    let bad = EncodeError::InvalidOperands;
    let range = EncodeError::OutOfRange { operand: k };
    let misaligned = EncodeError::Misaligned { operand: k };
    let reg = || match o {
        Operand::Reg(r) => Ok(r),
        Operand::Imm(_) => Err(bad),
    };
    let imm = || match o {
        Operand::Imm(v) => Ok(v),
        Operand::Reg(_) => Err(bad),
    };
    let in_kind = |r: Reg| kind.class.is_some_and(|c| in_class(t, r, c));
    let class = kind.class.and_then(|c| t.classes.get(usize::from(c)));
    let unsigned = |v: i64| u64::try_from(v).map_err(|_| range);
    let low_zero = |v: i64, n: i64| -> Result<(), EncodeError> {
        let n = u32::try_from(n).map_err(|_| bad)?;
        if n > 0 && n < 64 && v & ((1i64 << n) - 1) != 0 {
            Err(misaligned)
        } else {
            Ok(())
        }
    };
    let signed = |v: i64, bits: u32| {
        if fits_signed(v, bits) {
            Ok(v.cast_unsigned() & mask(bits))
        } else {
            Err(range)
        }
    };
    Ok(match kind.decode {
        Decode::RegSimple(base) | Decode::RegPair(base) => {
            let r = reg()?;
            if !in_kind(r) {
                return Err(bad);
            }
            u64::from(r.n).checked_sub(u64::from(base)).ok_or(bad)?
        }
        // (No field: the word decodes to it, or doesn't.)
        Decode::RegSingle(_) | Decode::Fixed(_) => 0,
        Decode::RegOrZero(zero) => {
            let r = reg()?;
            if u32::from(r.n) == zero {
                0
            } else if r.n == 0 || !in_kind(r) {
                return Err(bad);
            } else {
                u64::from(r.n)
            }
        }
        Decode::RegGroup(_) => {
            let r = reg()?;
            if !in_kind(r) {
                return Err(bad);
            }
            u64::from(r.n)
        }
        Decode::RegOnly(n) => {
            reg()?;
            u64::from(n)
        }
        Decode::RegS07(_) | Decode::Mvsa01(_) => match reg()?.n {
            n @ 8..=9 => u64::from(n - 8),
            n @ 18..=23 => u64::from(n - 16),
            _ => return Err(bad),
        },
        Decode::VMask(_) => {
            let r = reg()?;
            if r.is_none() {
                1
            } else if r.n == 0 && class.is_some_and(|c| c.file == r.file) {
                0
            } else {
                return Err(bad);
            }
        }
        Decode::RegIndex(_) | Decode::RegSelect(_) => {
            let r = reg()?;
            let c = class.ok_or(bad)?;
            if c.file != r.file {
                return Err(bad);
            }
            let at = c.order.iter().position(|&n| n == r.n).ok_or(bad)? as u64;
            if matches!(kind.decode, Decode::RegSelect(_)) {
                ((at % 32) << 5) | (at / 32)
            } else {
                at
            }
        }
        Decode::RegHalf(base) => {
            let r = reg()?;
            if !in_kind(r) {
                return Err(bad);
            }
            u64::from(r.n).checked_sub(u64::from(base)).ok_or(bad)? * 2
        }
        Decode::CrBitM(file) => {
            let r = reg()?;
            if u32::from(r.file) != file || r.n >= 8 {
                return Err(bad);
            }
            0x80 >> r.n
        }
        Decode::MoveP { .. } => return Err(bad),
        Decode::Raw { .. } | Decode::Frm { .. } | Decode::Rlist { .. } => unsigned(imm()?)?,
        Decode::UImm { bits, arg } => {
            let v = imm()?;
            if v < arg || !fits_unsigned(v, bits) {
                return Err(range);
            }
            unsigned(v)?
        }
        Decode::UImmAdd { arg, .. } => unsigned(imm()?.checked_sub(arg).ok_or(range)?)?,
        Decode::SImm { bits, .. } => signed(imm()?, bits)?,
        Decode::SImmNonZero { bits, .. } => {
            let v = imm()?;
            if v == 0 {
                return Err(range);
            }
            signed(v, bits)?
        }
        Decode::UImmNonZero { .. } => {
            let v = imm()?;
            if v == 0 {
                return Err(range);
            }
            unsigned(v)?
        }
        Decode::SImmLsl { bits, arg } => {
            let v = imm()?;
            low_zero(v, arg)?;
            signed(v, bits)? >> arg
        }
        Decode::Log2XLen { .. } | Decode::Log2XLenNonZero { .. } => {
            let v = imm()?;
            if !(0..64).contains(&v) {
                return Err(range);
            }
            unsigned(v)?
        }
        Decode::UImmPlus1 { arg, .. } => {
            let v = imm()?;
            if v < arg.max(1) {
                return Err(range);
            }
            unsigned(v - 1)?
        }
        Decode::CLui { .. } => match imm()? {
            v @ 1..=31 => unsigned(v)?,
            v @ 0xF_FFE0..=0xF_FFFF => unsigned(v & 0x3F)?,
            _ => return Err(range),
        },
        Decode::Zero { .. } => {
            if imm()? != 0 {
                return Err(range);
            }
            0
        }
        Decode::RiHash { .. } => {
            let v = imm()?;
            low_zero(v, 3)?;
            if !(-512..=-8).contains(&v) {
                return Err(range);
            }
            unsigned(v / 8 + 64)?
        }
        Decode::UImmLsl { bits, arg } => {
            let v = imm()?;
            low_zero(v, arg)?;
            let f = v >> arg;
            if !fits_unsigned(f, bits) {
                return Err(range);
            }
            unsigned(f)?
        }
        Decode::BranchPlus4 { bits, arg } => {
            let v = imm()?.wrapping_sub(4);
            low_zero(v, arg)?;
            signed(v, bits)? >> arg
        }
        Decode::InsSize { arg, .. } => {
            let pos = before
                .get(usize::try_from(arg).map_err(|_| bad)?)
                .and_then(|o| o.imm())
                .ok_or(bad)?;
            unsigned(imm()?.wrapping_add(pos).wrapping_sub(1))?
        }
        Decode::ZeroIs { arg, .. } => {
            let v = imm()?;
            if v == arg { 0 } else { unsigned(v)? }
        }
        Decode::MaxIsMinus1 { bits, .. } => match imm()? {
            -1 => mask(bits),
            v => unsigned(v)?,
        },
        Decode::Andi16 { .. } => {
            let v = imm()?;
            ANDI16.iter().position(|&m| m == v).ok_or(range)? as u64
        }
        Decode::Addiur2 { .. } => match imm()? {
            1 => 0,
            -1 => 7,
            v => {
                low_zero(v, 2)?;
                unsigned(v >> 2)?
            }
        },
        Decode::Simm9Sp { .. } => {
            let v = imm()?;
            low_zero(v, 2)?;
            match v / 4 {
                256 => 0,
                257 => 1,
                -258 => 510,
                -257 => 511,
                x if (-256..=255).contains(&x) => x.cast_unsigned() & 0x1FF,
                _ => return Err(range),
            }
        }
        Decode::MipsRegList { arg, .. } => {
            let v = imm()?;
            if arg == 1 {
                let count = v & 0xF;
                if v & !0x1F != 0 || v & 0x10 == 0 || !(1..=4).contains(&count) {
                    return Err(range);
                }
                unsigned(count - 1)?
            } else {
                unsigned(v)?
            }
        }
    })
}

/// The canonical word of instruction `index` of `t` with operands `ops`
/// (as decoding gives them; operand `skip`, if any, left out, its field 0):
/// its fixed bits, each operand's field, and every other bit 0. It decodes
/// (as `index`, whatever comes before it in its decoder tables) to `ops`.
///
/// # Errors
///
/// [`EncodeError`]: as [`invert`] says, or the operands aren't the
/// instruction's (too many, too few, a tied operand that differs, a
/// constant that isn't).
pub fn encode_operands(
    t: &'static Target,
    index: u16,
    ops: &[Operand],
    skip: Option<usize>,
) -> Result<u64, EncodeError> {
    let inst = t
        .instructions
        .get(usize::from(index))
        .ok_or(EncodeError::InvalidOperands)?;
    if ops.len() != inst.ops.len() || ops.len() > MAX_OPERANDS {
        return Err(EncodeError::InvalidOperands);
    }
    let mut w = inst.value;
    for (k, (op, &o)) in inst.ops.iter().zip(ops).enumerate() {
        if skip == Some(k) || op.fields.is_empty() {
            continue;
        }
        let kind = t
            .kinds
            .get(usize::from(op.kind))
            .ok_or(EncodeError::InvalidOperands)?;
        #[allow(clippy::cast_possible_truncation)] // < 8.
        let operand = k as u8;
        let f = match kind.decode {
            Decode::MoveP { .. } => move_pair(t, inst, ops, k)?,
            _ => invert(t, kind, o, &ops[..k], operand)?,
        };
        w = place(w, op.fields, f, operand)? | (w & word_mask(op.fields));
    }
    if w & inst.mask != inst.value {
        return Err(EncodeError::InvalidOperands);
    }
    let mut decoded = [Operand::Imm(0); MAX_OPERANDS];
    if !decode_operands_into(t, inst, w, true, false, &mut decoded, skip)
        || decoded
            .iter()
            .zip(ops)
            .enumerate()
            .any(|(k, (a, b))| skip != Some(k) && a != b)
    {
        return Err(EncodeError::InvalidOperands);
    }
    Ok(w)
}

/// microMIPS's `movep` destination pair: the field both its operands
/// share, by both.
fn move_pair(t: &Target, inst: &Inst, ops: &[Operand], k: usize) -> Result<u64, EncodeError> {
    let first_and_second = |j: usize| {
        let op = inst.ops.get(j)?;
        match t.kinds.get(usize::from(op.kind))?.decode {
            Decode::MoveP { arg, .. } => Some((arg, op.fields)),
            _ => None,
        }
    };
    let (_, fields) = first_and_second(k).ok_or(EncodeError::InvalidOperands)?;
    let mut want = [None::<u64>; 2];
    for j in 0..inst.ops.len() {
        if let Some((arg, f)) = first_and_second(j)
            && f == fields
            && let Some(Operand::Reg(r)) = ops.get(j)
        {
            want[usize::from(arg != 0)] = Some(u64::from(r.n));
        }
    }
    MOVEP
        .iter()
        .position(|&(a, b)| want[0].is_none_or(|x| x == a) && want[1].is_none_or(|x| x == b))
        .map(|p| p as u64)
        .ok_or(EncodeError::InvalidOperands)
}

/// The bits of a reference's value its part takes, for an absolute field
/// of `kind` (a signed one's low part sign-extended); operand `k`'s.
///
/// # Errors
///
/// [`EncodeError::OutOfRange`]: a checked part's value doesn't fit;
/// [`EncodeError::InvalidOperands`]: a part no absolute field holds.
pub fn part_value(part: Part, v: i64, kind: &Kind, k: u8) -> Result<i64, EncodeError> {
    let (bits, width) = match part {
        Part::Whole => return Ok(v),
        Part::PageOffset => (v & 0xFFF, 12),
        Part::Bits {
            shift,
            width,
            adjusted,
            checked,
        } => {
            if shift >= 64 || width == 0 || width > 64 {
                return Err(EncodeError::InvalidOperands);
            }
            let x = if adjusted && shift > 0 {
                v.wrapping_add(1i64 << (shift - 1))
            } else {
                v
            };
            let high = x >> shift;
            if checked && width < 64 {
                let unsigned = high.cast_unsigned() >> width == 0;
                let signed = high >> (width - 1) == 0 || high >> (width - 1) == -1;
                if !unsigned && !signed {
                    return Err(EncodeError::OutOfRange { operand: k });
                }
            }
            (
                (high.cast_unsigned() & mask(u32::from(width))).cast_signed(),
                u32::from(width),
            )
        }
        _ => return Err(EncodeError::InvalidOperands),
    };
    // (A signed field's: the bits, sign-extended.)
    Ok(match signed_bits(kind) {
        Some(_) => crate::sext(bits.cast_unsigned(), width),
        None => bits,
    })
}

/// What a target's crate says of its instructions for encoding: the
/// tables an opcode is in, its operands as the crate decodes them (by hand
/// where LLVM's decoder does), how an operand is an address, its fields as
/// the crate's [`Field`](turbonop_isa::Encode::Field)s, and bytes.
pub trait Rules {
    /// Where a reference's value goes: the crate's fields.
    type Field: Copy + Eq;

    /// The tables opcode `opcode` is in, and its index there.
    fn tables(&self, opcode: u16) -> Option<(&'static Target, u16)>;

    /// The instruction's size in bytes.
    fn size(&self, opcode: u16) -> u8 {
        self.tables(opcode)
            .and_then(|(t, i)| t.instructions.get(usize::from(i)))
            .map_or(4, |inst| inst.size)
    }

    /// `opcode` encoded `word`, decoded (operand `skip` left out), as the
    /// crate decodes it (by hand, where LLVM's decoder computes operands).
    fn operands(&self, opcode: u16, word: u64, skip: Option<usize>) -> Instruction {
        let (t, index) = self.tables(opcode).unwrap_or((self.any_tables(), 0));
        redecode_skipping(t, index, word, self.size(opcode), skip)
    }

    /// Some tables (for what can't be found: never used to encode).
    fn any_tables(&self) -> &'static Target;

    /// The canonical word of `opcode` with `ops` (as [`encode_operands`];
    /// a crate's own where it decodes by hand).
    ///
    /// # Errors
    ///
    /// [`EncodeError`]: as [`encode_operands`] says.
    fn encode_operands(
        &self,
        opcode: u16,
        ops: &[Operand],
        skip: Option<usize>,
    ) -> Result<u64, EncodeError> {
        let (t, index) = self.tables(opcode).ok_or(EncodeError::InvalidOperands)?;
        encode_operands(t, index, ops, skip)
    }

    /// Whether the crate decodes `opcode`'s operands by hand (its fields
    /// patched by encoding its operands again).
    fn by_hand(&self, opcode: u16) -> bool {
        let _ = opcode;
        false
    }

    /// The instruction `word` (of `size` bytes) decodes to in this
    /// configuration: its opcode and operands.
    fn decode(&self, word: u64, size: u8) -> Option<(u16, Instruction)>;

    /// Whether the configuration has `opcode` (its features are on).
    fn supported(&self, opcode: u16) -> bool;

    /// How operand `k` of `opcode` is an address, if it is.
    fn address(&self, opcode: u16, k: usize) -> Option<Address>;

    /// Operand `k` of `opcode`'s field, if a reference may fill it (an
    /// address's always; an immediate's where relocations fill it).
    fn field(&self, opcode: u16, k: usize) -> Option<Self::Field>;

    /// An opcode and operand whose field `field` is (to patch it), if one.
    fn representative(&self, field: Self::Field) -> Option<(u16, usize)>;

    /// Its first byte's offset in the instruction.
    fn field_offset(&self, field: Self::Field) -> u32;

    /// `word` as `size` bytes, in the code's order.
    fn write(&self, opcode: u16, word: u64, out: &mut [u8]);

    /// The word `size` bytes are, in the code's order.
    fn read(&self, opcode: u16, bytes: &[u8]) -> u64;
}

/// The machine instruction of an encoded instruction: opcode `opcode`,
/// word `word`, at `place`; what its numbers name, `symbols` says (an
/// address's target, a relocation at a relocatable field). The first
/// operand that is a reference is kept as one.
pub fn machine_instruction<R: Rules + ?Sized, S: Symbolizer + ?Sized>(
    rules: &R,
    opcode: u16,
    word: u64,
    place: u64,
    symbols: &S,
) -> MachineInstruction {
    let i = rules.operands(opcode, word, None);
    let mut reference = None;
    for (k, o) in i.operands().iter().enumerate() {
        let Operand::Imm(v) = *o else {
            continue;
        };
        let Some(field) = rules.field(opcode, k) else {
            continue;
        };
        let at = place.wrapping_add(u64::from(rules.field_offset(field)));
        let r = match rules.address(opcode, k) {
            Some(a) => {
                let target = a.target(place, v);
                let mut r = symbols
                    .number(at, v)
                    .unwrap_or_else(|| symbols.address(target));
                if let Address::Computed(pc) = a
                    && pc.align == 12
                    && r.part == Part::Whole
                {
                    r = r.part(Part::Page);
                }
                r
            }
            None => match symbols.number(at, v) {
                Some(r) => r,
                None => continue,
            },
        };
        reference = Some((k, r));
        break;
    }
    let word = match reference {
        Some((k, _)) => clear_field(rules, opcode, word, k),
        None => word,
    };
    MachineInstruction::from_parts(opcode, word, reference)
}

/// `word` with operand `k`'s field 0 (its bits as the canonical encoding
/// of the operands, but `k`'s, places them).
fn clear_field<R: Rules + ?Sized>(rules: &R, opcode: u16, word: u64, k: usize) -> u64 {
    let i = rules.operands(opcode, word, None);
    let ops = i.operands();
    match (
        rules.encode_operands(opcode, ops, None),
        rules.encode_operands(opcode, ops, Some(k)),
    ) {
        // (The bits the operand's field sets.)
        (Ok(with), Ok(without)) => word & !(with ^ without),
        _ => word,
    }
}

/// A machine instruction built from its operands: canonical (its choices
/// none), at most one operand a reference.
///
/// # Errors
///
/// [`EncodeError`]: the operands aren't the instruction's, or don't fit
/// it; more than one is a reference; a reference where no number is.
pub fn new<R: Rules + ?Sized>(
    rules: &R,
    opcode: u16,
    operands: &[MachineOperand],
) -> Result<MachineInstruction, EncodeError> {
    if operands.len() > MAX_OPERANDS {
        return Err(EncodeError::InvalidOperands);
    }
    let mut ops = [Operand::Imm(0); MAX_OPERANDS];
    let mut reference = None;
    for (k, o) in operands.iter().enumerate() {
        ops[k] = match *o {
            MachineOperand::Register(r) => Operand::Reg(r),
            MachineOperand::Immediate(v) => Operand::Imm(v),
            MachineOperand::Reference(r) => {
                if reference.is_some() || rules.field(opcode, k).is_none() {
                    return Err(EncodeError::InvalidOperands);
                }
                reference = Some((k, r));
                Operand::Imm(0)
            }
        };
    }
    let word = rules.encode_operands(opcode, &ops[..operands.len()], reference.map(|r| r.0))?;
    Ok(MachineInstruction::from_parts(opcode, word, reference))
}

/// A machine instruction's operands (a slice, as it derefs to).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MachineOperands {
    ops: [MachineOperand; MAX_OPERANDS],
    len: u8,
}

impl core::ops::Deref for MachineOperands {
    type Target = [MachineOperand];

    #[inline]
    fn deref(&self) -> &[MachineOperand] {
        &self.ops[..usize::from(self.len)]
    }
}

/// A machine instruction's operands: its word's, and its reference.
pub fn operands<R: Rules + ?Sized>(rules: &R, m: &MachineInstruction) -> MachineOperands {
    let r = m.reference();
    let i = rules.operands(m.opcode, m.word, r.map(|r| r.0));
    let mut out = [MachineOperand::Immediate(0); MAX_OPERANDS];
    let ops = i.operands();
    for (k, o) in ops.iter().enumerate() {
        out[k] = match r {
            Some((j, reference)) if j == k => MachineOperand::Reference(reference),
            _ => MachineOperand::of(*o),
        };
    }
    MachineOperands {
        ops: out,
        #[allow(clippy::cast_possible_truncation)] // < 8.
        len: ops.len() as u8,
    }
}

/// `m` with its operand `k` replaced by `o`: its choices kept where they
/// still hold.
///
/// # Errors
///
/// [`EncodeError`]: as [`new`] says.
pub fn with_operand<R: Rules + ?Sized>(
    rules: &R,
    m: &MachineInstruction,
    k: usize,
    o: MachineOperand,
) -> Result<MachineInstruction, EncodeError> {
    let mut ops = operands(rules, m);
    let n = usize::from(ops.len);
    *ops.ops
        .get_mut(k)
        .filter(|_| k < n)
        .ok_or(EncodeError::InvalidOperands)? = o;
    let mut out = new(rules, m.opcode, &ops)?;
    let choices = m.word ^ canonical_word(rules, m)?;
    let keep = out.word ^ choices;
    if choices != 0 && decodes_same(rules, &out, keep) {
        out.word = keep;
    }
    Ok(out)
}

/// The canonical word of `m`'s operands (its reference's field 0).
fn canonical_word<R: Rules + ?Sized>(
    rules: &R,
    m: &MachineInstruction,
) -> Result<u64, EncodeError> {
    let skip = m.reference().map(|r| r.0);
    let i = rules.operands(m.opcode, m.word, skip);
    rules.encode_operands(m.opcode, i.operands(), skip)
}

/// Whether `word` decodes (as `m`'s opcode) to `m`'s operands.
fn decodes_same<R: Rules + ?Sized>(rules: &R, m: &MachineInstruction, word: u64) -> bool {
    let skip = m.reference().map(|r| r.0);
    let a = rules.operands(m.opcode, m.word, skip);
    let b = rules.operands(m.opcode, word, skip);
    a.operands() == b.operands() && {
        let (t, index) = rules.tables(m.opcode).unwrap_or((rules.any_tables(), 0));
        t.instructions
            .get(usize::from(index))
            .is_some_and(|inst| word & inst.mask == inst.value)
    }
}

/// `m` without its encoding choices: canonical.
///
/// # Errors
///
/// [`EncodeError`]: its operands don't encode (never, for one built or
/// decoded).
pub fn canonical<R: Rules + ?Sized>(
    rules: &R,
    m: &MachineInstruction,
) -> Result<MachineInstruction, EncodeError> {
    let word = canonical_word(rules, m)?;
    Ok(MachineInstruction { word, ..*m })
}

/// `m` encoded at `place` (as [`turbonop_isa::Encode::encode`] says): its
/// word and size; its bytes written to `out`, its fixups to `fixups`.
///
/// # Errors
///
/// [`EncodeError`]: `out` is too short; the operands don't encode; the
/// configuration lacks the instruction; a reference the field can't hold.
pub fn encode<R: Rules + ?Sized, V: Resolver + ?Sized, F: FnMut(Fixup<R::Field>)>(
    rules: &R,
    m: &MachineInstruction,
    place: u64,
    resolver: &V,
    out: &mut [u8],
    mut fixups: F,
) -> Result<(u64, u8), EncodeError> {
    let opcode = m.opcode;
    let size = rules.size(opcode);
    if out.len() < usize::from(size) {
        return Err(EncodeError::Truncated {
            needed: u32::from(size),
        });
    }
    if !rules.supported(opcode) {
        return Err(EncodeError::Unsupported);
    }
    let reference = m.reference();
    let stored = rules.operands(opcode, m.word, reference.map(|r| r.0));
    let mut ops = [Operand::Imm(0); MAX_OPERANDS];
    let n = stored.operands().len();
    ops[..n].copy_from_slice(stored.operands());
    let mut fixup = None;
    let mut skip = None;
    if let Some((k, r)) = reference {
        #[allow(clippy::cast_possible_truncation)] // < 8.
        let operand = k as u8;
        let field = rules.field(opcode, k).ok_or(EncodeError::InvalidOperands)?;
        let address = rules.address(opcode, k);
        let value = reference_value(rules, opcode, k, address, &r, place, resolver)?;
        match value {
            Some(v) => ops[k] = Operand::Imm(v),
            None => skip = Some(k),
        }
        // (An address resolved is done; an absolute one is always a
        // fixup: an image relocates it.)
        if value.is_none() || address.is_none() {
            fixup = Some(Fixup {
                offset: rules.field_offset(field),
                field,
                operand,
                reference: r,
            });
        }
    }
    let ops = &ops[..n];
    let canonical = rules.encode_operands(opcode, ops, skip)?;
    let choices = m.word ^ canonical_word(rules, m)?;
    let mut word = canonical;
    if choices != 0 {
        let keep = canonical ^ choices;
        let same = rules.operands(opcode, keep, skip);
        if same
            .operands()
            .iter()
            .zip(ops)
            .enumerate()
            .all(|(k, (a, b))| skip == Some(k) || a == b)
            && (skip.is_some() || decodes_as(rules, opcode, keep, size, ops))
        {
            word = keep;
        }
    }
    // (In this configuration it decodes to itself: not to an instruction
    // before it in the decoder's tables. Where it doesn't, bits no operand
    // reads may make it: `mbar 0` is `eieio`, but with them, `mbar`.)
    if skip.is_none() && !decodes_as(rules, opcode, word, size, ops) {
        // (A word the configuration doesn't decode at all is one it lacks;
        // one it decodes as another, operands no encoding takes.)
        let lacking = rules.decode(word, size).is_none();
        word = free_bits(rules, opcode, size)
            .and_then(|free| {
                choose(free).find(|&bits| decodes_as(rules, opcode, word | bits, size, ops))
            })
            .map(|bits| word | bits)
            .ok_or(if lacking {
                EncodeError::Unsupported
            } else {
                EncodeError::InvalidOperands
            })?;
    }
    rules.write(opcode, word, out);
    if let Some(f) = fixup {
        fixups(f);
    }
    Ok((word, size))
}

/// Bits no operand reads are searched (for a word that decodes as
/// itself) if there are at most this many.
const FREE_SEARCH_BITS: u32 = 12;

/// The bits of `opcode`'s words no operand reads and its fixed bits don't
/// fix, if few enough to search.
fn free_bits<R: Rules + ?Sized>(rules: &R, opcode: u16, size: u8) -> Option<u64> {
    let (t, index) = rules.tables(opcode)?;
    let inst = t.instructions.get(usize::from(index))?;
    let used = inst
        .ops
        .iter()
        .fold(inst.mask, |m, op| m | word_mask(op.fields));
    let free = !used & mask(u32::from(size) * 8);
    (free != 0 && free.count_ones() <= FREE_SEARCH_BITS).then_some(free)
}

/// Every nonzero subset of `free`'s bits, the fewest and lowest first (by
/// their value, counting up).
fn choose(free: u64) -> impl Iterator<Item = u64> {
    let n = free.count_ones();
    (1u64..1 << n).map(move |k| {
        // (Count `k`'s bits out into `free`'s.)
        let mut bits = 0;
        let mut rest = free;
        for j in 0..n {
            let low = rest & rest.wrapping_neg();
            if k >> j & 1 != 0 {
                bits |= low;
            }
            rest &= rest - 1;
        }
        bits
    })
}

/// Whether `word` decodes, in the rules' configuration, as `opcode` with
/// `ops`.
fn decodes_as<R: Rules + ?Sized>(
    rules: &R,
    opcode: u16,
    word: u64,
    size: u8,
    ops: &[Operand],
) -> bool {
    rules
        .decode(word, size)
        .is_some_and(|(o, i)| o == opcode && i.operands() == ops)
}

/// The value operand `k` (a reference `r`) takes at `place`, if `resolver`
/// knows it.
fn reference_value<R: Rules + ?Sized, V: Resolver + ?Sized>(
    rules: &R,
    opcode: u16,
    k: usize,
    address: Option<Address>,
    r: &Reference,
    place: u64,
    resolver: &V,
) -> Result<Option<i64>, EncodeError> {
    #[allow(clippy::cast_possible_truncation)] // < 8.
    let operand = k as u8;
    if let Some(a) = address {
        let kind = kind_of(rules, opcode, k).ok_or(EncodeError::InvalidOperands)?;
        if !matches!(
            r.relation,
            Relation::Address | Relation::GotEntry | Relation::ProcedureLinkage | Relation::Tls(_)
        ) {
            return Err(EncodeError::InvalidOperands);
        }
        return match resolver.value(r) {
            Some(v) => a
                .value(place, v.cast_unsigned(), r.part, operand)
                .map(|v| Some(computed_value(a, v, kind))),
            None => {
                // (Checked now: the part must suit the field.)
                a.value(place, place, r.part, operand)?;
                Ok(None)
            }
        };
    }
    let kind = kind_of(rules, opcode, k).ok_or(EncodeError::InvalidOperands)?;
    if let Part::PcRelativeLow(label) = r.part {
        // (`%pcrel_lo`: of what the `auipc` at the label computed.)
        let auipc = resolver.value(&Reference::to(label));
        return match (resolver.value(r), auipc) {
            (Some(v), Some(at)) => Ok(Some(pc_relative_low(v.wrapping_sub(at), kind))),
            _ => Ok(None),
        };
    }
    match resolver.value(r) {
        Some(v) => part_value(r.part, v, kind, operand).map(Some),
        None => {
            part_value(r.part, 0, kind, operand)?;
            Ok(None)
        }
    }
}

/// The low part of a PC-relative offset, as `%pcrel_lo` gives it (its low
/// 12 bits, sign-extended: what the `auipc`'s rounded high part leaves).
fn pc_relative_low(offset: i64, kind: &Kind) -> i64 {
    let bits = signed_bits(kind).unwrap_or(12);
    crate::sext(offset.cast_unsigned() & mask(bits), bits)
}

/// Operand `k` of `opcode`'s kind.
fn kind_of<R: Rules + ?Sized>(rules: &R, opcode: u16, k: usize) -> Option<&'static Kind> {
    let (t, index) = rules.tables(opcode)?;
    let op = t.instructions.get(usize::from(index))?.ops.get(k)?;
    t.kinds.get(usize::from(op.kind))
}

/// Writes `value` (its reference's value, as a resolver gives it; for a
/// `%pcrel_lo`, the offset from its `auipc`) into `fixup`'s field of the
/// instruction at `place`, `bytes` (as [`turbonop_isa::Encode::patch`]).
///
/// # Errors
///
/// [`EncodeError`]: the value doesn't fit the field or isn't aligned as it
/// requires; `bytes` is too short; the field is no instruction's.
pub fn patch<R: Rules + ?Sized>(
    rules: &R,
    fixup: &Fixup<R::Field>,
    place: u64,
    value: i64,
    bytes: &mut [u8],
) -> Result<(), EncodeError> {
    let (opcode, k) = rules
        .representative(fixup.field)
        .ok_or(EncodeError::InvalidOperands)?;
    let size = usize::from(rules.size(opcode));
    let bytes = bytes.get_mut(..size).ok_or(EncodeError::Truncated {
        needed: u32::try_from(size).unwrap_or(8),
    })?;
    let operand = fixup.operand;
    let (t, index) = rules.tables(opcode).ok_or(EncodeError::InvalidOperands)?;
    let op = t
        .instructions
        .get(usize::from(index))
        .and_then(|inst| inst.ops.get(k))
        .ok_or(EncodeError::InvalidOperands)?;
    let kind = t
        .kinds
        .get(usize::from(op.kind))
        .ok_or(EncodeError::InvalidOperands)?;
    let r = &fixup.reference;
    let v = match rules.address(opcode, k) {
        Some(a) => computed_value(
            a,
            a.value(place, value.cast_unsigned(), r.part, operand)?,
            kind,
        ),
        None => match r.part {
            Part::PcRelativeLow(_) => pc_relative_low(value, kind),
            part => part_value(part, value, kind, operand)?,
        },
    };
    let word = rules.read(opcode, bytes);
    if rules.by_hand(opcode) {
        // (Its operands as the crate decodes them, this one replaced.)
        let i = rules.operands(opcode, word, Some(k));
        let mut ops = [Operand::Imm(0); MAX_OPERANDS];
        let n = i.operands().len();
        ops[..n].copy_from_slice(i.operands());
        *ops.get_mut(k).ok_or(EncodeError::InvalidOperands)? = Operand::Imm(v);
        let word = rules.encode_operands(opcode, &ops[..n], None)?;
        rules.write(opcode, word, bytes);
        return Ok(());
    }
    let f = invert(t, kind, Operand::Imm(v), &[], operand)?;
    let word = self::place(word, op.fields, f, operand)?;
    rules.write(opcode, word, bytes);
    Ok(())
}

/// Opcodes' and operands' fields: whether two operands' fields are alike
/// (the same pieces, decoded alike, the same kind of address), so that a
/// [`Rules::representative`] of one patches the other.
#[must_use]
pub fn same_field<R: Rules + ?Sized>(rules: &R, a: (u16, usize), b: (u16, usize)) -> bool {
    let op = |(opcode, k): (u16, usize)| {
        let (t, index) = rules.tables(opcode)?;
        let op = t.instructions.get(usize::from(index))?.ops.get(k)?;
        Some((op.fields, t.kinds.get(usize::from(op.kind))?.decode))
    };
    match (op(a), op(b)) {
        (Some((fa, da)), Some((fb, db))) => {
            fa == fb && da == db && rules.address(a.0, a.1) == rules.address(b.0, b.1)
        }
        _ => false,
    }
}

/// Whether instruction `index` of `t` is in a configuration with
/// `features` on (its features, and its decoder table's).
#[must_use]
pub fn available(t: &Target, index: u16, features: &crate::Features) -> bool {
    t.instructions.get(usize::from(index)).is_some_and(|inst| {
        features.satisfies(t, inst.pred)
            && t.spaces
                .get(usize::from(inst.space))
                .is_none_or(|&p| features.satisfies(t, p))
    })
}

/// Defines a target crate's `MachineInstruction`: an instruction as a
/// value (see [`MachineInstruction`]), its opcode the crate's `Opcode`,
/// `$rules` the [`Rules`] its operands are read and encoded by (any
/// configuration: building one needs none).
#[macro_export]
macro_rules! machine_instruction {
    ($rules:expr) => {
        /// An instruction as a value: its opcode, its operands (a
        /// [`Reference`](turbonop_isa::Reference) wherever a number names
        /// something: at most one), and its encoding choices (the bits a
        /// decoded word has that its operands' canonical encoding doesn't).
        /// Built by [`MachineInstruction::new`] (canonical), or from an
        /// encoded instruction ([`turbonop_isa::Encode::machine_instruction`]).
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct MachineInstruction(pub(crate) $crate::encode::MachineInstruction);

        impl MachineInstruction {
            /// Instruction `opcode` with `operands` (as decoding gives
            /// them: registers, immediates; or references), canonical.
            ///
            /// # Errors
            ///
            /// [`EncodeError`](turbonop_isa::EncodeError): the operands
            /// aren't the instruction's (their number, kinds, classes),
            /// don't fit it, or more than one is a reference.
            pub fn new(
                opcode: Opcode,
                operands: &[$crate::encode::MachineOperand],
            ) -> Result<Self, $crate::encode::EncodeError> {
                $crate::encode::new(&$rules, opcode.0, operands).map(MachineInstruction)
            }

            /// Which instruction it is.
            #[inline]
            pub fn opcode(&self) -> Opcode {
                Opcode(self.0.opcode())
            }

            /// Its operands (in LLVM's order: what it writes, then what it
            /// reads).
            pub fn operands(&self) -> $crate::encode::MachineOperands {
                $crate::encode::operands(&$rules, &self.0)
            }

            /// Its operand `k`.
            pub fn operand(&self, k: usize) -> Option<$crate::encode::MachineOperand> {
                self.operands().get(k).copied()
            }

            /// It with operand `k` `o`: its encoding choices kept where
            /// they still mean the same.
            ///
            /// # Errors
            ///
            /// As [`MachineInstruction::new`] says.
            pub fn with_operand(
                &self,
                k: usize,
                o: $crate::encode::MachineOperand,
            ) -> Result<Self, $crate::encode::EncodeError> {
                $crate::encode::with_operand(&$rules, &self.0, k, o).map(MachineInstruction)
            }

            /// It without its encoding choices.
            pub fn canonical(&self) -> Self {
                MachineInstruction($crate::encode::canonical(&$rules, &self.0).unwrap_or(self.0))
            }

            /// Its encoding choices: the bits its word differs in from its
            /// operands' canonical encoding (0: none).
            pub fn choices(&self) -> u64 {
                self.0.word() ^ self.canonical().0.word()
            }
        }

        impl core::fmt::Debug for MachineInstruction {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                let mut d = f.debug_struct("MachineInstruction");
                d.field("opcode", &self.opcode().name());
                d.field("operands", &&*self.operands());
                let choices = self.choices();
                if choices != 0 {
                    d.field("choices", &format_args!("{choices:#x}"));
                }
                d.finish()
            }
        }
    };
}
