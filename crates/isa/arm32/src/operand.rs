//! Operands: what each encoding's fields hold, typed (registers,
//! conditions, immediates as the architecture defines them, shifts,
//! register lists, branch and literal targets), read from a word and
//! written back into one.
//!
//! Each encoding's operands are its template's, in its order, as
//! tools/isa-gen classifies them ([`Spec`]s): a kind, a parameter, and
//! the fields it is encoded in. Every operand has an exact inverse
//! ([`put`]): no search.

use turbonop_isa::{EncodeError, Reference, Referent};

use crate::MachineOperand;
use crate::format::{a32_expand_imm, canonical_rotation, t32_expand_imm};

/// A register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Register {
    /// A general-purpose register, R0 to R15 (SP is 13, LR 14, the PC 15).
    R(u8),
    /// A single-precision floating-point register, S0 to S31.
    S(u8),
    /// A double-precision or 64-bit vector register, D0 to D31.
    D(u8),
    /// A 128-bit vector register, Q0 to Q15.
    Q(u8),
    /// The condition flags, N, Z, C, and V (no operand names them, nor
    /// those below: their effects are implicit).
    Conditions,
    /// The greater-than-or-equal flags (GE), which the parallel additions
    /// set and `SEL` reads.
    GreaterOrEqual,
    /// The sticky saturation flag (Q).
    Saturation,
    /// The floating-point status and control register (its comparison
    /// flags, rounding mode, and cumulative flags).
    Fpscr,
}

impl Register {
    /// The stack pointer, R13.
    pub const SP: Register = Register::R(13);
    /// The link register, R14.
    pub const LR: Register = Register::R(14);
    /// The program counter, R15.
    pub const PC: Register = Register::R(15);
}

/// A condition (`cond`'s value).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Condition {
    /// Equal (Z).
    Eq,
    /// Not equal (!Z).
    Ne,
    /// Unsigned higher or same (C); CS.
    Hs,
    /// Unsigned lower (!C); CC.
    Lo,
    /// Negative (N).
    Mi,
    /// Positive or zero (!N).
    Pl,
    /// Overflow (V).
    Vs,
    /// No overflow (!V).
    Vc,
    /// Unsigned higher.
    Hi,
    /// Unsigned lower or same.
    Ls,
    /// Signed greater than or equal.
    Ge,
    /// Signed less than.
    Lt,
    /// Signed greater than.
    Gt,
    /// Signed less than or equal.
    Le,
    /// Always.
    Al,
    /// 0b1111: in a condition field, another encoding's; as IT's first
    /// condition, UNPREDICTABLE.
    Nv,
}

impl Condition {
    /// The condition `bits` (the low 4) encode.
    #[inline]
    pub const fn from_bits(bits: u32) -> Condition {
        use Condition::*;
        const ALL: [Condition; 16] = [
            Eq, Ne, Hs, Lo, Mi, Pl, Vs, Vc, Hi, Ls, Ge, Lt, Gt, Le, Al, Nv,
        ];
        ALL[(bits & 15) as usize]
    }

    /// Its encoding.
    #[inline]
    pub const fn bits(self) -> u32 {
        self as u32
    }
}

/// A kind of shift.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShiftKind {
    /// Logical shift left.
    Lsl,
    /// Logical shift right.
    Lsr,
    /// Arithmetic shift right.
    Asr,
    /// Rotate right.
    Ror,
    /// Rotate right by one, through the carry (no amount).
    Rrx,
}

impl ShiftKind {
    /// The kind `stype` encodes (RRX is ROR's, by an amount of 0).
    #[inline]
    pub const fn from_type(stype: u32) -> ShiftKind {
        match stype & 3 {
            0 => ShiftKind::Lsl,
            1 => ShiftKind::Lsr,
            2 => ShiftKind::Asr,
            _ => ShiftKind::Ror,
        }
    }

    /// Its `stype`.
    #[inline]
    pub const fn stype(self) -> u32 {
        match self {
            ShiftKind::Lsl => 0,
            ShiftKind::Lsr => 1,
            ShiftKind::Asr => 2,
            ShiftKind::Ror | ShiftKind::Rrx => 3,
        }
    }
}

/// A shift of a register by an amount, as DecodeImmShift gives it: LSL
/// by 0 to 31 (0: none), LSR and ASR by 1 to 32, ROR by 1 to 31, RRX
/// (amount 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Shift {
    /// Its kind.
    pub kind: ShiftKind,
    /// By how many bits.
    pub amount: u8,
}

impl Shift {
    /// No shift (LSL #0).
    pub const NONE: Shift = Shift {
        kind: ShiftKind::Lsl,
        amount: 0,
    };

    /// `kind` by `amount`.
    #[inline]
    pub const fn new(kind: ShiftKind, amount: u8) -> Shift {
        Shift { kind, amount }
    }
}

/// A list of general-purpose registers: bit `n` is Rn.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RegisterList(pub u16);

/// Consecutive floating-point registers (VLDM's, VPUSH's): S or D.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegisterRange {
    /// The first.
    pub first: Register,
    /// How many: at least one, ending at S31 or D31 at the latest, and
    /// at most 16 D registers (other counts are UNPREDICTABLE: words with
    /// them don't decode, nor do machine instructions encode).
    pub count: u8,
}

/// What an operand is (tools/isa-gen's classification of a template's
/// operand).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A general-purpose register (param 1: its number given again in a
    /// second field, REV's and CLZ's Rm).
    Gpr,
    /// The general-purpose register after the field's (LDRD's Rt2).
    GprNext,
    /// An S register (Vd:D).
    Sreg,
    /// The S register after the field's (VMOV's Sm1).
    SregNext,
    /// A D register (D:Vd).
    Dreg,
    /// A Q register (D:Vd, halved).
    Qreg,
    /// A condition.
    Condition,
    /// An immediate (param: its [`Transform`], and MOVW's or MOVT's flag).
    Immediate,
    /// An immediate signed by U, its first field.
    SignedImmediate,
    /// A branch's or literal's target (param: its [`Layout`]).
    Label,
    /// A shift by an amount: its type (2 bits, or SSAT's 1), then the
    /// amount.
    Shift,
    /// A shift by a register: its type, then the register.
    RegisterShift,
    /// A list of general-purpose registers (param: its extra bits).
    List,
    /// Consecutive S (param 0) or D (param 1) registers, and their count
    /// (`imm8`, in words).
    VfpList,
    /// Writeback (W).
    Writeback,
    /// An index subtracted (U clear).
    Subtract,
    /// Uninterpreted: its fields' bits (Advanced SIMD's data types,
    /// sizes, alignments, scalars; param 1: the bits no template operand
    /// names).
    Field,
    /// A bitfield's width: its msb, then its lsb's fields.
    BitfieldWidth,
}

/// An immediate's transform (a [`Kind::Immediate`]'s param's low bits).
pub(crate) mod transform {
    #[allow(dead_code)] // (The default.)
    pub const PLAIN: u8 = 0;
    pub const TIMES2: u8 = 1;
    pub const TIMES4: u8 = 2;
    pub const PLUS1: u8 = 3;
    pub const ZERO_IS_32: u8 = 4;
    pub const MOD_IMM_A32: u8 = 5;
    pub const MOD_IMM_T32: u8 = 6;
    /// MOVW's 16 bits: a relocation's low half.
    pub const MOVE_LOW: u8 = 0x10;
    /// MOVT's: its high half.
    pub const MOVE_HIGH: u8 = 0x20;
}

/// Where a branch's or literal's target is, and how its fields hold it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Layout {
    /// B, BL (A32): imm24, in words, from the PC (8 on).
    A32Branch,
    /// BLX (A32, to T32): imm24:H, in halfwords.
    A32BranchExchange,
    /// B.W, BL (T32): S:I1:I2:imm10:imm11, in halfwords (25 bits).
    T32Branch,
    /// BLX (T32, to A32): S:I1:I2:imm10H:imm10L, in words, from the PC
    /// aligned to a word.
    T32BranchExchange,
    /// `B<c>.W` (T32): S:J2:J1:imm6:imm11, in halfwords (21 bits).
    T32ConditionalBranch,
    /// `B<c>` (T16): imm8, in halfwords.
    T16ConditionalBranch,
    /// B (T16): imm11, in halfwords.
    T16Branch,
    /// CBZ, CBNZ: i:imm5, in halfwords, forward.
    T16CompareBranch,
    /// A32 literal loads: U, imm12 bytes, from the PC.
    A32Literal,
    /// A32 LDRD, LDRH, LDRSB, LDRSH literal: U, imm4H:imm4L bytes.
    A32LiteralSplit,
    /// T32 literal loads: U, imm12 bytes, from the PC aligned to a word.
    T32Literal,
    /// LDRD, VLDR, LDC literal: U, imm8 words, from the PC aligned to a
    /// word.
    LiteralTimes4,
    /// VLDR (half precision) literal: U, imm8 halfwords.
    LiteralTimes2,
    /// T16 literal loads and ADR: imm8 words, forward, from the PC
    /// aligned to a word.
    T16Literal,
    /// ADR (A32, ADD to the PC): a modified immediate.
    A32AddressAdd,
    /// ADR (A32, SUB from the PC): a modified immediate.
    A32AddressSubtract,
    /// ADR.W (T32, ADDW to the PC aligned to a word): i:imm3:imm8.
    T32AddressAdd,
    /// ADR.W (T32, SUBW): i:imm3:imm8.
    T32AddressSubtract,
}

impl Layout {
    const ALL: [Layout; 18] = [
        Layout::A32Branch,
        Layout::A32BranchExchange,
        Layout::T32Branch,
        Layout::T32BranchExchange,
        Layout::T32ConditionalBranch,
        Layout::T16ConditionalBranch,
        Layout::T16Branch,
        Layout::T16CompareBranch,
        Layout::A32Literal,
        Layout::A32LiteralSplit,
        Layout::T32Literal,
        Layout::LiteralTimes4,
        Layout::LiteralTimes2,
        Layout::T16Literal,
        Layout::A32AddressAdd,
        Layout::A32AddressSubtract,
        Layout::T32AddressAdd,
        Layout::T32AddressSubtract,
    ];

    #[inline]
    pub(crate) fn of(param: u8) -> Layout {
        Layout::ALL[usize::from(param) % Layout::ALL.len()]
    }

    /// Whether its instruction is 16 bits.
    #[inline]
    pub fn is_narrow(self) -> bool {
        matches!(
            self,
            Layout::T16ConditionalBranch
                | Layout::T16Branch
                | Layout::T16CompareBranch
                | Layout::T16Literal
        )
    }

    /// Whether it is a branch's (its target code, not data).
    #[inline]
    pub fn is_branch(self) -> bool {
        (self as u8) <= Layout::T16CompareBranch as u8
    }

    /// Whether the branch goes to T32 code: its target's low bit, the
    /// Thumb bit, is set in a reference's value (and isn't part of the
    /// distance).
    #[inline]
    pub fn to_thumb(self, thumb: bool) -> bool {
        match self {
            Layout::A32BranchExchange => true,
            Layout::T32BranchExchange => false,
            _ => thumb,
        }
    }

    /// The address its distance is from: the PC (the instruction's
    /// address, plus 8 in A32, 4 in T32), aligned to a word where the
    /// layout says.
    #[inline]
    pub fn base(self, place: u64, thumb: bool) -> u64 {
        let pc = place.wrapping_add(if thumb { 4 } else { 8 });
        match self {
            Layout::T32BranchExchange
            | Layout::T32Literal
            | Layout::LiteralTimes4
            | Layout::LiteralTimes2
            | Layout::T16Literal
            | Layout::T32AddressAdd
            | Layout::T32AddressSubtract => pc & !3,
            _ => pc,
        }
    }

    /// The distance `word`'s fields hold.
    pub fn distance(self, w: u32) -> i64 {
        let b = |hi: u8, lo: u8| bits(w, hi, lo);
        let u = |m: u32| -> i64 {
            if b(23, 23) == 1 {
                i64::from(m)
            } else {
                -i64::from(m)
            }
        };
        let (s, j1, j2) = (b(26, 26), b(13, 13), b(11, 11));
        let i1 = !(j1 ^ s) & 1;
        let i2 = !(j2 ^ s) & 1;
        match self {
            Layout::A32Branch => sign_extend(b(23, 0) << 2, 26),
            Layout::A32BranchExchange => sign_extend(b(23, 0) << 2 | b(24, 24) << 1, 26),
            Layout::T32Branch => sign_extend(
                s << 24 | i1 << 23 | i2 << 22 | b(25, 16) << 12 | b(10, 0) << 1,
                25,
            ),
            Layout::T32BranchExchange => sign_extend(
                s << 24 | i1 << 23 | i2 << 22 | b(25, 16) << 12 | b(10, 1) << 2,
                25,
            ),
            Layout::T32ConditionalBranch => sign_extend(
                s << 20 | j2 << 19 | j1 << 18 | b(21, 16) << 12 | b(10, 0) << 1,
                21,
            ),
            Layout::T16ConditionalBranch => sign_extend(b(7, 0) << 1, 9),
            Layout::T16Branch => sign_extend(b(10, 0) << 1, 12),
            Layout::T16CompareBranch => i64::from(b(9, 9) << 6 | b(7, 3) << 1),
            Layout::A32Literal | Layout::T32Literal => u(b(11, 0)),
            Layout::A32LiteralSplit => u(b(11, 8) << 4 | b(3, 0)),
            Layout::LiteralTimes4 => u(b(7, 0) * 4),
            Layout::LiteralTimes2 => u(b(7, 0) * 2),
            Layout::T16Literal => i64::from(b(7, 0) * 4),
            Layout::A32AddressAdd => i64::from(a32_expand_imm(b(11, 0))),
            Layout::A32AddressSubtract => -i64::from(a32_expand_imm(b(11, 0))),
            Layout::T32AddressAdd => i64::from(b(26, 26) << 11 | b(14, 12) << 8 | b(7, 0)),
            Layout::T32AddressSubtract => -i64::from(b(26, 26) << 11 | b(14, 12) << 8 | b(7, 0)),
        }
    }

    /// The target `word` (at `place`) names.
    #[inline]
    pub fn target(self, w: u32, place: u64, thumb: bool) -> u64 {
        self.base(place, thumb)
            .wrapping_add_signed(self.distance(w))
            & 0xFFFF_FFFF
    }

    /// Whether U says its distance's sign.
    #[inline]
    fn is_signed(self) -> bool {
        matches!(
            self,
            Layout::A32Literal
                | Layout::A32LiteralSplit
                | Layout::T32Literal
                | Layout::LiteralTimes4
                | Layout::LiteralTimes2
        )
    }

    /// `w` with its fields holding a distance of 0, canonically (U set, no
    /// rotation) but for the choices its fields hold: a distance of 0
    /// already (a literal's -0, ADR's rotation of 0), or a rotation that
    /// isn't the canonical one for its value.
    pub(crate) fn zeroed(self, w: u32, operand: u8) -> Result<u32, EncodeError> {
        if self.distance(w) == 0 {
            return Ok(w);
        }
        if matches!(self, Layout::A32AddressAdd | Layout::A32AddressSubtract) {
            let field = bits(w, 11, 0);
            if a32_encode_imm(a32_expand_imm(field)) != Some(field) {
                return Ok(set_bits(w, 7, 0, 0));
            }
        }
        self.canonical_zero(w, operand)
    }

    /// `w` with its fields holding a distance of 0, canonically.
    pub(crate) fn canonical_zero(self, w: u32, operand: u8) -> Result<u32, EncodeError> {
        let w = if self.is_signed() {
            set_bits(w, 23, 23, 1)
        } else {
            w
        };
        let w = if matches!(self, Layout::A32AddressAdd | Layout::A32AddressSubtract) {
            set_bits(w, 11, 0, 0)
        } else {
            w
        };
        self.put(w, 0, operand)
    }

    /// `word` with its fields holding `distance` (`operand`: which
    /// operand it is, for errors). Where they hold it already, as they
    /// are (a literal's -0, ADR's rotation: choices).
    pub fn put(self, w: u32, distance: i64, operand: u8) -> Result<u32, EncodeError> {
        // (Modulo 2^32: addresses are 32 bits.)
        if self.distance(w).wrapping_sub(distance) as u32 == 0 {
            return Ok(w);
        }
        let out = EncodeError::OutOfRange { operand };
        let misaligned = EncodeError::Misaligned { operand };
        let fits =
            |d: i64, width: u32| (-(1i64 << (width - 1))..(1i64 << (width - 1))).contains(&d);
        let aligned = |d: i64, unit: i64| {
            if d % unit == 0 {
                Ok(())
            } else {
                Err(misaligned)
            }
        };
        // U and a magnitude below `limit`.
        let signed = |d: i64, limit: i64| -> Result<(u32, u32), EncodeError> {
            let m = d.unsigned_abs();
            if m >= limit as u64 {
                return Err(out);
            }
            Ok((u32::from(d >= 0), m as u32))
        };
        let set = |w: u32, hi: u8, lo: u8, v: u32| set_bits(w, hi, lo, v);
        Ok(match self {
            Layout::A32Branch => {
                aligned(distance, 4)?;
                if !fits(distance, 26) {
                    return Err(out);
                }
                set(w, 23, 0, (distance >> 2) as u32)
            }
            Layout::A32BranchExchange => {
                aligned(distance, 2)?;
                if !fits(distance, 26) {
                    return Err(out);
                }
                let w = set(w, 23, 0, (distance >> 2) as u32);
                set(w, 24, 24, (distance >> 1) as u32)
            }
            Layout::T32Branch | Layout::T32BranchExchange => {
                let unit = if self == Layout::T32Branch { 2 } else { 4 };
                aligned(distance, unit)?;
                if !fits(distance, 25) {
                    return Err(out);
                }
                let v = distance as u32;
                let s = v >> 24 & 1;
                let (i1, i2) = (v >> 23 & 1, v >> 22 & 1);
                let w = set(w, 26, 26, s);
                let w = set(w, 13, 13, !(i1 ^ s) & 1);
                let w = set(w, 11, 11, !(i2 ^ s) & 1);
                let w = set(w, 25, 16, v >> 12);
                if self == Layout::T32Branch {
                    set(w, 10, 0, v >> 1)
                } else {
                    set(w, 10, 1, v >> 2)
                }
            }
            Layout::T32ConditionalBranch => {
                aligned(distance, 2)?;
                if !fits(distance, 21) {
                    return Err(out);
                }
                let v = distance as u32;
                let w = set(w, 26, 26, v >> 20);
                let w = set(w, 11, 11, v >> 19);
                let w = set(w, 13, 13, v >> 18);
                let w = set(w, 21, 16, v >> 12);
                set(w, 10, 0, v >> 1)
            }
            Layout::T16ConditionalBranch => {
                aligned(distance, 2)?;
                if !fits(distance, 9) {
                    return Err(out);
                }
                set(w, 7, 0, (distance >> 1) as u32)
            }
            Layout::T16Branch => {
                aligned(distance, 2)?;
                if !fits(distance, 12) {
                    return Err(out);
                }
                set(w, 10, 0, (distance >> 1) as u32)
            }
            Layout::T16CompareBranch => {
                aligned(distance, 2)?;
                if !(0..128).contains(&distance) {
                    return Err(out);
                }
                let v = distance as u32;
                set(set(w, 9, 9, v >> 6), 7, 3, v >> 1)
            }
            Layout::A32Literal | Layout::T32Literal => {
                let (u, m) = signed(distance, 4096)?;
                set(set(w, 23, 23, u), 11, 0, m)
            }
            Layout::A32LiteralSplit => {
                let (u, m) = signed(distance, 256)?;
                set(set(set(w, 23, 23, u), 11, 8, m >> 4), 3, 0, m)
            }
            Layout::LiteralTimes4 | Layout::LiteralTimes2 => {
                let unit = if self == Layout::LiteralTimes4 { 4 } else { 2 };
                aligned(distance, unit)?;
                let (u, m) = signed(distance / unit, 256)?;
                set(set(w, 23, 23, u), 7, 0, m)
            }
            Layout::T16Literal => {
                aligned(distance, 4)?;
                if !(0..1024).contains(&distance) {
                    return Err(out);
                }
                set(w, 7, 0, (distance / 4) as u32)
            }
            Layout::A32AddressAdd | Layout::A32AddressSubtract => {
                let d = if self == Layout::A32AddressAdd {
                    distance
                } else {
                    -distance
                };
                // (Addresses are 32 bits: the distance wraps.)
                let imm = d as u32;
                // (Its rotation kept where it holds: a choice.)
                let rot = bits(w, 11, 8);
                let kept = imm.rotate_left(2 * rot);
                if rot != 0 && kept <= 255 {
                    return Ok(set(w, 7, 0, kept));
                }
                set(w, 11, 0, a32_encode_imm(imm).ok_or(out)?)
            }
            Layout::T32AddressAdd | Layout::T32AddressSubtract => {
                let d = if self == Layout::T32AddressAdd {
                    distance
                } else {
                    -distance
                };
                if !(0..4096).contains(&d) {
                    return Err(out);
                }
                let v = d as u32;
                set(set(set(w, 26, 26, v >> 11), 14, 12, v >> 8), 7, 0, v)
            }
        })
    }
}

/// An operand of an encoding, as the tables describe it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Spec {
    pub kind: Kind,
    pub param: u8,
    /// Its fields' bits (hi, lo), in the order the kind reads them.
    pub fields: &'static [(u8, u8)],
}

impl Spec {
    /// Whether it is the bits no template operand names (an operand that
    /// may be left out: its bits are then 0).
    #[inline]
    pub fn is_other(&self) -> bool {
        self.kind == Kind::Field && self.param == 1
    }

    /// Whether a reference can be its value: a label, or MOVW's and
    /// MOVT's 16 bits.
    #[inline]
    pub fn refers(&self) -> bool {
        self.kind == Kind::Label
            || self.kind == Kind::Immediate
                && self.param & (transform::MOVE_LOW | transform::MOVE_HIGH) != 0
    }
}

/// Bits `hi` to `lo` of `w`.
#[inline]
pub(crate) fn bits(w: u32, hi: u8, lo: u8) -> u32 {
    (w >> lo) & (field_mask(hi, lo) >> lo)
}

/// The mask of bits `hi` to `lo`.
#[inline]
pub(crate) fn field_mask(hi: u8, lo: u8) -> u32 {
    let width = u32::from(hi.saturating_sub(lo)) + 1;
    let low = if width >= 32 {
        u32::MAX
    } else {
        (1 << width) - 1
    };
    low.checked_shl(u32::from(lo)).unwrap_or(0)
}

/// `w` with bits `hi` to `lo` set to `v`'s low bits.
#[inline]
pub(crate) fn set_bits(w: u32, hi: u8, lo: u8, v: u32) -> u32 {
    let m = field_mask(hi, lo);
    (w & !m) | (v.checked_shl(u32::from(lo)).unwrap_or(0) & m)
}

/// The fields' bits, concatenated (the first most significant), and
/// their width.
#[inline]
fn concat(w: u32, fields: &[(u8, u8)]) -> (u32, u32) {
    fields.iter().fold((0, 0), |(v, width), &(hi, lo)| {
        let n = u32::from(hi.saturating_sub(lo)) + 1;
        (v.checked_shl(n).unwrap_or(0) | bits(w, hi, lo), width + n)
    })
}

/// `w` with the fields holding `v` (concatenated as [`concat`] reads them),
/// if it fits.
#[inline]
fn scatter(mut w: u32, fields: &[(u8, u8)], mut v: u32) -> Option<u32> {
    for &(hi, lo) in fields.iter().rev() {
        let n = u32::from(hi.saturating_sub(lo)) + 1;
        w = set_bits(w, hi, lo, v);
        v = v.checked_shr(n).unwrap_or(0);
    }
    (v == 0).then_some(w)
}

fn sign_extend(v: u32, width: u32) -> i64 {
    let shift = 64 - width;
    (i64::from(v) << shift) >> shift
}

/// `imm` as an A32 modified immediate, rotated as LLVM rotates it.
pub(crate) fn a32_encode_imm(imm: u32) -> Option<u32> {
    let rot = canonical_rotation(imm);
    let imm8 = imm.rotate_left(rot);
    (imm8 <= 255).then_some((rot / 2) << 8 | imm8)
}

/// `imm` as a T32 modified immediate: a byte, a byte repeated (as LLVM
/// prefers), or a rotated one.
pub(crate) fn t32_encode_imm(imm: u32) -> Option<u32> {
    let b = imm & 0xFF;
    if imm <= 0xFF {
        return Some(imm);
    }
    if imm == b << 16 | b {
        return Some(0x100 | b);
    }
    let h = imm >> 8 & 0xFF;
    if imm == h << 24 | h << 8 {
        return Some(0x200 | h);
    }
    if imm == b * 0x0101_0101 {
        return Some(0x300 | b);
    }
    // A byte with its top bit set, rotated right by 8 to 31.
    let lz = imm.leading_zeros();
    let rot = (lz + 8) & 31;
    let v = imm.rotate_left(rot);
    if lz < 24 && v & !0xFF == 0 && v & 0x80 != 0 && rot >= 8 {
        return Some(rot << 7 | (v & 0x7F));
    }
    None
}

/// An immediate's value from its fields' bits.
fn immediate(param: u8, raw: u32) -> i64 {
    let raw64 = i64::from(raw);
    match param & 0xF {
        transform::TIMES2 => raw64 * 2,
        transform::TIMES4 => raw64 * 4,
        transform::PLUS1 => raw64 + 1,
        transform::ZERO_IS_32 if raw == 0 => 32,
        transform::MOD_IMM_A32 => i64::from(a32_expand_imm(raw)),
        transform::MOD_IMM_T32 => i64::from(t32_expand_imm(raw)),
        _ => raw64,
    }
}

/// The fields' bits for an immediate's value (`width` bits of them).
fn immediate_bits(param: u8, v: i64, width: u32, operand: u8) -> Result<u32, EncodeError> {
    let out = EncodeError::OutOfRange { operand };
    let misaligned = EncodeError::Misaligned { operand };
    // (A 32-bit value may be given signed.)
    let word = |v: i64| -> Result<u32, EncodeError> {
        u32::try_from(v)
            .or_else(|_| i32::try_from(v).map(|v| v as u32))
            .map_err(|_| out)
    };
    let raw = match param & 0xF {
        transform::TIMES2 | transform::TIMES4 => {
            let unit = if param & 0xF == transform::TIMES2 {
                2
            } else {
                4
            };
            if v % unit != 0 {
                return Err(misaligned);
            }
            v / unit
        }
        transform::PLUS1 => v - 1,
        transform::ZERO_IS_32 if v == 32 => 0,
        transform::ZERO_IS_32 if v == 0 => return Err(out),
        transform::MOD_IMM_A32 => return a32_encode_imm(word(v)?).ok_or(out),
        transform::MOD_IMM_T32 => return t32_encode_imm(word(v)?).ok_or(out),
        _ => v,
    };
    if raw < 0 || (width < 32 && raw >= 1i64 << width) || raw > i64::from(u32::MAX) {
        return Err(out);
    }
    Ok(raw as u32)
}

/// Operand `spec` of the word `w` of an instruction at `place`.
pub(crate) fn operand(spec: &Spec, w: u32, place: u64, thumb: bool) -> MachineOperand {
    let (raw, width) = concat(w, spec.fields);
    let first = |n: usize| spec.fields.get(n).map_or(0, |&(hi, lo)| bits(w, hi, lo));
    let rest = |n: usize| concat(w, spec.fields.get(n..).unwrap_or(&[])).0;
    match spec.kind {
        Kind::Gpr if spec.param == 1 => MachineOperand::Register(Register::R(first(0) as u8)),
        Kind::Gpr => MachineOperand::Register(Register::R(raw as u8 & 15)),
        Kind::GprNext => MachineOperand::Register(Register::R((raw as u8 + 1) & 15)),
        Kind::Sreg => MachineOperand::Register(Register::S(raw as u8 & 31)),
        Kind::SregNext => MachineOperand::Register(Register::S((raw as u8 + 1) & 31)),
        Kind::Dreg => MachineOperand::Register(Register::D(raw as u8 & 31)),
        Kind::Qreg => MachineOperand::Register(Register::Q((raw >> 1) as u8 & 15)),
        Kind::Condition => MachineOperand::Condition(Condition::from_bits(raw)),
        Kind::Immediate => MachineOperand::Immediate(immediate(spec.param, raw)),
        Kind::SignedImmediate => {
            let m = immediate(spec.param, rest(1));
            MachineOperand::Immediate(if first(0) == 1 { m } else { -m })
        }
        #[allow(clippy::cast_possible_wrap)] // An address's bits.
        Kind::Label => {
            let t = Layout::of(spec.param).target(w, place, thumb);
            MachineOperand::Address(Reference::address(Referent::Image, t as i64))
        }
        Kind::Shift => {
            let one = spec.param == 1;
            let t = if one { first(0) * 2 } else { first(0) };
            let amount = rest(1);
            MachineOperand::Shift(match (t, amount) {
                (0, n) => Shift::new(ShiftKind::Lsl, n as u8),
                (3, 0) => Shift::new(ShiftKind::Rrx, 1),
                (1 | 2, 0) => Shift::new(ShiftKind::from_type(t), 32),
                (t, n) => Shift::new(ShiftKind::from_type(t), n as u8),
            })
        }
        Kind::RegisterShift => MachineOperand::RegisterShift(
            ShiftKind::from_type(first(0)),
            Register::R(first(1) as u8 & 15),
        ),
        Kind::List => {
            let mut mask = first(0);
            match spec.param {
                0xFF => mask |= 1 << 15,
                14 | 15 => mask |= first(1) << spec.param,
                0xFE => mask |= first(1) << 15 | first(2) << 14,
                _ => {}
            }
            MachineOperand::List(RegisterList(mask as u16))
        }
        Kind::VfpList => {
            let (start, count) = (concat(w, spec.fields.get(..2).unwrap_or(&[])).0, first(2));
            MachineOperand::Registers(if spec.param == 1 {
                RegisterRange {
                    first: Register::D(start as u8 & 31),
                    count: (count / 2) as u8,
                }
            } else {
                RegisterRange {
                    first: Register::S(start as u8 & 31),
                    count: count as u8,
                }
            })
        }
        Kind::Writeback => MachineOperand::Writeback(raw == 1),
        Kind::Subtract => MachineOperand::Subtract(raw == 0),
        Kind::Field => MachineOperand::Field(raw),
        Kind::BitfieldWidth => {
            let msb = i64::from(first(0));
            let lsb = i64::from(rest(1));
            let _ = width;
            MachineOperand::Immediate(msb - lsb + 1)
        }
    }
}

/// `w` with operand `spec` holding `o` (operand `j`): its fields
/// written, the rest of `w` as it was. A reference's field holds 0 (a
/// distance of 0).
pub(crate) fn put(spec: &Spec, o: &MachineOperand, w: u32, j: u8) -> Result<u32, EncodeError> {
    let invalid = EncodeError::InvalidOperands;
    let out = EncodeError::OutOfRange { operand: j };
    let fields = spec.fields;
    let width = fields
        .iter()
        .map(|&(hi, lo)| u32::from(hi.saturating_sub(lo)) + 1)
        .sum::<u32>();
    let all = |w: u32, v: u32| scatter(w, fields, v).ok_or(out);
    let at = |w: u32, n: usize, v: u32| -> Result<u32, EncodeError> {
        let &(hi, lo) = fields.get(n).ok_or(invalid)?;
        if u64::from(v) >> (u32::from(hi - lo) + 1) != 0 {
            return Err(out);
        }
        Ok(set_bits(w, hi, lo, v))
    };
    let tail = |w: u32, n: usize, v: u32| scatter(w, fields.get(n..).unwrap_or(&[]), v).ok_or(out);
    match (spec.kind, *o) {
        (Kind::Gpr, MachineOperand::Register(Register::R(n))) if spec.param == 1 => {
            let w = at(w, 0, u32::from(n))?;
            at(w, 1, u32::from(n))
        }
        (Kind::Gpr, MachineOperand::Register(Register::R(n))) => all(w, u32::from(n)),
        (Kind::GprNext, MachineOperand::Register(Register::R(n))) => {
            all(w, u32::from(n).checked_sub(1).ok_or(out)?)
        }
        (Kind::Sreg, MachineOperand::Register(Register::S(n)))
        | (Kind::Dreg, MachineOperand::Register(Register::D(n))) => all(w, u32::from(n)),
        (Kind::SregNext, MachineOperand::Register(Register::S(n))) => {
            all(w, u32::from(n).checked_sub(1).ok_or(out)?)
        }
        (Kind::Qreg, MachineOperand::Register(Register::Q(n))) => all(w, u32::from(n) * 2),
        (Kind::Condition, MachineOperand::Condition(c)) => all(w, c.bits()),
        (Kind::Immediate, MachineOperand::Immediate(v)) => {
            all(w, immediate_bits(spec.param, v, width, j)?)
        }
        // (A reference's value: 0, for now.)
        (Kind::Immediate, MachineOperand::Reference(_)) if spec.refers() => all(w, 0),
        (Kind::SignedImmediate, MachineOperand::Immediate(v)) => {
            let m = immediate_bits(spec.param, v.abs(), width - 1, j)?;
            let w = at(w, 0, u32::from(v >= 0))?;
            tail(w, 1, m)
        }
        (Kind::Label, MachineOperand::Address(_)) => Layout::of(spec.param).canonical_zero(w, j),
        (Kind::Shift, MachineOperand::Shift(s)) => {
            let one = spec.param == 1;
            let (t, n) = match (s.kind, s.amount) {
                (ShiftKind::Lsl, n @ 0..=31) => (0, u32::from(n)),
                (ShiftKind::Lsr, 32) => (1, 0),
                (ShiftKind::Asr, 32) => (2, 0),
                (ShiftKind::Lsr | ShiftKind::Asr | ShiftKind::Ror, n @ 1..=31) => {
                    (s.kind.stype(), u32::from(n))
                }
                (ShiftKind::Rrx, 1) => (3, 0),
                _ => return Err(out),
            };
            let t = if one {
                match t {
                    0 => 0,
                    2 => 1,
                    _ => return Err(invalid),
                }
            } else {
                t
            };
            let w = at(w, 0, t)?;
            tail(w, 1, n)
        }
        (Kind::RegisterShift, MachineOperand::RegisterShift(k, Register::R(n)))
            if k != ShiftKind::Rrx =>
        {
            let w = at(w, 0, k.stype())?;
            at(w, 1, u32::from(n))
        }
        (Kind::List, MachineOperand::List(RegisterList(mask))) => {
            let mask = u32::from(mask);
            let (list, extra) = match spec.param {
                0xFF => {
                    if mask & 0x8000 == 0 {
                        return Err(invalid);
                    }
                    (mask & 0x7FFF, 0)
                }
                14 | 15 => (mask & !(1 << spec.param), at(0, 1, mask >> spec.param & 1)?),
                0xFE => (
                    mask & 0x3FFF,
                    at(at(0, 1, mask >> 15 & 1)?, 2, mask >> 14 & 1)?,
                ),
                _ => (mask, 0),
            };
            let w = at(w, 0, list)?;
            let extras = fields
                .iter()
                .skip(1)
                .fold(0, |m, &(hi, lo)| m | field_mask(hi, lo));
            Ok(w & !extras | extra)
        }
        (Kind::VfpList, MachineOperand::Registers(r)) => {
            let (n, count) = match (spec.param, r.first) {
                (1, Register::D(n)) => (n, u32::from(r.count) * 2),
                (0, Register::S(n)) => (n, u32::from(r.count)),
                _ => return Err(invalid),
            };
            let w = scatter(w, fields.get(..2).ok_or(invalid)?, u32::from(n)).ok_or(out)?;
            at(w, 2, count)
        }
        (Kind::Writeback, MachineOperand::Writeback(b)) => all(w, u32::from(b)),
        (Kind::Subtract, MachineOperand::Subtract(b)) => all(w, u32::from(!b)),
        (Kind::Field, MachineOperand::Field(v)) => all(w, v),
        (Kind::BitfieldWidth, MachineOperand::Immediate(v)) => {
            // (The lsb, written before, read back.)
            let lsb = i64::from(concat(w, fields.get(1..).unwrap_or(&[])).0);
            let msb = u32::try_from(v + lsb - 1).map_err(|_| out)?;
            at(w, 0, msb)
        }
        _ => Err(invalid),
    }
}
