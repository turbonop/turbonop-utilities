// Fields are written as their bytes: values are narrowed to the width the
// encoding defines, after the checks that they fit.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

//! Encoding: machine instructions back to bytes ([`turbonop_isa::Encode`]).
//!
//! A mnemonic's forms (the generator's reverse index, in the decoder's
//! order: by map, then opcode, then the more specific first) are tried
//! one by one. A form takes the operands if, for some operand size,
//! vector length, and W, each operand is what decoding that form would
//! give (the decoder's own size rules: [`Context`]); then its prefixes
//! (legacy, REX, REX2, VEX, EVEX, XOP), ModRM, SIB, displacement (the
//! shortest; EVEX's disp8*N), immediates, and 3DNow!'s suffix are laid
//! out. Of the forms that take them, the shortest is canonical (the first
//! of equals); a reference in an immediate prefers the widest field. The
//! bytes must then decode to the same form, sizes, and operands, or the
//! next is tried.
//!
//! A decoded instruction's [`EncodingChoices`] say how its bytes differ
//! from its form's canonical encoding (the form itself, if it isn't the
//! canonical one): its legacy prefix bytes, REX or REX2, a three-byte
//! VEX, the payload bits no operand reads, the displacement's width, a
//! SIB byte without an index, ModRM and SIB bits no operand reads, and an
//! `is4` byte's low bits. They are applied where they can be, and the
//! result kept if it decodes to the same instruction; else the canonical
//! encoding is used.

use turbonop_isa::{
    Encode, EncodeError, Fixup, Lengths, Numeric, Part, Reference, Referent, Relation, Resolver,
    Symbolizer,
};

use crate::decode::{self, Context};
use crate::instruction::{layout, state};
use crate::machine::{
    EncodingChoices, ImmediateOperand, MAX_OPERANDS, MachineInstruction, MachineOperand,
    MachineOperands, MemoryOperand, Number, choice, truncate,
};
use crate::spec::{Entry, Loc, attr, map};
use crate::tables::{ENTRIES, FORM_OPCODES, HAS_MODRM, MNEMONIC_FORM_STARTS, MNEMONIC_FORMS};
use crate::{
    EncodedInstruction, Encoding, MemorySize, Mnemonic, Mode, Operand, Register, RegisterClass,
    Rounding, X86, prefix,
};

/// Where in an x86 instruction a reference's value goes, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// A branch's target, as a signed 8-bit displacement from the
    /// instruction's end (the field is its last byte).
    Relative8,
    /// The same, 16 bits.
    Relative16,
    /// The same, 32 bits.
    Relative32,
    /// A RIP-relative displacement: 32 bits, from the instruction's end,
    /// which is `after` bytes past the field's (its immediates).
    RipRelative {
        /// The bytes after the field.
        after: u8,
    },
    /// A displacement (absolute, or added to registers): `size` bytes,
    /// sign-extended to the address size.
    Displacement {
        /// 2 or 4.
        size: u8,
    },
    /// An immediate of `size` bytes, sign-extended to its operand's size
    /// (`signed`) or not.
    Immediate {
        /// 1, 2, 4, or 8.
        size: u8,
        /// Sign-extended to a wider operand.
        signed: bool,
    },
    /// A `moffs` address: `size` bytes.
    MemoryOffset {
        /// 2, 4, or 8.
        size: u8,
    },
    /// A far pointer's offset: `size` bytes.
    FarOffset {
        /// 2 or 4.
        size: u8,
    },
    /// A far pointer's segment: 2 bytes.
    FarSegment,
}

impl Field {
    /// Its size in bytes.
    fn size(self) -> u8 {
        match self {
            Field::Relative8 => 1,
            Field::Relative16 | Field::FarSegment => 2,
            Field::Relative32 | Field::RipRelative { .. } => 4,
            Field::Displacement { size }
            | Field::Immediate { size, .. }
            | Field::MemoryOffset { size }
            | Field::FarOffset { size } => size,
        }
    }

    /// Whether it holds a distance from the instruction's end.
    fn relative(self) -> bool {
        matches!(
            self,
            Field::Relative8 | Field::Relative16 | Field::Relative32 | Field::RipRelative { .. }
        )
    }
}

/// A number's value, as encoding sees it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Value {
    /// What is encoded (0 when not known).
    value: i64,
    /// A reference: its fields at their widest.
    reference: bool,
    /// Known: a constant, or a resolved reference.
    known: bool,
}

impl Value {
    const fn constant(value: i64) -> Self {
        Value {
            value,
            reference: false,
            known: true,
        }
    }
}

/// What encoding asks of a number's value. Of a reference's, the answers
/// are all that decide how it encodes (a constant's never change): an
/// encoding whose answers are the same is the same but for the values
/// written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Question {
    /// Whether it is known.
    Known,
    /// Whether it is unknown or, of an operand of `operand_size` bytes
    /// (its bits truncated to them), sign-extends from `size` bytes.
    Signed { size: u8, operand_size: u8 },
    /// Whether it is unknown or a number of `size` bytes, signed or not.
    Fits { size: u8 },
    /// Whether it is unknown or reached from `end` bytes past the place,
    /// in `size` bytes, the sum truncated to `width` bytes.
    Reaches { end: u8, width: u8, size: u8 },
}

impl Question {
    /// Its answer for `v`, encoded at `place`.
    fn answer(self, v: Value, place: u64) -> bool {
        match self {
            Question::Known => v.known,
            _ if !v.known => true,
            Question::Signed { size, operand_size } => {
                let value = truncate(v.value, operand_size);
                truncate(sign_extend(value, size), operand_size) == value
            }
            Question::Fits { size } => fits(v.value, size),
            Question::Reaches { end, width, size } => {
                relative(v.value, place.wrapping_add(u64::from(end)), width, size).is_some()
            }
        }
    }
}

/// A question asked of number `number`'s value, and its answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Asked {
    number: u8,
    question: Question,
    answer: bool,
}

/// The most questions of references' values a trace holds.
const MAX_ASKED: usize = 6;

/// The questions an encoding asked of its references' values, each once,
/// and their answers.
#[derive(Clone, Copy, Debug)]
struct Trace {
    asked: [Asked; MAX_ASKED],
    count: u8,
    /// More were asked than it holds.
    overflowed: bool,
}

impl Trace {
    const EMPTY: Trace = Trace {
        asked: [Asked {
            number: 0,
            question: Question::Known,
            answer: false,
        }; MAX_ASKED],
        count: 0,
        overflowed: false,
    };

    fn asked(&self) -> &[Asked] {
        &self.asked[..usize::from(self.count)]
    }

    fn record(&mut self, asked: Asked) {
        if self
            .asked()
            .iter()
            .any(|a| a.number == asked.number && a.question == asked.question)
        {
            return;
        }
        match self.asked.get_mut(usize::from(self.count)) {
            Some(slot) => {
                *slot = asked;
                self.count += 1;
            }
            None => self.overflowed = true,
        }
    }
}

/// A machine instruction's numbers' values, and the questions encoding
/// asked of its references' (to replay the encoding).
struct Values {
    of: [Value; 2],
    trace: core::cell::RefCell<Trace>,
}

impl Values {
    fn new(of: [Value; 2]) -> Self {
        Values {
            of,
            trace: core::cell::RefCell::new(Trace::EMPTY),
        }
    }

    /// `question`'s answer for number `n`, encoded at `place` (recorded if
    /// it is a reference's).
    fn ask(&self, n: u8, question: Question, place: u64) -> bool {
        let v = self[n];
        let answer = question.answer(v, place);
        if v.reference
            && let Ok(mut trace) = self.trace.try_borrow_mut()
        {
            trace.record(Asked {
                number: n,
                question,
                answer,
            });
        }
        answer
    }

    /// The questions asked.
    fn trace(&self) -> Trace {
        self.trace.try_borrow().map_or(
            Trace {
                overflowed: true,
                ..Trace::EMPTY
            },
            |t| *t,
        )
    }
}

impl core::ops::Index<u8> for Values {
    type Output = Value;

    #[inline]
    fn index(&self, n: u8) -> &Value {
        &self.of[usize::from(n & 1)]
    }
}

/// How a machine instruction encodes, as `machine_instruction` found it:
/// what it encoded to, the fields its references' values were written
/// in, and the questions encoding asked of those values. Where the
/// answers are the same, encoding it again is the same but for the values
/// written: its bytes, those fields patched.
#[derive(Clone, Copy, Debug)]
struct Replay {
    encoded: EncodedInstruction,
    patches: [Option<Patch>; 2],
    trace: Trace,
    /// The mode it was encoded in (with the default features).
    mode: Mode,
}

/// A machine instruction's [`Replay`], if it has one: no part of its
/// meaning (equal and hashed as if it weren't there).
#[derive(Clone, Copy)]
pub(crate) struct Remembered(Option<Replay>);

impl Remembered {
    pub(crate) const NONE: Remembered = Remembered(None);
}

impl PartialEq for Remembered {
    #[inline]
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Remembered {}

impl core::hash::Hash for Remembered {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, _: &mut H) {}
}

impl core::fmt::Debug for Remembered {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if self.0.is_some() {
            "Remembered"
        } else {
            "None"
        })
    }
}

/// The prefix that holds the extension bits: none (or REX), VEX, EVEX,
/// XOP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Legacy,
    Vex,
    Evex,
    Xop,
}

/// What a field holds.
#[derive(Clone, Copy, Debug)]
enum Data {
    /// These bits.
    Bits(u64),
    /// Number `n`'s value.
    Number(u8),
    /// Number `n`'s distance from the instruction's end, truncated to
    /// `width` bytes (as the processor truncates the sum).
    Relative { n: u8, width: u8 },
}

/// A field of an instruction: what it holds, how wide it is, and, if a
/// reference may fill it, its kind and operand.
#[derive(Clone, Copy, Debug)]
struct Piece {
    data: Data,
    size: u8,
    field: Option<(Field, u8)>,
}

impl Default for Piece {
    fn default() -> Self {
        Piece::NONE
    }
}

impl Piece {
    const NONE: Piece = Piece {
        data: Data::Bits(0),
        size: 0,
        field: None,
    };

    const fn bits(bits: u64, size: u8) -> Self {
        Piece {
            data: Data::Bits(bits),
            size,
            field: None,
        }
    }
}

/// The VEX, EVEX, or XOP prefix's fields, and how it is written.
#[derive(Clone, Copy, Debug, Default)]
struct VexFields {
    /// The register extensions (two bits each: the low one REX's).
    r: u8,
    x: u8,
    b: u8,
    w: bool,
    /// Five bits (EVEX's V').
    vvvv: u8,
    l: u8,
    pp: u8,
    /// The map select (`mmmmm`, EVEX's `mmm`).
    map: u8,
    /// EVEX's last payload byte but V' (z, L'L, b, aaa; APX's ND, NF, SCC).
    p2: u8,
    /// EVEX: B4 (APX), not inverted, in P0 bit 3.
    b4: bool,
    /// A three-byte VEX (where a two-byte one would do, a choice).
    three: bool,
}

/// A form's encoding of a machine instruction: its parts, before the
/// numbers that depend on its length are filled in.
#[derive(Clone, Copy, Debug)]
struct Plan {
    form: u16,
    os: u8,
    asz: u8,
    /// The legacy prefix bytes.
    legacy: [u8; 14],
    legacy_len: u8,
    /// The REX byte (0: none).
    rex: u8,
    /// REX2's payload.
    rex2: Option<u8>,
    scheme: Scheme,
    vex: VexFields,
    escape: [u8; 2],
    escape_len: u8,
    opcode: u8,
    modrm: Option<u8>,
    sib: Option<u8>,
    displacement: Piece,
    /// The displacement's widths the address allows (bit n: n bytes) and
    /// whether a SIB byte without an index may be added.
    memory: MemoryShape,
    immediates: [Piece; 4],
    immediate_count: u8,
    /// Which immediate holds `is4`, if one does with bits no operand reads.
    is4: Option<u8>,
    /// 3DNow!'s opcode, after the rest.
    suffix: Option<u8>,
    /// The VEX, EVEX, or XOP payload's bits to flip (a choice).
    payload_xor: [u8; 3],
    /// The high half of a 32-bit branch displacement whose target is 16
    /// bits: the bits to flip (a choice).
    relative_high: u16,
}

/// What a ModRM memory operand's encoding may vary.
#[derive(Clone, Copy, Debug, Default)]
struct MemoryShape {
    /// The widths its displacement may be (bit n: n bytes).
    widths: u8,
    /// For a displacement of 1 byte, its scale (EVEX's N).
    scale: u16,
    /// The displacement (its value, to narrow it).
    value: i64,
    /// A SIB byte without an index may be added (the base's low bits,
    /// or 5 for none).
    sib_base: Option<u8>,
    /// The address is 16-bit (`rm` and `md` say the base).
    asz16: bool,
    /// The displacement's number, and its operand.
    number: u8,
    operand: u8,
}

/// An encoding's bytes and fixups, and the fields its references'
/// values are written in.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Encoded {
    bytes: [u8; crate::MAX_LENGTH],
    len: u8,
    fixups: [Option<Fixup<Field>>; 2],
    patches: [Option<Patch>; 2],
    /// Its patches are all its references' fields.
    replayable: bool,
}

/// A field holding a reference's value (number `number`): where it is,
/// its size, and its fixup's field and operand; a distance (truncated to
/// `width` bytes, with `high` flipping the high half of a 32-bit one for a
/// 16-bit target), or the value (`width` 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Patch {
    at: u8,
    size: u8,
    number: u8,
    width: u8,
    high: u16,
    field: Option<(Field, u8)>,
}

impl Patch {
    /// Writes its value (`values`, the instruction `len` bytes at
    /// `place`) into `bytes`, and its fixup, if it needs one, into
    /// `fixups`.
    fn write(
        &self,
        numbers: &[Number; 2],
        values: &Values,
        place: u64,
        len: u8,
        bytes: &mut [u8; crate::MAX_LENGTH],
        fixups: &mut [Option<Fixup<Field>>; 2],
    ) -> Result<(), EncodeError> {
        let n = self.number;
        let v = values[n];
        let bits = if self.width == 0 {
            v.value as u64
        } else {
            let operand = self.field.map_or(0, |f| f.1);
            let question = Question::Reaches {
                end: len,
                width: self.width,
                size: self.size,
            };
            if !values.ask(n, question, place) {
                return Err(EncodeError::OutOfRange { operand });
            }
            let next = place.wrapping_add(u64::from(len));
            let distance = if v.known {
                relative(v.value, next, self.width, self.size)
                    .ok_or(EncodeError::OutOfRange { operand })?
            } else {
                0
            };
            distance as u64 ^ u64::from(self.high) << 16
        };
        let at = usize::from(self.at);
        if let (Some((field, operand)), Some(Number::Reference(reference))) =
            (self.field, numbers.get(usize::from(n & 1)))
        {
            let absolute = !field.relative() && reference.relation == Relation::Address;
            if !v.known || absolute {
                let field = match field {
                    Field::RipRelative { .. } => Field::RipRelative {
                        after: len.saturating_sub(self.at).saturating_sub(4),
                    },
                    f => f,
                };
                if let Some(slot) = fixups.iter_mut().find(|f| f.is_none()) {
                    *slot = Some(Fixup {
                        offset: u32::from(self.at),
                        field,
                        operand,
                        reference: *reference,
                    });
                }
            }
        }
        let size = usize::from(self.size);
        let slot = bytes
            .get_mut(at..at + size)
            .ok_or(EncodeError::InvalidOperands)?;
        slot.copy_from_slice(&bits.to_le_bytes()[..size]);
        Ok(())
    }
}

/// The most forms a mnemonic has.
const MAX_FORMS: usize = 40;

/// A machine instruction's operands, read once for encoding it.
#[derive(Clone, Copy, Debug)]
struct Unpacked {
    operands: MachineOperands,
    numbers: [Number; 2],
    /// Each operand's first number (how many its operands before it hold;
    /// at most `u8::MAX`).
    number_of: [u8; MAX_OPERANDS],
    /// Its memory operands' address sizes, in order (at most two: a
    /// machine instruction holds no more).
    address_sizes: [u8; 2],
    memory_count: u8,
    /// Some operand is memory.
    memory: bool,
    /// Some memory operand is a broadcast.
    broadcast: bool,
}

impl Unpacked {
    fn new(m: &MachineInstruction) -> Self {
        let operands = m.operands();
        let mut number_of = [0u8; MAX_OPERANDS];
        let mut n = 0u8;
        let mut address_sizes = [0u8; 2];
        let mut memory_count = 0u8;
        let (mut memory, mut broadcast) = (false, false);
        for (k, op) in operands.iter().enumerate() {
            number_of[k] = n;
            n = n.saturating_add(match op {
                MachineOperand::Register(_) => 0,
                MachineOperand::Far { .. } => 2,
                _ => 1,
            });
            if let MachineOperand::Memory(mo) = op {
                memory = true;
                broadcast |= mo.broadcast != 0;
                if let Some(a) = address_sizes.get_mut(usize::from(memory_count)) {
                    *a = mo.address_size;
                    memory_count += 1;
                }
            }
        }
        Unpacked {
            operands,
            numbers: m.numbers(),
            number_of,
            address_sizes,
            memory_count,
            memory,
            broadcast,
        }
    }

    /// Which number operand `k`'s is.
    #[inline]
    fn number_index(&self, k: usize) -> Result<u8, EncodeError> {
        match self.number_of.get(k) {
            Some(&n) if n <= 1 => Ok(n),
            _ => Err(EncodeError::InvalidOperands),
        }
    }

    /// Which numbers far pointer `k`'s segment and offset are.
    fn far_numbers(&self, k: usize) -> Result<(u8, u8), EncodeError> {
        if self.number_index(k)? != 0 {
            return Err(EncodeError::InvalidOperands);
        }
        Ok((0, 1))
    }

    /// Whether `form` certainly can't take these operands for a reason no
    /// other than [`EncodeError::InvalidOperands`]: their count, or an
    /// operand's kind before any that could be out of range.
    fn rules_out(&self, form: u16) -> bool {
        let Some(e) = ENTRIES.get(usize::from(form)) else {
            return true;
        };
        let specs = specs(e);
        if specs.len() != self.operands.len() {
            return true;
        }
        for (s, o) in specs.iter().zip(self.operands.iter()) {
            if !kind_fits(s.loc, o) || !class_fits(s.loc, o) {
                return true;
            }
            if matches!(
                s.loc,
                Loc::Imm | Loc::ImmSx8 | Loc::ImmSx | Loc::Imm2 | Loc::Moffs | Loc::FarPtr
            ) {
                return false;
            }
        }
        false
    }
}

/// Whether some form of `mnemonic` takes operands of these kinds.
pub(crate) fn takes_kinds(mnemonic: Mnemonic, operands: &[MachineOperand]) -> bool {
    forms(mnemonic).any(|form| {
        let e = &ENTRIES[usize::from(form)];
        let specs = specs(e);
        specs.len() == operands.len()
            && specs.iter().zip(operands).all(|(s, o)| kind_fits(s.loc, o))
    })
}

/// Whether an operand of this kind can be at `loc`.
fn kind_fits(loc: Loc, o: &MachineOperand) -> bool {
    use MachineOperand as M;
    match o {
        M::Register(_) => matches!(
            loc,
            Loc::GprRm
                | Loc::GprRmReg
                | Loc::GprReg
                | Loc::GprVvvv
                | Loc::GprOpcode
                | Loc::Fixed
                | Loc::FixedGpr
                | Loc::StRm
                | Loc::MmxReg
                | Loc::MmxRm
                | Loc::MmxRmReg
                | Loc::VecReg
                | Loc::VecVvvv
                | Loc::VecRm
                | Loc::VecRmReg
                | Loc::VecIs4
                | Loc::SegReg
                | Loc::CrReg
                | Loc::DrReg
                | Loc::TrReg
                | Loc::KReg
                | Loc::KRm
                | Loc::KRmReg
                | Loc::KVvvv
                | Loc::TmmReg
                | Loc::TmmRmReg
                | Loc::TmmVvvv
                | Loc::BndReg
                | Loc::BndRm
        ),
        M::Memory(_) => matches!(
            loc,
            Loc::GprRm
                | Loc::Mem
                | Loc::MmxRm
                | Loc::VecRm
                | Loc::KRm
                | Loc::BndRm
                | Loc::Vsib
                | Loc::Moffs
                | Loc::StrSrc
                | Loc::StrDst
                | Loc::Xlat
        ),
        M::Immediate(_) => matches!(
            loc,
            Loc::Imm | Loc::ImmSx8 | Loc::ImmSx | Loc::Imm2 | Loc::One | Loc::Is4Low
        ),
        M::Target(_) => matches!(loc, Loc::Rel | Loc::Abs64),
        M::Far { .. } => loc == Loc::FarPtr,
    }
}

/// Whether an operand of this kind can be at `loc` as far as its
/// register class (or a `moffs`'s lack of registers) goes.
fn class_fits(loc: Loc, o: &MachineOperand) -> bool {
    use MachineOperand as M;
    let class = |class: RegisterClass, count: u8| match o {
        M::Register(r) => class_index(*r, class, count).is_ok(),
        _ => true,
    };
    match loc {
        Loc::SegReg => class(RegisterClass::Segment, 6),
        Loc::CrReg => class(RegisterClass::Control, 16),
        Loc::DrReg => class(RegisterClass::Debug, 16),
        Loc::TrReg => class(RegisterClass::Test, 8),
        Loc::KReg | Loc::KRm | Loc::KRmReg | Loc::KVvvv => class(RegisterClass::Mask, 8),
        Loc::TmmReg | Loc::TmmRmReg | Loc::TmmVvvv => class(RegisterClass::Tmm, 8),
        Loc::BndReg | Loc::BndRm => class(RegisterClass::Bound, 4),
        Loc::Moffs => match o {
            M::Memory(mo) => mo.base.is_none() && mo.index.is_none() && mo.broadcast == 0,
            _ => true,
        },
        _ => true,
    }
}

/// `mnemonic`'s forms, in order of preference.
fn forms(mnemonic: Mnemonic) -> impl Iterator<Item = u16> {
    let m = mnemonic as usize;
    let start = MNEMONIC_FORM_STARTS.get(m).copied().unwrap_or(0);
    let end = MNEMONIC_FORM_STARTS.get(m + 1).copied().unwrap_or(start);
    MNEMONIC_FORMS[usize::from(start)..usize::from(end)]
        .iter()
        .copied()
}

/// A form's operand specs.
fn specs(e: &Entry) -> &[crate::spec::OpSpec] {
    let n = e.ops.iter().take_while(|s| s.loc != Loc::None).count();
    &e.ops[..n]
}

/// The scheme of opcode map `map`.
fn scheme(map: usize) -> Scheme {
    match map {
        map::VEX0F | map::VEX0F38 | map::VEX0F3A | map::VEX5 | map::VEX7 => Scheme::Vex,
        map::EVEX0F
        | map::EVEX0F38
        | map::EVEX0F3A
        | map::EVEX4
        | map::EVEX5
        | map::EVEX6
        | map::EVEX7 => Scheme::Evex,
        map::XOP8 | map::XOP9 | map::XOPA => Scheme::Xop,
        _ => Scheme::Legacy,
    }
}

/// `value`, of `bytes` bytes, sign-extended.
#[inline]
fn sign_extend(value: i64, bytes: u8) -> i64 {
    match bytes {
        1 => i64::from(value as i8),
        2 => i64::from(value as i16),
        4 => i64::from(value as i32),
        _ => value,
    }
}

/// Whether `value` is a signed number of `bytes` bytes.
#[inline]
fn fits_signed(value: i64, bytes: u8) -> bool {
    sign_extend(value, bytes) == value
}

/// Whether `value` is a number of `bytes` bytes, signed or not.
#[inline]
fn fits(value: i64, bytes: u8) -> bool {
    bytes >= 8 || fits_signed(value, bytes) || (value >= 0 && value >> (8 * u32::from(bytes)) == 0)
}

/// The mode's address size (and operand size, but 16-bit mode's 2).
fn mode_size(mode: Mode) -> u8 {
    match mode {
        Mode::Bits16 => 2,
        Mode::Bits32 => 4,
        Mode::Bits64 => 8,
    }
}

/// A general-purpose register's encoding for an operand of `size` bytes:
/// its number (0 to 31), and whether it needs (Some(true)) or forbids
/// (Some(false)) the REX-era byte registers.
fn gpr(r: Register, size: u8) -> Option<(u8, Option<bool>)> {
    let index = r.index();
    match (r.class(), size) {
        (RegisterClass::Gpr8, 1) if (4..8).contains(&index) => Some((index, Some(true))),
        (RegisterClass::Gpr8, 1) if index < 32 => Some((index, None)),
        (RegisterClass::Gpr8High, 1) if index < 4 => Some((index + 4, Some(false))),
        (RegisterClass::Gpr16, 2) | (RegisterClass::Gpr32, 4) | (RegisterClass::Gpr64, 8)
            if index < 32 =>
        {
            Some((index, None))
        }
        _ => None,
    }
}

/// A general-purpose register of `size` bytes whose number is `index`,
/// as the decoder names those without the byte-register rule.
fn plain_gpr(r: Register, size: u8) -> Option<u8> {
    match gpr(r, size)? {
        (_, Some(false)) => None,
        (index, _) => Some(index),
    }
}

/// A vector register of `width` bytes: its number.
fn vector(r: Register, width: u16) -> Option<u8> {
    (r == Register::vector(width, r.index()) && r.index() < 32).then_some(r.index())
}

/// What laying out a form's operands found.
#[derive(Clone, Copy, Default)]
struct Fields {
    /// ModRM.reg (with R3 and R4: five bits).
    reg: Option<u8>,
    /// ModRM.rm, register form (five bits: B3 and B4, or for EVEX's
    /// vector registers, B3 and X3).
    rm: Option<u8>,
    /// The rm is a vector register (EVEX: its fifth bit is X).
    rm_vector: bool,
    vvvv: Option<u8>,
    /// The opcode's register (four bits and REX2's B4).
    opcode_reg: Option<u8>,
    /// The memory operand (a slot index) and its spec's sizes.
    memory: Option<(usize, MemorySize, Option<u16>)>,
    immediates: [Piece; 4],
    immediate_count: u8,
    is4: Option<u8>,
    /// Byte registers 4 to 7 are `spl` to `dil` (needs REX or a VEX-era
    /// prefix), or `ah` to `bh` (needs none).
    byte_rex: Option<bool>,
    /// The segment override, as a segment register number.
    segment: Option<u8>,
    /// A REX2 prefix is needed (APX's r16 to r31 in a legacy form).
    extended: bool,
}

impl X86 {
    /// The values of `m`'s numbers, as `resolver` gives them.
    fn values<R: Resolver + ?Sized>(
        m: &MachineInstruction,
        resolver: &R,
    ) -> Result<Values, EncodeError> {
        let mut values = [Value::default(); 2];
        for (v, n) in values.iter_mut().zip(m.numbers()) {
            *v = match n {
                Number::Constant(c) => Value::constant(c),
                Number::Reference(r) => {
                    if r.part != Part::Whole {
                        return Err(EncodeError::InvalidOperands);
                    }
                    match resolver.value(&r) {
                        Some(value) => Value {
                            value,
                            reference: true,
                            known: true,
                        },
                        None => Value {
                            value: 0,
                            reference: true,
                            known: false,
                        },
                    }
                }
            };
        }
        Ok(Values::new(values))
    }

    /// `m`'s replay, if it has one for this mode and these features and
    /// `values` (at `place`) answer its questions as before.
    fn replay(&self, m: &MachineInstruction, values: &Values, place: u64) -> Option<Replay> {
        let r = m.replay.0?;
        if r.mode != self.mode
            || self.features() != crate::Features::DEFAULT
            || r.trace
                .asked()
                .iter()
                .any(|a| a.question.answer(values[a.number], place) != a.answer)
        {
            return None;
        }
        Some(r)
    }

    /// What `machine_instruction` keeps of `result`, `m`'s encoding (the
    /// questions it asked in `values`).
    fn remember(
        &self,
        result: &Result<(Encoded, Plan), EncodeError>,
        values: &Values,
    ) -> Remembered {
        let trace = values.trace();
        let Ok((e, _)) = result else {
            return Remembered::NONE;
        };
        if trace.overflowed || !e.replayable || self.features() != crate::Features::DEFAULT {
            return Remembered::NONE;
        }
        match decode::decode_with(&e.bytes[..usize::from(e.len)], self) {
            Ok(encoded) => Remembered(Some(Replay {
                encoded,
                patches: e.patches,
                trace,
                mode: self.mode,
            })),
            Err(_) => Remembered::NONE,
        }
    }

    /// `m` (its numbers' values `values`) encoded at `place`: canonically,
    /// or as its choices say where they still hold.
    fn encode_machine(
        &self,
        m: &MachineInstruction,
        u: &Unpacked,
        values: &Values,
        place: u64,
    ) -> Result<(Encoded, Plan), EncodeError> {
        let canonical = self.select(m, u, values, place);
        self.with_choices(m, u, values, place, canonical)
    }

    /// The same, `canonical` its canonical encoding.
    fn with_choices(
        &self,
        m: &MachineInstruction,
        u: &Unpacked,
        values: &Values,
        place: u64,
        canonical: Result<(Encoded, Plan), EncodeError>,
    ) -> Result<(Encoded, Plan), EncodeError> {
        if m.encoding.is_canonical() {
            return canonical;
        }
        // The form chosen (or the canonical one), with the canonical
        // encoding's sizes, the other choices applied.
        let sizes = match &canonical {
            Ok((_, p)) => (p.os, p.asz),
            Err(_) => (m.operand_size, m.address_size),
        };
        // (The canonical form's own plan, where it is the form chosen.)
        let plan = match (m.encoding.form(), &canonical) {
            (None, Ok((_, p))) => Ok(*p),
            (Some(form), Ok((_, p))) if form == p.form => Ok(*p),
            (Some(form), _) => self.fit(m, u, form, values, Some(sizes)),
            (None, Err(e)) => Err(*e),
        };
        if let Ok(plan) = plan
            && let Some(plan) = apply(plan, &m.encoding, values, place)
            && let Ok(e) = emit(&plan, &u.numbers, values, place)
            && self.verify(m, u, &plan, &e, place)
        {
            return Ok((e, plan));
        }
        canonical
    }

    /// The canonical encoding of `m` at `place`: of the forms that take its
    /// operands (and decode back to them), the shortest; of equals, the
    /// first.
    fn select(
        &self,
        m: &MachineInstruction,
        u: &Unpacked,
        values: &Values,
        place: u64,
    ) -> Result<(Encoded, Plan), EncodeError> {
        // (Forms of the other mode, or that the CPU lacks, can't take
        // them: past them first; but where none can, their errors are
        // among the error's.)
        let (result, passed) = self.select_forms(m, u, values, place, true);
        if result.is_err() && passed {
            return self.select_forms(m, u, values, place, false).0;
        }
        result
    }

    /// `select`, past forms of the other mode or that the CPU lacks if
    /// `past_unsupported`; and whether it passed any.
    fn select_forms(
        &self,
        m: &MachineInstruction,
        u: &Unpacked,
        values: &Values,
        place: u64,
        past_unsupported: bool,
    ) -> (Result<(Encoded, Plan), EncodeError>, bool) {
        let mut passed = false;
        let is64 = self.mode == Mode::Bits64;
        let mut error = EncodeError::InvalidOperands;
        // Each form that takes the operands, by how it ranks: (a
        // reference in an immediate prefers the widest field: an address
        // may not fit a narrower one), then length, then order.
        let mut ranked: [Rank; MAX_FORMS] = [(false, 0, 0, false, 0, 0); MAX_FORMS];
        let mut n = 0;
        // The first's plan (most often the one chosen).
        let mut best: Option<(Rank, Plan)> = None;
        for (order, form) in forms(m.mnemonic()).enumerate() {
            if u.rules_out(form) {
                continue;
            }
            if past_unsupported
                && ENTRIES.get(usize::from(form)).is_some_and(|e| {
                    (e.mode == 1 && !is64)
                        || (e.mode == 2 && is64)
                        || !self.config.allows_some_variant(e)
                })
            {
                passed = true;
                continue;
            }
            let plan = match self.fit(m, u, form, values, None) {
                Ok(p) => p,
                Err(e) => {
                    error = worse(error, e);
                    continue;
                }
            };
            match reaches(&plan, values, place) {
                Ok(len) => {
                    // (Of equals, an immediate of a byte, sign-extended:
                    // `83 /0` before `05` for `add ax, imm`, as LLVM.)
                    let byte = !specs(&ENTRIES[usize::from(form)])
                        .iter()
                        .any(|s| s.loc == Loc::ImmSx8);
                    // (EVEX only where nothing else takes the operands, as
                    // LLVM and XED: its AVX-512 or APX features aren't
                    // the VEX form's, though its disp8*N may be shorter.)
                    let evex = plan.scheme == Scheme::Evex;
                    if let Some(slot) = ranked.get_mut(n) {
                        *slot = (
                            evex,
                            u8::MAX - reference_width(&plan, values),
                            len,
                            byte,
                            order as u8,
                            form,
                        );
                        if best.as_ref().is_none_or(|(key, _)| *slot < *key) {
                            best = Some((*slot, plan));
                        }
                        n += 1;
                    }
                }
                Err(e) => error = worse(error, e),
            }
        }
        let ranked = &mut ranked[..n];
        // (Of equals, the first in order of preference.)
        ranked.sort_unstable();
        for &key in ranked.iter() {
            let form = key.5;
            // (A later plan of the form, where the first decodes as
            // another.)
            for nth in 0..4 {
                let plan = match &best {
                    Some((k, p)) if nth == 0 && *k == key => Ok(*p),
                    _ => self.fit_nth(m, u, form, values, None, nth),
                };
                let Ok(plan) = plan else {
                    break;
                };
                if let Ok(e) = emit(&plan, &u.numbers, values, place)
                    && self.verify(m, u, &plan, &e, place)
                {
                    return (Ok((e, plan)), passed);
                }
            }
        }
        (Err(error), passed)
    }

    /// Whether `e`, `plan`'s encoding of `m` at `place`, decodes to the
    /// same form, sizes, and operands.
    fn verify(
        &self,
        m: &MachineInstruction,
        u: &Unpacked,
        plan: &Plan,
        e: &Encoded,
        place: u64,
    ) -> bool {
        let Ok(i) = decode::decode_with(&e.bytes[..usize::from(e.len)], self) else {
            return false;
        };
        let (os, asz) = sizes_matter(plan.form);
        let memory = u.memory;
        if i.form != plan.form
            || i.len != e.len
            || (os && sizes_by_prefixes(&i) && decoded_size(&i) != plan.os)
            || ((asz || memory) && i.address_size() != plan.asz)
        {
            return false;
        }
        same_meaning(m, u, &i, place)
    }

    /// Whether `form` takes `m`'s operands; if so, its plan: for the first
    /// vector length, W, and operand-size prefix (in that order: the
    /// fewest prefixes first) that give them.
    fn fit(
        &self,
        m: &MachineInstruction,
        u: &Unpacked,
        form: u16,
        values: &Values,
        sizes: Option<(u8, u8)>,
    ) -> Result<Plan, EncodeError> {
        self.fit_nth(m, u, form, values, sizes, 0)
    }

    /// The same, the `nth` plan that does (where an earlier one decodes as
    /// another form: F3 and 66 before `90`).
    #[allow(clippy::too_many_arguments)]
    fn fit_nth(
        &self,
        m: &MachineInstruction,
        u: &Unpacked,
        form: u16,
        values: &Values,
        sizes: Option<(u8, u8)>,
        mut nth: usize,
    ) -> Result<Plan, EncodeError> {
        let e = ENTRIES
            .get(usize::from(form))
            .ok_or(EncodeError::InvalidOperands)?;
        if e.mnemonic != m.mnemonic() {
            return Err(EncodeError::InvalidOperands);
        }
        let mode = self.mode;
        let is64 = mode == Mode::Bits64;
        if specs(e).len() != m.operand_count() {
            return Err(EncodeError::InvalidOperands);
        }
        let (map, _) = FORM_OPCODES[usize::from(form)];
        let scheme = scheme(usize::from(map));
        // The sizes asked for count where the form's meaning depends on
        // them.
        let matters = if sizes.is_some() {
            sizes_matter(form)
        } else {
            (false, false)
        };
        // The address size: the memory operands', else as asked, else the
        // mode's.
        let mut asz = m.address_size;
        for &a in &u.address_sizes[..usize::from(u.memory_count)] {
            if asz != 0 && asz != a {
                return Err(EncodeError::InvalidOperands);
            }
            asz = a;
        }
        let asz_ok = |asz: u8| {
            e.asz & size_bit(asz) != 0
                && match mode {
                    Mode::Bits64 => matches!(asz, 4 | 8),
                    _ => matches!(asz, 2 | 4),
                }
        };
        if asz == 0 {
            // (The form may fix it: `jcxz`'s is 16 bits.)
            let preferred = match sizes {
                Some((_, asz)) if matters.1 => asz,
                _ => mode_size(mode),
            };
            let other = match (mode, preferred) {
                (Mode::Bits64, 8) => 4,
                (Mode::Bits64, _) => 8,
                (_, 2) => 4,
                _ => 2,
            };
            asz = if asz_ok(preferred) { preferred } else { other };
        }
        if !asz_ok(asz) {
            return Err(EncodeError::InvalidOperands);
        }
        let embedded = m.rounding.is_some() || m.suppress_all_exceptions;
        let mut error = EncodeError::InvalidOperands;
        for l in 0..4u8 {
            let matched = if embedded && scheme == Scheme::Evex {
                2
            } else {
                l
            };
            if scheme == Scheme::Legacy && l != 0 {
                break;
            }
            if scheme != Scheme::Legacy && e.l & (1 << matched) == 0 {
                continue;
            }
            for w in [false, true] {
                if e.w & (1 << u8::from(w)) == 0 || (w && scheme == Scheme::Legacy && !is64) {
                    continue;
                }
                let apx = scheme == Scheme::Evex && e.attrs & attr::APX != 0;
                let choices: &[bool] = match (scheme, e.pfx) {
                    (Scheme::Legacy, 2) => &[true],
                    (Scheme::Legacy, _) => &[false, true],
                    (Scheme::Evex, 0) if apx => &[false, true],
                    (Scheme::Evex, 2) if apx => &[true],
                    _ => &[false],
                };
                for &has_66 in choices {
                    let os =
                        decode::operand_size(mode, e, decode::operand_size_prefix(e, has_66), w);
                    let effective =
                        effective_size(mode, e, decode::operand_size_prefix(e, has_66), w, os);
                    // (The operand size asked for: VEX's, EVEX's, and
                    // XOP's W is its own.)
                    let wanted = match sizes {
                        Some((os, _)) if matters.0 && (scheme == Scheme::Legacy || apx) => os,
                        _ => m.operand_size,
                    };
                    if (wanted != 0 && wanted != effective) || e.os & size_bit(os) == 0 {
                        continue;
                    }
                    let vl: u16 = match scheme {
                        Scheme::Legacy => 16,
                        Scheme::Evex if embedded => 64,
                        Scheme::Evex => 16 << l.min(2),
                        _ => 16 << l,
                    };
                    let c = Context::of_sizes(os, asz, vl, w && is64);
                    if !sizes_fit(e, u, &c, scheme == Scheme::Evex, is64) {
                        continue;
                    }
                    match self.fit_with(m, u, form, e, os, asz, l, w, has_66, values) {
                        Ok(_) if nth > 0 => nth -= 1,
                        Ok(mut p) => {
                            p.os = effective;
                            return Ok(p);
                        }
                        Err(err) => error = worse(error, err),
                    }
                }
            }
        }
        Err(error)
    }

    /// `form`'s plan for `m` with these sizes, L, W, and 66 (or EVEX's pp).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn fit_with(
        &self,
        m: &MachineInstruction,
        u: &Unpacked,
        form: u16,
        e: &Entry,
        os: u8,
        asz: u8,
        l: u8,
        w: bool,
        has_66: bool,
        values: &Values,
    ) -> Result<Plan, EncodeError> {
        let (map, opcode) = FORM_OPCODES[usize::from(form)];
        let map = usize::from(map);
        let scheme = scheme(map);
        let is64 = self.mode == Mode::Bits64;
        let is_evex = scheme == Scheme::Evex;
        let apx = e.attrs & attr::APX != 0;
        let embedded = m.rounding.is_some() || m.suppress_all_exceptions;
        let vl: u16 = match scheme {
            Scheme::Legacy => 16,
            Scheme::Evex if embedded => 64,
            Scheme::Evex => 16 << l.min(2),
            _ => 16 << l,
        };
        let elem: u16 = if e.elem != 0 {
            u16::from(e.elem)
        } else if e.attrs & attr::ELEM_W != 0 && w {
            8
        } else {
            4
        };
        let c = Context::of_sizes(os, asz, vl, w && is64);
        let ops = &u.operands;
        let mut f = Fields::default();
        let invalid = Err(EncodeError::InvalidOperands);
        let broadcast = u.broadcast;

        // APX's NF bit: as the form fixes it, or the decoration.
        let nf_bit = match e.nf {
            1 => 0,
            2 => 1,
            _ => u8::from(m.no_flags),
        };

        for (k, (spec, op)) in specs(e).iter().zip(ops.iter()).enumerate() {
            use MachineOperand as M;
            let operand = k as u8;
            match (spec.loc, op) {
                (
                    Loc::GprRm
                    | Loc::Mem
                    | Loc::MmxRm
                    | Loc::VecRm
                    | Loc::KRm
                    | Loc::BndRm
                    | Loc::Vsib,
                    M::Memory(mo),
                ) => {
                    if f.memory.is_some() {
                        return invalid;
                    }
                    f.segment = segment_of(mo.segment)?;
                    let mut size = c.mem_size(spec.msize);
                    let vsib = (spec.loc == Loc::Vsib).then(|| c.vec_width(spec.size));
                    if spec.loc == Loc::VecRm && broadcast {
                        if e.attrs & attr::BCST == 0 || !is_evex {
                            return invalid;
                        }
                        size = MemorySize::from_bytes(elem);
                    }
                    f.memory = Some((k, size, vsib));
                }
                (Loc::GprRm | Loc::GprRmReg, M::Register(r)) => {
                    let (index, rex) =
                        gpr(*r, c.gpr_size(spec.size)).ok_or(EncodeError::InvalidOperands)?;
                    merge_byte_rex(&mut f, rex)?;
                    f.rm = Some(index);
                }
                (Loc::GprReg, M::Register(r)) => {
                    let (index, rex) =
                        gpr(*r, c.gpr_size(spec.size)).ok_or(EncodeError::InvalidOperands)?;
                    merge_byte_rex(&mut f, rex)?;
                    f.reg = Some(index);
                }
                (Loc::GprVvvv, M::Register(r)) => {
                    let index =
                        plain_gpr(*r, c.gpr_size(spec.size)).ok_or(EncodeError::InvalidOperands)?;
                    if index >= if is_evex { 32 } else { 16 } {
                        return invalid;
                    }
                    f.vvvv = Some(index);
                }
                (Loc::GprOpcode, M::Register(r)) => {
                    let (index, rex) =
                        gpr(*r, c.gpr_size(spec.size)).ok_or(EncodeError::InvalidOperands)?;
                    merge_byte_rex(&mut f, rex)?;
                    f.opcode_reg = Some(index);
                }
                (Loc::Imm, M::Immediate(i)) => {
                    let size = c.gpr_size(spec.size);
                    if i.size != size {
                        return invalid;
                    }
                    let n = u.number_index(k)?;
                    let piece = number_piece(n, size, size, false, operand, values)?;
                    push_immediate(&mut f, piece)?;
                }
                (Loc::ImmSx8, M::Immediate(i)) => {
                    if i.size != os {
                        return invalid;
                    }
                    let n = u.number_index(k)?;
                    let piece = number_piece(n, 1, os, true, operand, values)?;
                    push_immediate(&mut f, piece)?;
                }
                (Loc::ImmSx, M::Immediate(i)) => {
                    if i.size != os {
                        return invalid;
                    }
                    let n = u.number_index(k)?;
                    let piece = number_piece(n, os.min(4), os, os > 4, operand, values)?;
                    push_immediate(&mut f, piece)?;
                }
                (Loc::Imm2, M::Immediate(i)) => {
                    if i.size != 1 {
                        return invalid;
                    }
                    let n = u.number_index(k)?;
                    let piece = number_piece(n, 1, 1, false, operand, values)?;
                    push_immediate(&mut f, piece)?;
                }
                (Loc::One, M::Immediate(i)) => {
                    let n = u.number_index(k)?;
                    let v = values[n];
                    if i.size != 1 || v.reference || v.value != i64::from(spec.fixed.max(1)) {
                        return invalid;
                    }
                }
                (Loc::Is4Low, M::Immediate(i)) => {
                    let n = u.number_index(k)?;
                    let v = values[n];
                    let Some(at) = f.is4 else {
                        return invalid;
                    };
                    if i.size != 1 || v.reference || !(0..4).contains(&v.value) {
                        return invalid;
                    }
                    if let Data::Bits(b) = &mut f.immediates[usize::from(at)].data {
                        *b |= v.value as u64;
                    }
                }
                (Loc::Rel, M::Target(_)) => {
                    let n = u.number_index(k)?;
                    let size = c.gpr_size(spec.size);
                    if size == 1 && !values.ask(n, Question::Known, 0) {
                        return invalid;
                    }
                    let width = decode::relative_width(
                        self.mode,
                        decode::operand_size_prefix(e, has_66),
                        w,
                        os,
                    );
                    let field = match size {
                        1 => Field::Relative8,
                        2 => Field::Relative16,
                        _ => Field::Relative32,
                    };
                    push_immediate(
                        &mut f,
                        Piece {
                            data: Data::Relative { n, width },
                            size,
                            field: Some((field, operand)),
                        },
                    )?;
                }
                (Loc::Abs64, M::Target(_)) => {
                    let n = u.number_index(k)?;
                    push_immediate(
                        &mut f,
                        Piece {
                            data: Data::Number(n),
                            size: 8,
                            field: Some((
                                Field::Immediate {
                                    size: 8,
                                    signed: false,
                                },
                                operand,
                            )),
                        },
                    )?;
                }
                (Loc::Moffs, M::Memory(mo)) => {
                    if mo.base.is_some()
                        || mo.index.is_some()
                        || mo.broadcast != 0
                        || mo.size != c.mem_size(spec.msize)
                    {
                        return invalid;
                    }
                    let n = u.number_index(k)?;
                    if !values.ask(n, Question::Fits { size: asz }, 0) {
                        return Err(EncodeError::OutOfRange { operand });
                    }
                    f.segment = segment_of(mo.segment)?;
                    push_immediate(
                        &mut f,
                        Piece {
                            data: Data::Number(n),
                            size: asz,
                            field: Some((Field::MemoryOffset { size: asz }, operand)),
                        },
                    )?;
                }
                (Loc::FarPtr, M::Far { offset_size, .. }) => {
                    let size = os.min(4);
                    if *offset_size != size {
                        return invalid;
                    }
                    let (segment, offset) = u.far_numbers(k)?;
                    for (n, size, field) in [
                        (offset, size, Field::FarOffset { size }),
                        (segment, 2, Field::FarSegment),
                    ] {
                        if !values.ask(n, Question::Fits { size }, 0) {
                            return Err(EncodeError::OutOfRange { operand });
                        }
                        push_immediate(
                            &mut f,
                            Piece {
                                data: Data::Number(n),
                                size,
                                field: Some((field, operand)),
                            },
                        )?;
                    }
                }
                (Loc::StrSrc | Loc::StrDst | Loc::Xlat, M::Memory(mo)) => {
                    let (index, size) = match spec.loc {
                        Loc::StrSrc => (6, c.mem_size(spec.msize)),
                        Loc::StrDst => (7, c.mem_size(spec.msize)),
                        _ => (3, MemorySize::Byte),
                    };
                    let n = u.number_index(k)?;
                    let v = values[n];
                    if mo.base != Some(Register::gpr(asz, index, true))
                        || mo.index.is_some()
                        || mo.broadcast != 0
                        || mo.size != size
                        || v.reference
                        || v.value != 0
                    {
                        return invalid;
                    }
                    if spec.loc == Loc::StrDst {
                        let fixed = (!is64).then_some(Register::new(RegisterClass::Segment, 0));
                        if mo.segment != fixed {
                            return invalid;
                        }
                    } else {
                        f.segment = segment_of(mo.segment)?;
                    }
                }
                (Loc::Fixed, M::Register(r)) => {
                    let class = decode::fixed_register_class(spec.fixed >> 8);
                    if *r != Register::new(class, (spec.fixed & 0xFF) as u8) {
                        return invalid;
                    }
                }
                (Loc::FixedGpr, M::Register(r)) => {
                    if *r != Register::gpr(c.gpr_size(spec.size), spec.fixed as u8, true) {
                        return invalid;
                    }
                }
                (Loc::StRm, M::Register(r)) => {
                    if r.class() != RegisterClass::St || r.index() > 7 {
                        return invalid;
                    }
                    f.rm = Some(r.index());
                }
                (Loc::MmxReg, M::Register(r)) => {
                    f.reg = Some(class_index(*r, RegisterClass::Mmx, 8)?);
                }
                (Loc::MmxRm | Loc::MmxRmReg, M::Register(r)) => {
                    f.rm = Some(class_index(*r, RegisterClass::Mmx, 8)?);
                }
                (Loc::VecReg, M::Register(r)) => {
                    let index =
                        vector(*r, c.vec_width(spec.size)).ok_or(EncodeError::InvalidOperands)?;
                    if index >= if is_evex { 32 } else { 16 } {
                        return invalid;
                    }
                    f.reg = Some(index);
                }
                (Loc::VecVvvv, M::Register(r)) => {
                    let index =
                        vector(*r, c.vec_width(spec.size)).ok_or(EncodeError::InvalidOperands)?;
                    if index >= if is_evex { 32 } else { 16 } {
                        return invalid;
                    }
                    f.vvvv = Some(index);
                }
                (Loc::VecRm | Loc::VecRmReg, M::Register(r)) => {
                    let index =
                        vector(*r, c.vec_width(spec.size)).ok_or(EncodeError::InvalidOperands)?;
                    if index >= if is_evex { 32 } else { 16 } {
                        return invalid;
                    }
                    f.rm = Some(index);
                    f.rm_vector = true;
                }
                (Loc::VecIs4, M::Register(r)) => {
                    let index =
                        vector(*r, c.vec_width(spec.size)).ok_or(EncodeError::InvalidOperands)?;
                    if index >= if is64 { 16 } else { 8 } {
                        return invalid;
                    }
                    f.is4 = Some(f.immediate_count);
                    push_immediate(&mut f, Piece::bits(u64::from(index) << 4, 1))?;
                }
                (Loc::SegReg, M::Register(r)) => {
                    f.reg = Some(class_index(*r, RegisterClass::Segment, 6)?);
                }
                (Loc::CrReg, M::Register(r)) => {
                    f.reg = Some(class_index(*r, RegisterClass::Control, 16)?);
                }
                (Loc::DrReg, M::Register(r)) => {
                    f.reg = Some(class_index(*r, RegisterClass::Debug, 16)?);
                }
                (Loc::TrReg, M::Register(r)) => {
                    f.reg = Some(class_index(*r, RegisterClass::Test, 8)?);
                }
                (Loc::KReg, M::Register(r)) => {
                    f.reg = Some(class_index(*r, RegisterClass::Mask, 8)?);
                }
                (Loc::KRm | Loc::KRmReg, M::Register(r)) => {
                    f.rm = Some(class_index(*r, RegisterClass::Mask, 8)?);
                }
                (Loc::KVvvv, M::Register(r)) => {
                    f.vvvv = Some(class_index(*r, RegisterClass::Mask, 8)?);
                }
                (Loc::TmmReg, M::Register(r)) => {
                    f.reg = Some(class_index(*r, RegisterClass::Tmm, 8)?);
                }
                (Loc::TmmRmReg, M::Register(r)) => {
                    f.rm = Some(class_index(*r, RegisterClass::Tmm, 8)?);
                }
                (Loc::TmmVvvv, M::Register(r)) => {
                    f.vvvv = Some(class_index(*r, RegisterClass::Tmm, 8)?);
                }
                (Loc::BndReg, M::Register(r)) => {
                    f.reg = Some(class_index(*r, RegisterClass::Bound, 4)?);
                }
                (Loc::BndRm, M::Register(r)) => {
                    f.rm = Some(class_index(*r, RegisterClass::Bound, 4)?);
                }
                _ => return invalid,
            }
        }

        // Decorations: EVEX's, then APX's.
        if is_evex && !apx {
            if (m.mask.is_some() && e.attrs & attr::MASK == 0)
                || (m.zeroing && (e.attrs & attr::ZERO == 0 || m.mask.is_none()))
                || (e.attrs & attr::MASK_REQ != 0 && m.mask.is_none())
                || m.mask.is_some_and(|k| k == 0 || k > 7)
                || (m.rounding.is_some() && e.attrs & attr::ER == 0)
                || (m.suppress_all_exceptions && e.attrs & (attr::ER | attr::SAE) == 0)
                || (m.rounding.is_some() && m.suppress_all_exceptions)
                || (embedded && f.memory.is_some())
                || (e.attrs & attr::STORE != 0 && f.memory.is_some() && (m.zeroing || broadcast))
            {
                return invalid;
            }
        } else if m.mask.is_some() || m.zeroing || embedded {
            return invalid;
        }
        if apx {
            if m.no_flags && e.attrs & attr::NF == 0 {
                return invalid;
            }
            if (e.attrs & attr::SCC != 0) != m.default_flags.is_some() {
                return invalid;
            }
        } else if m.no_flags || m.default_flags.is_some() {
            return invalid;
        }

        // The legacy prefixes.
        let lock = m.prefixes & prefix::LOCK != 0;
        let f3 =
            m.prefixes & (prefix::REP | prefix::REPE | prefix::REP_OTHER | prefix::XRELEASE) != 0;
        let f2 = m.prefixes & (prefix::REPNE | prefix::XACQUIRE | prefix::BND) != 0;
        if f3 && f2 {
            return invalid;
        }
        let rep = if f3 {
            0xF3
        } else if f2 {
            0xF2
        } else {
            0
        };
        let hint = if m.prefixes & prefix::HINT_NOT_TAKEN != 0 {
            Some(1)
        } else if m.prefixes & prefix::HINT_TAKEN != 0 {
            Some(3)
        } else {
            None
        };
        if hint.is_some() && f.segment.is_some() {
            return invalid;
        }
        let segment = f.segment.or(hint);
        let encoding = match scheme {
            Scheme::Legacy if map == map::AMD3DNOW => Encoding::ThreeDNow,
            Scheme::Legacy => Encoding::Legacy,
            Scheme::Vex => Encoding::Vex,
            Scheme::Evex => Encoding::Evex,
            Scheme::Xop => Encoding::Xop,
        };
        if scheme != Scheme::Legacy && (lock || rep != 0) {
            return invalid;
        }
        let flags = decode::prefixes_of(e, encoding, map, lock, rep, segment) & !prefix::VEX;
        if flags != m.prefixes {
            return invalid;
        }
        let mut legacy = [0u8; 14];
        let mut n = 0;
        let mut push = |b: u8| {
            legacy[n] = b;
            n += 1;
        };
        // In LLVM's order: `xacquire` and `xrelease` first; then the
        // segment, `rep`, and 67 (a string instruction's or `moffs`'s
        // segment after them); then 66, `lock`, and the mandatory prefix.
        let segment_byte = segment.map(|s| [0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65][usize::from(s)]);
        let hle = m.prefixes & (prefix::XACQUIRE | prefix::XRELEASE) != 0;
        let late_segment = specs(e)
            .iter()
            .any(|s| matches!(s.loc, Loc::StrSrc | Loc::StrDst | Loc::Moffs));
        if hle && rep != 0 {
            push(rep);
        }
        if !late_segment && let Some(b) = segment_byte {
            push(b);
        }
        if e.pfx < 3 && rep != 0 && !hle {
            push(rep);
        }
        if asz != mode_size(self.mode) {
            push(0x67);
        }
        if late_segment && let Some(b) = segment_byte {
            push(b);
        }
        if scheme == Scheme::Legacy {
            if has_66 && e.pfx != 2 {
                push(0x66);
            }
            if lock {
                push(0xF0);
            }
            match e.pfx {
                2 => push(0x66),
                3 => push(0xF3),
                4 => push(0xF2),
                _ => {}
            }
        } else if lock {
            return invalid;
        }

        // The memory operand: ModRM's md and rm, SIB, the displacement.
        let mut x: u8 = 0;
        let mut b: u8 = 0;
        let mut v_high = false;
        let mut modrm_md = 3u8;
        let mut modrm_rm = 0u8;
        let mut sib = None;
        let mut displacement = Piece::NONE;
        let mut shape = MemoryShape::default();
        if let Some((k, size, vsib)) = f.memory {
            let Some(MachineOperand::Memory(mo)) = ops.get(k).copied() else {
                return invalid;
            };
            if mo.size != size {
                return invalid;
            }
            if broadcast {
                if elem == 0 || u16::from(mo.broadcast) * elem != vl {
                    return invalid;
                }
            } else if mo.broadcast != 0 {
                return invalid;
            }
            // A tile in memory needs a SIB byte.
            let tile = mo.size == MemorySize::Tile;
            let n = u.number_index(k)?;
            let scale = if is_evex {
                decode::disp8_scale(e, vl, elem, broadcast)
            } else {
                1
            };
            let mem = memory(&mo, asz, is64, vsib, values, scale, tile, n, k as u8)?;
            modrm_md = mem.md;
            modrm_rm = mem.rm;
            sib = mem.sib;
            x = mem.x;
            b = mem.b;
            v_high = mem.v_high;
            displacement = mem.displacement;
            shape = mem.shape;
        }
        if let Some(rm) = f.rm {
            // A register in rm: B3 and B4, or for EVEX's vector registers,
            // B3 and X3 (which then is the fifth bit).
            modrm_rm = rm & 7;
            if f.rm_vector && is_evex {
                b = rm >> 3 & 1;
                x = rm >> 4 & 1;
            } else if f.rm_vector {
                b = rm >> 3 & 1;
            } else {
                b = rm >> 3;
            }
        }
        if let Some(reg) = f.opcode_reg {
            b = reg >> 3;
        }
        let r = f.reg.map_or(0, |reg| reg >> 3);
        let reg_low = f
            .reg
            .map_or(if e.reg == 0xFF { 0 } else { e.reg }, |reg| reg & 7);
        if e.rm != 0xFF {
            modrm_md = 3;
            modrm_rm = e.rm;
        }
        if e.md == 1 && modrm_md == 3 || e.md == 2 && modrm_md != 3 {
            return invalid;
        }
        // Registers 16 to 31: in EVEX's fields, or with REX2.
        let wide = r > 1 || x > 1 || b > 1;
        let pfx_bit = if e.pfx == 0 { 1 } else { e.pfx };
        let has_modrm = map == map::AMD3DNOW
            || HAS_MODRM
                .get(map)
                .is_some_and(|row| row[usize::from(opcode)] & (1 << pfx_bit) != 0);
        if !has_modrm && (f.reg.is_some() || f.rm.is_some() || f.memory.is_some()) {
            return invalid;
        }

        // The opcode and its escapes.
        let mut op = opcode;
        if let Some(reg) = f.opcode_reg
            && reg & 7 != opcode & 7
        {
            // `xchg r8, rax` is 90 with REX.B (the 91 form's).
            if !(opcode == 0x91 && map == map::LEGACY && reg & 0x0F == 8) {
                return invalid;
            }
            op = 0x90;
        }
        let (escape, escape_len): ([u8; 2], u8) = match map {
            map::M0F | map::ALT0F => ([0x0F, 0], 1),
            map::M0F38 => ([0x0F, 0x38], 2),
            map::M0F3A => ([0x0F, 0x3A], 2),
            map::AMD3DNOW => ([0x0F, 0x0F], 2),
            _ => ([0, 0], 0),
        };

        // REX, REX2, VEX, EVEX, XOP.
        let vvvv = f.vvvv.unwrap_or(0);
        let mut rex = 0u8;
        let mut rex2 = None;
        let mut vex = VexFields::default();
        match scheme {
            Scheme::Legacy => {
                let needs_rex2 = wide || e.attrs & attr::REX2 != 0 || f.extended;
                let w_bit = w && is64;
                if needs_rex2 {
                    if !is64
                        || !matches!(map, map::LEGACY | map::M0F)
                        || decode::rex2_invalid(map, op)
                        || f.byte_rex == Some(false)
                    {
                        return invalid;
                    }
                    rex2 = Some(
                        u8::from(map == map::M0F) << 7
                            | (r >> 1 & 1) << 6
                            | (x >> 1 & 1) << 5
                            | (b >> 1 & 1) << 4
                            | u8::from(w_bit) << 3
                            | (r & 1) << 2
                            | (x & 1) << 1
                            | (b & 1),
                    );
                } else {
                    let bits = u8::from(w_bit) << 3 | (r & 1) << 2 | (x & 1) << 1 | (b & 1);
                    if bits != 0 || f.byte_rex == Some(true) {
                        if !is64 || f.byte_rex == Some(false) {
                            return invalid;
                        }
                        rex = 0x40 | bits;
                    }
                }
            }
            Scheme::Vex | Scheme::Xop => {
                if r > 1 || x > 1 || b > 1 || vvvv > 15 || v_high {
                    return invalid;
                }
                if !is64 && (r != 0 || x != 0 || vvvv > 7) {
                    return invalid;
                }
                vex = VexFields {
                    r,
                    x,
                    b,
                    w,
                    vvvv,
                    l,
                    pp: if e.pfx == 0 { 0 } else { e.pfx - 1 },
                    map: match map {
                        map::VEX0F => 1,
                        map::VEX0F38 => 2,
                        map::VEX0F3A => 3,
                        map::VEX5 => 5,
                        map::VEX7 => 7,
                        map::XOP8 => 8,
                        map::XOP9 => 9,
                        _ => 10,
                    },
                    ..VexFields::default()
                };
            }
            Scheme::Evex => {
                if !is64 && (r & 1 != 0 || x != 0 || b != 0 || vvvv > 7) {
                    return invalid;
                }
                let mut p2;
                if apx {
                    let nd = match e.nd {
                        2 => 1,
                        _ => 0,
                    };
                    p2 = nd << 4;
                    if e.attrs & attr::SCC != 0 {
                        p2 |= e.scc & 0x0F;
                    } else {
                        if m.no_flags && nf_bit == 0 {
                            return invalid;
                        }
                        p2 |= nf_bit << 2;
                    }
                } else {
                    let mode_bits = match m.rounding {
                        Some(Rounding::Nearest) => 0,
                        Some(Rounding::Down) => 1,
                        Some(Rounding::Up) => 2,
                        Some(Rounding::Zero) => 3,
                        None if m.suppress_all_exceptions => 0,
                        None => l,
                    };
                    p2 = u8::from(m.zeroing) << 7
                        | mode_bits << 5
                        | u8::from(broadcast || embedded) << 4
                        | m.mask.unwrap_or(0);
                }
                let dfv_vvvv = m.default_flags.map(|d| d & 0x0F);
                vex = VexFields {
                    r,
                    x,
                    b,
                    w,
                    vvvv: match dfv_vvvv {
                        Some(d) => d,
                        None if v_high => vvvv | 0x10,
                        None => vvvv,
                    },
                    l,
                    pp: if apx && has_66 {
                        1
                    } else if e.pfx == 0 {
                        0
                    } else {
                        e.pfx - 1
                    },
                    map: match map {
                        map::EVEX0F => 1,
                        map::EVEX0F38 => 2,
                        map::EVEX0F3A => 3,
                        map::EVEX4 => 4,
                        map::EVEX5 => 5,
                        map::EVEX6 => 6,
                        _ => 7,
                    },
                    p2,
                    b4: b > 1,
                    three: false,
                };
                if let Some(d) = dfv_vvvv {
                    // (CCMP/CTEST's vvvv is the flags, not inverted: the
                    // payload inverts it back; and the condition's fourth
                    // bit is where V' would be.)
                    vex.vvvv = !d & 0x0F | (!(e.scc >> 3) & 1) << 4;
                }
            }
        }

        // The mode and the CPU must have the form (in this variant).
        let nd_or_nf = apx && (e.nd == 2 || (e.attrs & attr::SCC == 0 && nf_bit == 1));
        if (e.mode == 1 && !is64)
            || (e.mode == 2 && is64)
            || !self.config.allows_form(e, vl, nd_or_nf)
        {
            return Err(EncodeError::Unsupported);
        }
        let modrm = has_modrm.then_some(modrm_md << 6 | reg_low << 3 | modrm_rm);
        let suffix = (map == map::AMD3DNOW).then_some(opcode);
        Ok(Plan {
            form,
            os,
            asz,
            legacy,
            legacy_len: n as u8,
            rex,
            rex2,
            scheme,
            vex,
            escape,
            escape_len,
            opcode: if map == map::AMD3DNOW { 0x0F } else { op },
            modrm,
            sib,
            displacement,
            memory: shape,
            immediates: f.immediates,
            immediate_count: f.immediate_count,
            is4: f.is4,
            suffix,
            payload_xor: [0; 3],
            relative_high: 0,
        })
        .map(|mut p| {
            if map == map::AMD3DNOW {
                // (The escape's second 0F is the "opcode"; the suffix is
                // the 3DNow! opcode.)
                p.escape_len = 1;
            }
            p
        })
    }
}

/// How a form ranks in `select`, least first: whether it's EVEX, the
/// widest reference field's width (from `u8::MAX`), length, whether it
/// lacks a sign-extended byte immediate, order, and form.
type Rank = (bool, u8, u8, bool, u8, u16);

/// Whether `u`'s operands' registers and sizes can be what form `e` (of
/// these sizes, `c`) has, as far as `fit_with` would look before it
/// checks a number's range in a way that could fail otherwise: `false`
/// only where it would find they can't ([`EncodeError::InvalidOperands`]).
fn sizes_fit(e: &Entry, u: &Unpacked, c: &Context, is_evex: bool, is64: bool) -> bool {
    let vectors = if is_evex { 32 } else { 16 };
    // (A memory operand's size is checked after the operands, if none
    // could fail otherwise.)
    let mut memory_fits = true;
    for (spec, op) in specs(e).iter().zip(u.operands.iter()) {
        let fits = match (spec.loc, *op) {
            (
                Loc::GprRm | Loc::GprRmReg | Loc::GprReg | Loc::GprOpcode,
                MachineOperand::Register(r),
            ) => gpr(r, c.gpr_size(spec.size)).is_some(),
            (Loc::GprVvvv, MachineOperand::Register(r)) => {
                plain_gpr(r, c.gpr_size(spec.size)).is_some_and(|index| index < vectors)
            }
            (
                Loc::VecReg | Loc::VecVvvv | Loc::VecRm | Loc::VecRmReg,
                MachineOperand::Register(r),
            ) => vector(r, c.vec_width(spec.size)).is_some_and(|index| index < vectors),
            (Loc::VecIs4, MachineOperand::Register(r)) => vector(r, c.vec_width(spec.size))
                .is_some_and(|index| index < if is64 { 16 } else { 8 }),
            (Loc::FixedGpr, MachineOperand::Register(r)) => {
                r == Register::gpr(c.gpr_size(spec.size), spec.fixed as u8, true)
            }
            (Loc::Imm | Loc::ImmSx8 | Loc::ImmSx | Loc::Imm2, MachineOperand::Immediate(i)) => {
                let size = match spec.loc {
                    Loc::Imm => c.gpr_size(spec.size),
                    Loc::Imm2 => 1,
                    _ => c.os,
                };
                // (Past an immediate of the right size, `fit_with` checks
                // its value's range, which can fail otherwise.)
                return i.size == size;
            }
            (Loc::Moffs | Loc::FarPtr, _) => return true,
            (
                Loc::GprRm | Loc::Mem | Loc::MmxRm | Loc::VecRm | Loc::KRm | Loc::BndRm | Loc::Vsib,
                MachineOperand::Memory(mo),
            ) => {
                if !u.broadcast && mo.size != c.mem_size(spec.msize) {
                    memory_fits = false;
                }
                true
            }
            _ => true,
        };
        if !fits {
            return false;
        }
    }
    memory_fits
}

/// Form `e`'s operand size as an instruction's meaning has it: its
/// operand size, but a 64-bit-mode relative branch's 2 when an operand-size
/// prefix truncates its target to 16 bits (its operand size is 8 anyway).
pub(crate) fn effective_size(mode: Mode, e: &Entry, os16: bool, w: bool, os: u8) -> u8 {
    let relative = specs(e).iter().any(|s| s.loc == Loc::Rel);
    if relative && decode::relative_width(mode, os16, w, os) == 2 {
        2
    } else {
        os
    }
}

/// An instruction's operand size as its meaning has it ([`effective_size`]).
fn decoded_size(i: &EncodedInstruction) -> u8 {
    effective_size(
        i.mode(),
        i.entry(),
        i.state & state::OPERAND_SIZE != 0,
        i.state & state::W != 0,
        i.operand_size(),
    )
}

/// The more telling of two errors.
fn worse(a: EncodeError, b: EncodeError) -> EncodeError {
    let rank = |e: EncodeError| match e {
        EncodeError::InvalidOperands => 0,
        EncodeError::Unsupported => 1,
        EncodeError::OutOfRange { .. } | EncodeError::Misaligned { .. } => 2,
        _ => 3,
    };
    if rank(b) > rank(a) { b } else { a }
}

/// A size's bit in `Entry::os` and `Entry::asz`.
fn size_bit(size: u8) -> u8 {
    match size {
        2 => 1,
        4 => 2,
        _ => 4,
    }
}

/// The width of the widest immediate holding a reference.
fn reference_width(plan: &Plan, values: &Values) -> u8 {
    plan.immediates[..usize::from(plan.immediate_count)]
        .iter()
        .filter(|p| match p.data {
            Data::Number(n) => values[n].reference,
            _ => false,
        })
        .map(|p| p.size)
        .max()
        .unwrap_or(0)
}

fn merge_byte_rex(f: &mut Fields, rex: Option<bool>) -> Result<(), EncodeError> {
    match (f.byte_rex, rex) {
        (Some(a), Some(b)) if a != b => Err(EncodeError::InvalidOperands),
        (_, Some(b)) => {
            f.byte_rex = Some(b);
            Ok(())
        }
        _ => Ok(()),
    }
}

fn push_immediate(f: &mut Fields, piece: Piece) -> Result<(), EncodeError> {
    let slot = f
        .immediates
        .get_mut(usize::from(f.immediate_count))
        .ok_or(EncodeError::InvalidOperands)?;
    *slot = piece;
    f.immediate_count += 1;
    Ok(())
}

/// A register's number in `class`, if it is one of its first `count`.
fn class_index(r: Register, class: RegisterClass, count: u8) -> Result<u8, EncodeError> {
    if r.class() == class && r.index() < count {
        Ok(r.index())
    } else {
        Err(EncodeError::InvalidOperands)
    }
}

/// A segment override's register number.
fn segment_of(segment: Option<Register>) -> Result<Option<u8>, EncodeError> {
    match segment {
        None => Ok(None),
        Some(s) => Ok(Some(class_index(s, RegisterClass::Segment, 6)?)),
    }
}

/// An immediate's field (number `n`): `size` bytes of an operand of
/// `operand_size`, sign-extended (`signed`) or not.
fn number_piece(
    n: u8,
    size: u8,
    operand_size: u8,
    signed: bool,
    operand: u8,
    values: &Values,
) -> Result<Piece, EncodeError> {
    let v = values[n];
    if v.reference && size == 1 {
        return Err(EncodeError::InvalidOperands);
    }
    let signed = signed || size < operand_size;
    let question = if signed {
        Question::Signed { size, operand_size }
    } else {
        Question::Fits { size }
    };
    if !values.ask(n, question, 0) {
        return Err(if v.reference {
            EncodeError::OutOfRange { operand }
        } else {
            EncodeError::InvalidOperands
        });
    }
    Ok(Piece {
        data: Data::Number(n),
        size,
        field: Some((Field::Immediate { size, signed }, operand)),
    })
}

/// What a memory operand's encoding is.
struct MemoryEncoding {
    md: u8,
    rm: u8,
    sib: Option<u8>,
    /// The index's and base's extensions (two bits each).
    x: u8,
    b: u8,
    /// A VSIB index's fifth bit (EVEX's V').
    v_high: bool,
    displacement: Piece,
    shape: MemoryShape,
}

/// The shortest encoding of memory operand `mo` (of address size `asz`;
/// `vsib`: its index is a vector register of that width): its
/// displacement's value `v`, scaled by `scale` in a byte (EVEX's N).
#[allow(clippy::too_many_arguments)]
fn memory(
    mo: &MemoryOperand,
    asz: u8,
    is64: bool,
    vsib: Option<u16>,
    values: &Values,
    scale: u16,
    tile: bool,
    n: u8,
    operand: u8,
) -> Result<MemoryEncoding, EncodeError> {
    let v = values[n];
    let invalid = Err(EncodeError::InvalidOperands);
    let out = Err(EncodeError::OutOfRange { operand });
    let rip = mo.is_rip_relative();
    // The displacement's value, sign-extended from the address size.
    let value = if v.known { v.value } else { 0 };
    let mut enc = MemoryEncoding {
        md: 0,
        rm: 0,
        sib: None,
        x: 0,
        b: 0,
        v_high: false,
        displacement: Piece::NONE,
        shape: MemoryShape {
            widths: 0,
            scale,
            value,
            sib_base: None,
            asz16: asz == 2,
            number: n,
            operand,
        },
    };
    let field = |size: u8| Some((Field::Displacement { size }, operand));
    // Whether a displacement goes in a byte: in EVEX's units, exactly.
    let fits_byte = |value: i64| {
        let scale = i64::from(scale.max(1));
        value % scale == 0 && fits_signed(value / scale, 1)
    };
    if asz == 2 {
        if vsib.is_some() || rip || mo.scale != 1 || tile {
            return invalid;
        }
        let r16 = |r: Option<Register>| match r {
            None => Ok(None),
            Some(r) if r.class() == RegisterClass::Gpr16 => Ok(Some(r.index())),
            _ => Err(EncodeError::InvalidOperands),
        };
        let rm = match (r16(mo.base)?, r16(mo.index)?) {
            (Some(3), Some(6)) => 0,
            (Some(3), Some(7)) => 1,
            (Some(5), Some(6)) => 2,
            (Some(5), Some(7)) => 3,
            (Some(6), None) => 4,
            (Some(7), None) => 5,
            (Some(5), None) => 6,
            (Some(3), None) => 7,
            (None, None) => 8,
            _ => return invalid,
        };
        if !values.ask(n, Question::Fits { size: 2 }, 0) {
            return out;
        }
        let value = sign_extend(value, 2);
        enc.shape.value = value;
        if rm == 8 {
            enc.rm = 6;
            enc.md = 0;
            enc.displacement = Piece {
                data: Data::Number(n),
                size: 2,
                field: field(2),
            };
            enc.shape.widths = 1 << 2;
            return Ok(enc);
        }
        enc.rm = rm;
        enc.shape.widths = if v.reference {
            1 << 2
        } else {
            1 << 2 | u8::from(fits_byte(value)) << 1 | u8::from(value == 0 && rm != 6)
        };
        let width = if v.reference {
            2
        } else if value == 0 && rm != 6 {
            0
        } else if fits_byte(value) {
            1
        } else {
            2
        };
        set_displacement(&mut enc, width, n, field(2));
        return Ok(enc);
    }
    if !rip && !values.ask(n, Question::Fits { size: 4 }, 0) {
        return out;
    }
    let value = if rip { value } else { sign_extend(value, 4) };
    enc.shape.value = value;
    let gpr_class = if asz == 8 {
        RegisterClass::Gpr64
    } else {
        RegisterClass::Gpr32
    };
    if rip {
        // RIP-relative: rip with a 64-bit address, eip with a 32-bit one.
        let base = mo.base.map(Register::index);
        if !is64
            || mo.index.is_some()
            || mo.scale != 1
            || vsib.is_some()
            || tile
            || base != Some(if asz == 8 { 0 } else { 1 })
            || !matches!(mo.displacement, Number::Reference(_))
        {
            return invalid;
        }
        enc.md = 0;
        enc.rm = 5;
        let width = if asz == 8 { 8 } else { 4 };
        enc.displacement = Piece {
            data: Data::Relative { n, width },
            size: 4,
            field: Some((Field::RipRelative { after: 0 }, operand)),
        };
        enc.shape.widths = 1 << 4;
        return Ok(enc);
    }
    let base = match mo.base {
        None => None,
        Some(r) if r.class() == gpr_class && r.index() < 32 => Some(r.index()),
        Some(_) => return invalid,
    };
    let index = match (mo.index, vsib) {
        (None, None) => None,
        (None, Some(_)) => return invalid,
        (Some(r), Some(width)) => {
            let i = vector(r, width).ok_or(EncodeError::InvalidOperands)?;
            enc.v_high = i >= 16;
            Some(i)
        }
        (Some(r), None) if r.class() == gpr_class && r.index() < 32 && r.index() != 4 => {
            Some(r.index())
        }
        (Some(_), None) => return invalid,
    };
    let ss = match mo.scale {
        1 => 0,
        2 => 1,
        4 => 2,
        8 => 3,
        _ => return invalid,
    };
    if index.is_none() && ss != 0 {
        return invalid;
    }
    let needs_sib = index.is_some() || base.is_some_and(|b| b & 7 == 4) || tile || vsib.is_some();
    match base {
        None => {
            // [disp32] (in 64-bit mode, with a SIB byte: rm 101 is RIP).
            enc.md = 0;
            if needs_sib || is64 {
                enc.rm = 4;
                let i = index.unwrap_or(4);
                enc.sib = Some(ss << 6 | (i & 7) << 3 | 5);
                enc.x = i >> 3 & if vsib.is_some() { 1 } else { 3 };
            } else {
                enc.rm = 5;
                enc.shape.sib_base = Some(5);
            }
            enc.displacement = Piece {
                data: Data::Number(n),
                size: 4,
                field: field(4),
            };
            enc.shape.widths = 1 << 4;
            Ok(enc)
        }
        Some(base) => {
            enc.b = base >> 3;
            if needs_sib {
                enc.rm = 4;
                let i = index.unwrap_or(4);
                enc.sib = Some(ss << 6 | (i & 7) << 3 | base & 7);
                enc.x = i >> 3 & if vsib.is_some() { 1 } else { 3 };
            } else {
                enc.rm = base & 7;
                enc.shape.sib_base = Some(base & 7);
            }
            let byte = fits_byte(value);
            enc.shape.widths = if v.reference {
                1 << 4
            } else {
                1 << 4 | u8::from(byte) << 1 | u8::from(value == 0 && base & 7 != 5)
            };
            let width = if v.reference {
                4
            } else if value == 0 && base & 7 != 5 {
                0
            } else if byte {
                1
            } else {
                4
            };
            set_displacement(&mut enc, width, n, field(4));
            Ok(enc)
        }
    }
}

/// A ModRM memory operand's displacement of `width` bytes.
fn set_displacement(enc: &mut MemoryEncoding, width: u8, n: u8, field: Option<(Field, u8)>) {
    enc.md = match width {
        0 => 0,
        1 => 1,
        _ => 2,
    };
    enc.displacement = match width {
        0 => Piece::NONE,
        1 => {
            let scale = i64::from(enc.shape.scale.max(1));
            Piece::bits((enc.shape.value / scale) as u64, 1)
        }
        size => Piece {
            data: Data::Number(n),
            size,
            field,
        },
    };
}

/// A plan's VEX, EVEX, or XOP prefix: its bytes (the escape byte first)
/// and how many.
fn vex_bytes(plan: &Plan) -> ([u8; 4], usize) {
    let v = &plan.vex;
    let inv = |bit: u8| !bit & 1;
    let vvvv = !v.vvvv & 0x0F;
    let xor = plan.payload_xor;
    match plan.scheme {
        Scheme::Legacy => ([0; 4], 0),
        Scheme::Vex if v.map == 1 && v.x & 1 == 0 && v.b & 1 == 0 && !v.w && !v.three => {
            let p = inv(v.r) << 7 | vvvv << 3 | (v.l & 1) << 2 | v.pp;
            ([0xC5, p ^ xor[0], 0, 0], 2)
        }
        Scheme::Vex | Scheme::Xop => {
            let p0 = inv(v.r) << 7 | inv(v.x) << 6 | inv(v.b) << 5 | v.map;
            let p1 = u8::from(v.w) << 7 | vvvv << 3 | (v.l & 1) << 2 | v.pp;
            let escape = if plan.scheme == Scheme::Xop {
                0x8F
            } else {
                0xC4
            };
            ([escape, p0 ^ xor[0], p1 ^ xor[1], 0], 3)
        }
        Scheme::Evex => {
            let p0 = inv(v.r) << 7
                | inv(v.x) << 6
                | inv(v.b) << 5
                | inv(v.r >> 1) << 4
                | u8::from(v.b4) << 3
                | v.map;
            let p1 = u8::from(v.w) << 7 | vvvv << 3 | inv(v.x >> 1) << 2 | v.pp;
            let p2 = v.p2 & !0x08 | inv(v.vvvv >> 4) << 3;
            ([0x62, p0 ^ xor[0], p1 ^ xor[1], p2 ^ xor[2]], 4)
        }
    }
}

/// `plan`, with `choices` applied where they can be (`None`: one can't).
fn apply(mut plan: Plan, choices: &EncodingChoices, values: &Values, place: u64) -> Option<Plan> {
    let _ = (values, place);
    if choices.flags & choice::PREFIXES != 0 {
        let len = choices.prefixes.iter().position(|&b| b == 0).unwrap_or(14);
        plan.legacy = choices.prefixes;
        plan.legacy_len = len as u8;
    }
    if choices.flags & choice::REX2 != 0 {
        if plan.scheme != Scheme::Legacy {
            return None;
        }
        plan.rex2 = Some(choices.rex);
        plan.rex = 0;
    } else if choices.rex != 0 {
        if plan.scheme != Scheme::Legacy || plan.rex2.is_some() {
            return None;
        }
        plan.rex = choices.rex;
    }
    if choices.flags & choice::VEX3 != 0 {
        if plan.scheme != Scheme::Vex {
            return None;
        }
        plan.vex.three = true;
    }
    plan.payload_xor = choices.payload;
    if choices.displacement != 0 {
        set_width(&mut plan, choices.displacement)?;
    }
    if choices.flags & choice::SIB != 0 {
        let base = plan.memory.sib_base?;
        if plan.sib.is_some() || plan.memory.asz16 {
            return None;
        }
        plan.sib = Some(4 << 3 | base);
        plan.modrm = plan.modrm.map(|m| m & !7 | 4);
    }
    if choices.sib != 0 {
        plan.sib = Some(plan.sib? ^ choices.sib);
    }
    if choices.modrm != 0 {
        plan.modrm = Some(plan.modrm? ^ choices.modrm);
    }
    plan.relative_high = choices.relative;
    if choices.is4 != 0 {
        let k = plan.is4?;
        if let Data::Bits(b) = &mut plan.immediates[usize::from(k)].data {
            *b ^= u64::from(choices.is4);
        }
    }
    Some(plan)
}

/// `plan`'s displacement made `width` bytes, if it can be.
fn set_width(plan: &mut Plan, width: u8) -> Option<()> {
    let shape = plan.memory;
    if shape.widths & (1 << width) == 0 {
        return None;
    }
    let md = match width {
        0 => 0,
        1 => 1,
        _ => 2,
    };
    plan.modrm = plan.modrm.map(|m| m & 0x3F | md << 6);
    plan.displacement = match width {
        0 => Piece::NONE,
        1 => Piece::bits((shape.value / i64::from(shape.scale.max(1))) as u64, 1),
        size => Piece {
            data: Data::Number(shape.number),
            size,
            field: Some((Field::Displacement { size }, shape.operand)),
        },
    };
    Some(())
}

/// `plan`'s length.
fn plan_length(plan: &Plan) -> usize {
    let vex_len = match plan.scheme {
        Scheme::Legacy => 0,
        Scheme::Vex if vex_bytes(plan).1 == 2 => 2,
        Scheme::Vex | Scheme::Xop => 3,
        Scheme::Evex => 4,
    };
    usize::from(plan.legacy_len)
        + usize::from(plan.rex != 0)
        + if plan.rex2.is_some() { 2 } else { 0 }
        + vex_len
        + if plan.rex2.is_some() {
            0
        } else {
            usize::from(plan.escape_len)
        }
        + 1
        + usize::from(plan.modrm.is_some())
        + usize::from(plan.sib.is_some())
        + usize::from(plan.displacement.size)
        + plan.immediates[..usize::from(plan.immediate_count)]
            .iter()
            .map(|p| usize::from(p.size))
            .sum::<usize>()
        + usize::from(plan.suffix.is_some())
}

/// `plan`'s length at `place`, if it can be encoded there (as [`emit`]
/// finds: it fits, and the distances it holds reach their targets).
fn reaches(plan: &Plan, values: &Values, place: u64) -> Result<u8, EncodeError> {
    let len = plan_length(plan);
    if len > crate::MAX_LENGTH {
        return Err(EncodeError::InvalidOperands);
    }
    let len = len as u8;
    let pieces = core::iter::once(&plan.displacement)
        .chain(&plan.immediates[..usize::from(plan.immediate_count)]);
    for piece in pieces {
        if let Data::Relative { n, width } = piece.data
            && piece.size != 0
        {
            let question = Question::Reaches {
                end: len,
                width,
                size: piece.size,
            };
            if !values.ask(n, question, place) {
                return Err(EncodeError::OutOfRange {
                    operand: piece.field.map_or(0, |f| f.1),
                });
            }
        }
    }
    Ok(len)
}

/// `plan`'s bytes at `place`, and its fixups (each reference's that
/// `values` doesn't know, and each absolute one's).
fn emit(
    plan: &Plan,
    numbers: &[Number; 2],
    values: &Values,
    place: u64,
) -> Result<Encoded, EncodeError> {
    let (vex, vex_len) = vex_bytes(plan);
    let pieces = core::iter::once(&plan.displacement)
        .chain(&plan.immediates[..usize::from(plan.immediate_count)]);
    let len = plan_length(plan);
    if len > crate::MAX_LENGTH {
        return Err(EncodeError::InvalidOperands);
    }
    let mut out = Encoded {
        bytes: [0; crate::MAX_LENGTH],
        len: len as u8,
        fixups: [None; 2],
        patches: [None; 2],
        replayable: true,
    };
    let mut at = 0;
    let mut put = |b: u8, at: &mut usize| {
        out.bytes[*at] = b;
        *at += 1;
    };
    for &b in &plan.legacy[..usize::from(plan.legacy_len)] {
        put(b, &mut at);
    }
    if plan.rex != 0 {
        put(plan.rex, &mut at);
    }
    if let Some(p) = plan.rex2 {
        put(0xD5, &mut at);
        put(p, &mut at);
    }
    for &b in &vex[..vex_len] {
        put(b, &mut at);
    }
    // (REX2's M0 is the 0F escape.)
    if plan.rex2.is_none() {
        for &b in &plan.escape[..usize::from(plan.escape_len)] {
            put(b, &mut at);
        }
    }
    put(plan.opcode, &mut at);
    if let Some(m) = plan.modrm {
        put(m, &mut at);
    }
    if let Some(s) = plan.sib {
        put(s, &mut at);
    }
    let mut patches = 0;
    for piece in pieces {
        let size = usize::from(piece.size);
        if size == 0 {
            continue;
        }
        // (Each number's range was checked laying it out.)
        let (n, width) = match piece.data {
            Data::Bits(b) => {
                out.bytes[at..at + size].copy_from_slice(&b.to_le_bytes()[..size]);
                at += size;
                continue;
            }
            Data::Number(n) => (n, 0),
            Data::Relative { n, width } => (n, width),
        };
        let patch = Patch {
            at: at as u8,
            size: piece.size,
            number: n,
            width,
            high: if width == 2 && piece.size == 4 {
                plan.relative_high
            } else {
                0
            },
            field: piece.field,
        };
        patch.write(
            numbers,
            values,
            place,
            len as u8,
            &mut out.bytes,
            &mut out.fixups,
        )?;
        // (A constant's is written once and for all.)
        if values[n].reference {
            match out.patches.get_mut(patches) {
                Some(slot) => *slot = Some(patch),
                None => out.replayable = false,
            }
            patches += 1;
        }
        at += size;
    }
    if let Some(s) = plan.suffix {
        out.bytes[at] = s;
    }
    Ok(out)
}

/// The field for a distance from `next` to `target`, of `size` bytes, the
/// sum truncated to `width` bytes as the processor does: `None` if it
/// can't reach it.
fn relative(target: i64, next: u64, width: u8, size: u8) -> Option<i64> {
    let target = target as u64;
    let distance = target.wrapping_sub(next) as i64;
    if width >= 8 {
        return fits_signed(distance, size).then_some(distance);
    }
    // The target must be one the truncated sum can be.
    let bits = 8 * u32::from(width);
    if target >> bits != 0 {
        return None;
    }
    let wrapped = sign_extend(distance, width);
    // (A 32-bit field for a 16-bit target: the distance itself, where it
    // fits, as LLVM writes it.)
    if size > width && fits_signed(distance, size) {
        return Some(distance);
    }
    (size >= width || fits_signed(wrapped, size)).then_some(wrapped)
}

/// What an encoded instruction means: its operands (`symbols` naming its
/// numbers), decorations, but no sizes or choices.
pub(crate) fn raw_machine<S: Symbolizer + ?Sized>(
    i: &EncodedInstruction,
    place: u64,
    symbols: &S,
) -> MachineInstruction {
    let (ops, count) = machine_operands(i, place, symbols);
    let mut m = MachineInstruction::unchecked(i.mnemonic(), &ops[..count])
        .unwrap_or_else(|_| MachineInstruction::empty(i.mnemonic()));
    m.prefixes = i.prefixes() & !prefix::VEX;
    m.mask = i.mask();
    m.zeroing = i.zeroing();
    m.rounding = i.rounding();
    m.suppress_all_exceptions = i.suppress_all_exceptions();
    m.no_flags = i.no_flags();
    m.default_flags = i.default_flags();
    m
}

/// An encoded instruction's operands as machine operands (`symbols` naming
/// their numbers), and how many.
fn machine_operands<S: Symbolizer + ?Sized>(
    i: &EncodedInstruction,
    place: u64,
    symbols: &S,
) -> ([MachineOperand; MAX_OPERANDS], usize) {
    operands_named(i, place, symbols, true)
}

/// The same with [`Numeric`] (whose numbers are constants: where their
/// fields are needn't be found).
fn numeric_operands(i: &EncodedInstruction, place: u64) -> ([MachineOperand; MAX_OPERANDS], usize) {
    operands_named(i, place, &Numeric, false)
}

/// [`machine_operands`]; `fields`: whether `symbols` is asked of numbers
/// (else they are constants).
fn operands_named<S: Symbolizer + ?Sized>(
    i: &EncodedInstruction,
    place: u64,
    symbols: &S,
    fields: bool,
) -> ([MachineOperand; MAX_OPERANDS], usize) {
    let e = i.entry();
    let decoded = i.operands();
    let (fields, _) = if fields {
        decode::number_fields(i)
    } else {
        ([(0, 0); 5], 0)
    };
    let next = i.next_address(place);
    let at = |k: usize| place.wrapping_add(u64::from(fields[k].0));
    let mut ops = [MachineOperand::Register(Register::RAX); 5];
    let count = specs(e).len();
    for (k, op) in ops.iter_mut().enumerate().take(count) {
        let size = fields[k].1;
        let number = |value: i64| {
            if size >= 2 {
                symbols
                    .number(at(k), value)
                    .map_or(Number::Constant(value), Number::Reference)
            } else {
                Number::Constant(value)
            }
        };
        *op = match decoded.get(k) {
            Some(Operand::Register(r)) => MachineOperand::Register(*r),
            Some(Operand::Memory(mm)) => {
                let displacement = if mm.is_rip_relative() {
                    let mask = if mm.address_size == 8 {
                        u64::MAX
                    } else {
                        0xFFFF_FFFF
                    };
                    let target = next.wrapping_add(mm.displacement as u64) & mask;
                    Number::Reference(
                        symbols
                            .number(at(k), mm.displacement)
                            .unwrap_or_else(|| symbols.address(target)),
                    )
                } else if mm.moffs && mm.address_size < 8 {
                    number(sign_extend(mm.displacement, mm.address_size))
                } else {
                    number(mm.displacement)
                };
                MachineOperand::Memory(MemoryOperand {
                    segment: mm.segment,
                    base: mm.base,
                    index: mm.index,
                    scale: mm.scale,
                    displacement,
                    size: mm.size,
                    address_size: mm.address_size,
                    broadcast: mm.broadcast,
                })
            }
            Some(Operand::Immediate(imm)) => MachineOperand::Immediate(ImmediateOperand {
                value: number(imm.value as i64),
                size: imm.size,
            }),
            Some(Operand::Relative(r)) => {
                let target = r.target(next);
                MachineOperand::Target(
                    symbols
                        .number(at(k), r.displacement)
                        .unwrap_or_else(|| symbols.address(target)),
                )
            }
            Some(Operand::Absolute(t)) => MachineOperand::Target(
                symbols
                    .number(at(k), *t as i64)
                    .unwrap_or_else(|| symbols.address(*t)),
            ),
            Some(Operand::Far {
                segment,
                offset,
                offset_size,
            }) => {
                let offset_at = at(k);
                let segment_at = offset_at.wrapping_add(u64::from(*offset_size));
                MachineOperand::Far {
                    segment: symbols
                        .number(segment_at, i64::from(*segment))
                        .map_or(Number::Constant(i64::from(*segment)), Number::Reference),
                    offset: symbols
                        .number(offset_at, i64::from(*offset))
                        .map_or(Number::Constant(i64::from(*offset)), Number::Reference),
                    offset_size: *offset_size,
                }
            }
            // A compare's immediate the mnemonic shows (`cmpltps`): its
            // last byte.
            _ => MachineOperand::Immediate(ImmediateOperand {
                value: Number::Constant(i64::from(i.bytes()[i.len() - 1])),
                size: 1,
            }),
        };
    }
    (ops, count)
}

/// The numbers of operands [`machine_operands`] gives with [`Numeric`]
/// (which a machine instruction can always hold, if there are few
/// enough), in order, as a machine instruction holds them: `None` if it
/// can't (more than two numbers or memory operands).
fn numeric_numbers(ops: &[MachineOperand]) -> Option<[Number; 2]> {
    let mut numbers = [Number::Constant(0); 2];
    let (mut n, mut memories) = (0, 0);
    let mut push = |x: Number| {
        let slot = numbers.get_mut(n)?;
        *slot = x;
        n += 1;
        Some(())
    };
    for op in ops {
        match *op {
            MachineOperand::Register(_) => {}
            MachineOperand::Memory(mo) => {
                memories += 1;
                push(mo.displacement)?;
            }
            MachineOperand::Immediate(i) => push(i.value)?,
            MachineOperand::Target(r) => push(Number::Reference(r))?,
            MachineOperand::Far {
                segment, offset, ..
            } => {
                push(segment)?;
                push(offset)?;
            }
        }
    }
    (memories <= 2).then_some(numbers)
}

/// Whether `decoded` (at `place`; its numbers as [`Numeric`] has them)
/// means what `expected` (its operands `u`) does: the same operands
/// (constants equal, references anything), decorations, and mnemonic.
fn same_meaning(
    expected: &MachineInstruction,
    u: &Unpacked,
    decoded: &EncodedInstruction,
    place: u64,
) -> bool {
    if expected.mnemonic() != decoded.mnemonic()
        || expected.prefixes != decoded.prefixes() & !prefix::VEX
        || expected.mask != decoded.mask()
        || expected.zeroing != decoded.zeroing()
        || expected.rounding != decoded.rounding()
        || expected.suppress_all_exceptions != decoded.suppress_all_exceptions()
        || expected.no_flags != decoded.no_flags()
        || expected.default_flags != decoded.default_flags()
    {
        return false;
    }
    let (ops, count) = numeric_operands(decoded, place);
    // (Operands a machine instruction can't hold make none.)
    let count = if numeric_numbers(&ops[..count]).is_some() {
        count
    } else {
        0
    };
    if u.operands.len() != count {
        return false;
    }
    let same = |a: Number, b: Number, normal: &dyn Fn(i64) -> i64| match (a, b) {
        (Number::Constant(x), Number::Constant(y)) => normal(x) == normal(y),
        (Number::Constant(_), Number::Reference(_)) => false,
        (Number::Reference(_), _) => true,
    };
    u.operands.iter().zip(&ops).all(|(a, b)| match (a, b) {
        (MachineOperand::Register(a), MachineOperand::Register(b)) => a == b,
        (MachineOperand::Memory(a), MachineOperand::Memory(b)) => {
            let asz = a.address_size;
            a.segment == b.segment
                && a.base == b.base
                && a.index == b.index
                && a.scale == b.scale
                && a.size == b.size
                && a.address_size == b.address_size
                && a.broadcast == b.broadcast
                && same(a.displacement, b.displacement, &|v| {
                    if asz < 8 { sign_extend(v, asz) } else { v }
                })
        }
        (MachineOperand::Immediate(a), MachineOperand::Immediate(b)) => {
            a.size == b.size && same(a.value, b.value, &|v| truncate(v, a.size))
        }
        (MachineOperand::Target(_), MachineOperand::Target(_)) => true,
        (
            MachineOperand::Far {
                segment: s1,
                offset: o1,
                offset_size: z1,
            },
            MachineOperand::Far {
                segment: s2,
                offset: o2,
                offset_size: z2,
            },
        ) => {
            z1 == z2 && same(*s1, *s2, &|v| truncate(v, 2)) && same(*o1, *o2, &|v| truncate(v, *z1))
        }
        _ => false,
    })
}

/// Whether form `e`'s meaning depends on its operand size, and on its
/// address size, where its operands don't say them: an operand or an
/// implicit one of that size, a branch's target's width; an implicit
/// address (a memory operand says its own).
pub(crate) fn sizes_matter(form: u16) -> (bool, bool) {
    use crate::spec::{ImpKind, Size};
    let Some(e) = ENTRIES.get(usize::from(form)) else {
        return (true, true);
    };
    let by_size = |s: Size| matches!(s, Size::V | Size::Z4 | Size::P | Size::Pair);
    let mut os = specs(e).iter().any(|s| {
        by_size(s.size)
            || by_size(s.msize)
            || matches!(s.loc, Loc::Rel | Loc::ImmSx | Loc::ImmSx8 | Loc::FarPtr)
    });
    // (A memory operand says its own.)
    let mut asz = specs(e)
        .iter()
        .any(|s| s.size == Size::A || s.msize == Size::A);
    if let Some(a) = crate::tables::ACCESS.get(usize::from(form)) {
        let start = usize::from(a.implicit);
        let end = start + usize::from(a.implicit_len);
        for imp in crate::tables::IMPLICIT.get(start..end).unwrap_or(&[]) {
            match imp.kind {
                ImpKind::GprOs | ImpKind::Push | ImpKind::Pop => os = true,
                ImpKind::GprAs | ImpKind::MemAt => asz = true,
                _ => {}
            }
        }
    }
    (os, asz)
}

/// Whether an instruction encoded so says its operand size only by
/// prefixes (66, REX.W, APX's pp): not VEX, EVEX, or XOP's W.
fn sizes_by_prefixes(i: &EncodedInstruction) -> bool {
    match i.encoding() {
        Encoding::Vex | Encoding::Xop => false,
        Encoding::Evex => i.has_attr(attr::APX),
        _ => true,
    }
}

impl X86 {
    /// `i`'s encoding choices, relative to `plan` (its form's canonical
    /// encoding).
    fn choices(
        i: &EncodedInstruction,
        mut plan: Plan,
        canonical: Option<&Encoded>,
    ) -> EncodingChoices {
        let bytes = i.bytes();
        let mut c = EncodingChoices::default();
        let end = usize::from(i.layout & layout::PREFIX_END);
        let encoding = i.encoding();
        let rex = i.state & state::REX != 0 && encoding != Encoding::Rex2;
        let legacy = &bytes[..end - usize::from(rex)];
        if legacy != &plan.legacy[..usize::from(plan.legacy_len)] {
            c.flags |= choice::PREFIXES;
            c.prefixes[..legacy.len()].copy_from_slice(legacy);
        }
        if encoding == Encoding::Rex2 {
            let payload = bytes[end + 1];
            if plan.rex2 != Some(payload) {
                c.flags |= choice::REX2;
                c.rex = payload;
            }
        } else {
            let observed = if rex { bytes[end - 1] } else { 0 };
            if observed != plan.rex {
                c.rex = observed;
            }
        }
        if matches!(encoding, Encoding::Vex | Encoding::Evex | Encoding::Xop) {
            if bytes[end] == 0xC4 && vex_bytes(&plan).1 == 2 {
                c.flags |= choice::VEX3;
                plan.vex.three = true;
            }
            let (expected, n) = vex_bytes(&plan);
            for k in 1..n {
                c.payload[k - 1] = bytes[end + k] ^ expected[k];
            }
        }
        // The displacement's width, then a SIB byte without an index.
        let width = match i.layout >> layout::DISPLACEMENT_SHIFT & 3 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        if i.layout & layout::MODRM != 0 && plan.modrm.is_some() {
            if width != plan.displacement.size && set_width(&mut plan, width).is_some() {
                c.displacement = width;
            }
            let at = usize::from(i.opcode_at) + 1;
            let has_sib = i.layout & layout::SIB != 0;
            if has_sib
                && plan.sib.is_none()
                && let Some(base) = plan.memory.sib_base
            {
                c.flags |= choice::SIB;
                plan.sib = Some(4 << 3 | base);
                plan.modrm = plan.modrm.map(|m| m & !7 | 4);
            }
            if let (true, Some(sib)) = (has_sib, plan.sib) {
                c.sib = bytes[at + 1] ^ sib;
            }
            if let Some(modrm) = plan.modrm {
                c.modrm = bytes[at] ^ modrm;
            }
        }
        // A 32-bit branch displacement's high half, where the target is
        // 16 bits (the field is the instruction's last).
        let relative = plan.immediates[..usize::from(plan.immediate_count)]
            .iter()
            .any(|p| matches!((p.data, p.size), (Data::Relative { width: 2, .. }, 4)));
        if relative && let Some(e) = canonical {
            let high = |b: &[u8]| u16::from_le_bytes([b[b.len() - 2], b[b.len() - 1]]);
            c.relative = high(bytes) ^ high(&e.bytes[..usize::from(e.len)]);
        }
        if let Some(k) = plan.is4 {
            let (_, at) = decode::number_fields(i);
            if let Data::Bits(b) = plan.immediates[usize::from(k)].data
                && at != 0
            {
                c.is4 = bytes[usize::from(at)] ^ b as u8;
            }
        }
        c
    }
}

impl Encode for X86 {
    type MachineInstruction = MachineInstruction;
    type Field = Field;

    /// Its operands; a branch's target, and a RIP-relative datum, is the
    /// reference `symbols.number` gives at its field (a relocation there),
    /// else `symbols.address` of the address; any other number of two
    /// bytes or more (a displacement, an immediate, a `moffs`, a far
    /// pointer's parts), the reference `symbols.number` gives, else a
    /// constant. Its sizes and encoding choices are what its bytes have
    /// that the canonical encoding of its operands doesn't.
    fn machine_instruction<S: Symbolizer + ?Sized>(
        &self,
        _: &(),
        i: &EncodedInstruction,
        place: u64,
        symbols: &S,
    ) -> MachineInstruction {
        let mut m = raw_machine(i, place, symbols);
        // The numbers' values, as decoded.
        let (ops, count) = numeric_operands(i, place);
        let numeric = numeric_numbers(&ops[..count]).unwrap_or([Number::Constant(0); 2]);
        let mut values = [Value::default(); 2];
        for ((v, n), r) in values.iter_mut().zip(numeric).zip(m.numbers()) {
            *v = Value {
                value: match n {
                    Number::Constant(c) => c,
                    Number::Reference(r) => r.addend,
                },
                reference: matches!(r, Number::Reference(_)),
                known: true,
            };
        }
        let form = i.form;
        // The sizes, where the canonical encoding of the operands has
        // others.
        let (os, asz) = (decoded_size(i), i.address_size());
        let (os_matters, asz_matters) = sizes_matter(form);
        let os_matters = os_matters && sizes_by_prefixes(i);
        let u = Unpacked::new(&m);
        // (The last canonical encoding's questions are the replay's.)
        let mut asked = Values::new(values);
        let mut result = self.select(&m, &u, &asked, place);
        let canonical = result.as_ref().ok().map(|(_, p)| *p);
        let canonical = if canonical
            .is_none_or(|p| (os_matters && p.os != os) || (asz_matters && p.asz != asz))
        {
            if os_matters && canonical.is_none_or(|p| p.os != os) {
                m.operand_size = os;
            }
            if asz_matters && canonical.is_none_or(|p| p.asz != asz) {
                m.address_size = asz;
            }
            asked = Values::new(values);
            result = self.select(&m, &u, &asked, place);
            result.as_ref().ok().map(|(_, p)| *p)
        } else {
            canonical
        };
        // The form's plan has the sizes decoded where they matter.
        let sizes = (os, asz);
        let canonical_form = canonical.map(|p| p.form);
        let scratch = Values::new(values);
        let plan = match canonical {
            Some(p) if p.form == form => p,
            _ => match self.fit(&m, &u, form, &scratch, Some(sizes)) {
                Ok(p) => p,
                Err(_) => return m,
            },
        };
        let encoded = emit(&plan, &u.numbers, &scratch, place).ok();
        let mut choices = X86::choices(i, plan, encoded.as_ref());
        if canonical_form != Some(form) {
            choices.form = form + 1;
        }
        m.encoding = choices;
        // How it encodes here, to replay.
        let result = self.with_choices(&m, &u, &asked, place, result);
        m.replay = self.remember(&result, &asked);
        m
    }

    fn encode<R: Resolver + ?Sized, F: FnMut(Fixup<Field>)>(
        &self,
        _: &(),
        m: &MachineInstruction,
        place: u64,
        resolver: &R,
        out: &mut [u8],
        mut fixups: F,
    ) -> Result<EncodedInstruction, EncodeError> {
        let values = X86::values(m, resolver)?;
        if let Some(r) = self.replay(m, &values, place) {
            let mut i = r.encoded;
            let mut patched = [None; 2];
            let numbers = m.numbers();
            if r.patches.iter().flatten().all(|p| {
                p.write(&numbers, &values, place, i.len, &mut i.bytes, &mut patched)
                    .is_ok()
            }) {
                let len = usize::from(i.len);
                let bytes = out.get_mut(..len).ok_or(EncodeError::Truncated {
                    needed: i.len.into(),
                })?;
                bytes.copy_from_slice(&i.bytes[..len]);
                for f in patched.into_iter().flatten() {
                    fixups(f);
                }
                return Ok(i);
            }
        }
        let (e, _) = self.encode_machine(m, &Unpacked::new(m), &values, place)?;
        let len = usize::from(e.len);
        let bytes = out.get_mut(..len).ok_or(EncodeError::Truncated {
            needed: e.len.into(),
        })?;
        bytes.copy_from_slice(&e.bytes[..len]);
        for f in e.fixups.into_iter().flatten() {
            fixups(f);
        }
        decode::decode_with(&e.bytes[..len], self).map_err(|_| EncodeError::InvalidOperands)
    }

    fn patch(
        &self,
        fixup: &Fixup<Field>,
        place: u64,
        value: i64,
        bytes: &mut [u8],
    ) -> Result<(), EncodeError> {
        let operand = fixup.operand;
        let field = fixup.field;
        let size = field.size();
        let at = fixup.offset as usize;
        let slot = bytes
            .get_mut(at..at + usize::from(size))
            .ok_or(EncodeError::Truncated {
                needed: fixup.offset + u32::from(size),
            })?;
        let out = EncodeError::OutOfRange { operand };
        let bits = match field {
            Field::Relative8 | Field::Relative16 | Field::Relative32 => {
                let next = place.wrapping_add(u64::from(fixup.offset) + u64::from(size));
                let distance = value.wrapping_sub(next as i64);
                if !fits_signed(distance, size) && !(size >= 2 && fits(value, size)) {
                    return Err(out);
                }
                distance
            }
            Field::RipRelative { after } => {
                let next = place.wrapping_add(u64::from(fixup.offset) + 4 + u64::from(after));
                let distance = value.wrapping_sub(next as i64);
                if !fits_signed(distance, 4) {
                    return Err(out);
                }
                distance
            }
            Field::Immediate { signed: true, .. } => {
                if !fits_signed(value, size) {
                    return Err(out);
                }
                value
            }
            _ => {
                if !fits(value, size) {
                    return Err(out);
                }
                value
            }
        };
        slot.copy_from_slice(&bits.to_le_bytes()[..usize::from(size)]);
        Ok(())
    }

    /// Intel's recommended NOPs (`nop`, `66 90`, `0F 1F /0` with the
    /// addressing forms that make it 3 to 9 bytes), the longest first; in
    /// 16-bit code, those an operand- or address-size prefix makes so; on
    /// a CPU without `0F 1F`, `nop`s.
    fn padding(&self, _: &(), out: &mut [u8]) -> Result<(), EncodeError> {
        const NOPS: [&[u8]; 9] = [
            &[0x90],
            &[0x66, 0x90],
            &[0x0F, 0x1F, 0x00],
            &[0x0F, 0x1F, 0x40, 0x00],
            &[0x0F, 0x1F, 0x44, 0x00, 0x00],
            &[0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00],
            &[0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00],
            &[0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        ];
        // (In 16-bit code: 16-bit addressing, or 32-bit with 67.)
        const NOPS16: [&[u8]; 9] = [
            &[0x90],
            &[0x66, 0x90],
            &[0x0F, 0x1F, 0x00],
            &[0x0F, 0x1F, 0x40, 0x00],
            &[0x0F, 0x1F, 0x80, 0x00, 0x00],
            &[0x66, 0x0F, 0x1F, 0x80, 0x00, 0x00],
            &[0x66, 0x67, 0x0F, 0x1F, 0x44, 0x00, 0x00],
            &[0x67, 0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00],
            &[0x67, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        ];
        let table = if self.mode == Mode::Bits16 {
            &NOPS16
        } else {
            &NOPS
        };
        // Each length the CPU decodes as one `nop`.
        let longest = (1..=table.len())
            .rev()
            .find(|&n| {
                decode::decode_with(table[n - 1], self)
                    .is_ok_and(|i| i.mnemonic() == Mnemonic::Nop && i.len() == n)
            })
            .unwrap_or(1);
        let mut rest = out;
        while !rest.is_empty() {
            let n = rest.len().min(longest);
            let nop = (1..=n)
                .rev()
                .find(|&k| {
                    k == 1
                        || decode::decode_with(table[k - 1], self)
                            .is_ok_and(|i| i.mnemonic() == Mnemonic::Nop && i.len() == k)
                })
                .unwrap_or(1);
            let (head, tail) = rest.split_at_mut(nop);
            head.copy_from_slice(table[nop - 1]);
            rest = tail;
        }
        Ok(())
    }

    /// The shortest: with every target near (a short branch where there
    /// is one); the longest: with none known.
    fn lengths(&self, _: &(), m: &MachineInstruction) -> Lengths {
        let Ok(unknown) = X86::values(m, &turbonop_isa::Unresolved) else {
            return Lengths::exactly(0);
        };
        let mut unpacked = None;
        // Its length with these values (at 0): replayed, else encoded.
        let mut length = |values: &Values| -> Option<u8> {
            if let Some(r) = self.replay(m, values, 0) {
                return Some(r.encoded.len);
            }
            let u = *unpacked.get_or_insert_with(|| Unpacked::new(m));
            self.encode_machine(m, &u, values, 0)
                .ok()
                .map(|(e, _)| e.len)
        };
        let longest = length(&unknown).map_or(0, u32::from);
        if !m
            .numbers()
            .iter()
            .any(|n| matches!(n, Number::Reference(_)))
        {
            // Nothing to resolve: one length.
            return Lengths::exactly(longest);
        }
        // Every target at the instruction's end: a distance of 0.
        let mut shortest = longest;
        for guess in 2..=crate::MAX_LENGTH as i64 {
            let mut near = unknown.of;
            for (v, n) in near.iter_mut().zip(m.numbers()) {
                if matches!(n, Number::Reference(_)) {
                    *v = Value {
                        value: guess,
                        reference: true,
                        known: true,
                    };
                }
            }
            if let Some(len) = length(&Values::new(near))
                && i64::from(len) == guess
            {
                shortest = shortest.min(u32::from(len));
                break;
            }
        }
        Lengths {
            shortest: shortest.min(longest),
            longest,
        }
    }
}

/// The value a reference resolves to under [`Numeric`], or none.
#[allow(dead_code)]
fn numeric(r: &Reference) -> Option<i64> {
    match (r.referent, r.relation) {
        (Referent::Image, Relation::Address | Relation::ImageRelative) => Some(r.addend),
        _ => None,
    }
}
