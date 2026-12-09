//! Machine instructions: ARM64 instructions as values that can be built,
//! changed, and encoded ([`turbonop_isa::Encode`]).
//!
//! A [`MachineInstruction`] is an [`Opcode`] (an encoding of Arm's
//! specification: an alias is its own), its operands ([`MachineOperand`]s:
//! the decoder's typed operands, with a [`Reference`] wherever a number is
//! an address, or a relocation's value), and its [`Encoding`]: what the
//! operands leave open (should-be bits, bits no operand reads, equal
//! choices), as bits that differ from the canonical encoding.

use turbonop_isa::{EncodeError, Reference};

use crate::EncodedInstruction;
use crate::access::Register;
use crate::operand::{
    Arrangement, Condition, MAX_OPERANDS, MemoryOperand, OperandKind, Predication, RegisterList,
    RegisterOperand, ShiftKind, SystemRegister, ZaSlice,
};
use crate::tables::{Kind, NONE, OpSpec, attr, encoding_range, opk, role, semantics, symbol};
use crate::{Name, Opcode};

/// An operand of a [`MachineInstruction`]: what the decoder gives
/// ([`OperandKind`]), with references for addresses and relocated values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MachineOperand {
    /// A register.
    Register(RegisterOperand),
    /// A list of registers.
    List(RegisterList),
    /// An integer immediate (a logical immediate as its value).
    Immediate(i64),
    /// A floating-point immediate, by its bits (`f64::to_bits`).
    FloatImmediate(u64),
    /// An address the instruction computes from its own: a branch's
    /// target, `adr`'s address, `adrp`'s page (a reference whose part is
    /// [`Part::Page`](turbonop_isa::Part::Page)), a literal's.
    Address(Reference),
    /// An immediate a reference's value fills: `add`'s `:lo12:`
    /// ([`Part::PageOffset`](turbonop_isa::Part::PageOffset)),
    /// `movz`/`movk`'s groups ([`Part::Bits`](turbonop_isa::Part::Bits)).
    /// Always a fixup: an image relocates it.
    Reference(Reference),
    /// A condition.
    Condition(Condition),
    /// A shift or extend of the operand before it.
    Shift(ShiftKind, u8),
    /// SVE's `mul #<imm>`.
    Multiplier(u8),
    /// A memory address.
    Memory(MemoryOperand),
    /// A memory address whose offset is a reference's value (`[x0,
    /// #:lo12:datum]`): its `displacement` is not used. Always a fixup.
    MemoryReference(MemoryOperand, Reference),
    /// A part of ZA.
    Za(ZaSlice),
    /// ZERO's tiles: a mask of ZA0.D to ZA7.D.
    ZaTiles(u8),
    /// A system register.
    SystemRegister(SystemRegister),
    /// A named option ([`names`](crate::names)).
    Name(Name),
}

impl MachineOperand {
    /// A floating-point immediate.
    #[inline]
    pub fn float(f: f64) -> Self {
        MachineOperand::FloatImmediate(f.to_bits())
    }

    /// A decoded operand, as it is (a label as the image's address: see
    /// [`Encode::machine_instruction`](turbonop_isa::Encode::machine_instruction)
    /// for references).
    pub(crate) fn of(kind: &OperandKind) -> Self {
        match *kind {
            OperandKind::Register(r) => MachineOperand::Register(r),
            OperandKind::List(l) => MachineOperand::List(l),
            OperandKind::Immediate(v) => MachineOperand::Immediate(v),
            OperandKind::FloatImmediate(f) => MachineOperand::FloatImmediate(f.to_bits()),
            #[allow(clippy::cast_possible_wrap)] // An address's bits.
            OperandKind::Label(t) => {
                MachineOperand::Address(Reference::address(turbonop_isa::Referent::Image, t as i64))
            }
            OperandKind::Condition(c) => MachineOperand::Condition(c),
            OperandKind::Shift(k, a) => MachineOperand::Shift(k, a),
            OperandKind::Multiplier(m) => MachineOperand::Multiplier(m),
            OperandKind::Memory(m) => MachineOperand::Memory(m),
            OperandKind::Za(z) => MachineOperand::Za(z),
            OperandKind::ZaTiles(t) => MachineOperand::ZaTiles(t),
            OperandKind::SystemRegister(s) => MachineOperand::SystemRegister(s),
            OperandKind::Name(n) => MachineOperand::Name(n),
        }
    }
}

impl From<Register> for MachineOperand {
    #[inline]
    fn from(r: Register) -> Self {
        MachineOperand::Register(RegisterOperand::new(r))
    }
}

impl From<RegisterOperand> for MachineOperand {
    #[inline]
    fn from(r: RegisterOperand) -> Self {
        MachineOperand::Register(r)
    }
}

impl From<RegisterList> for MachineOperand {
    #[inline]
    fn from(l: RegisterList) -> Self {
        MachineOperand::List(l)
    }
}

impl From<i64> for MachineOperand {
    #[inline]
    fn from(v: i64) -> Self {
        MachineOperand::Immediate(v)
    }
}

/// An address (a branch's target, ...).
impl From<Reference> for MachineOperand {
    #[inline]
    fn from(r: Reference) -> Self {
        MachineOperand::Address(r)
    }
}

impl From<Condition> for MachineOperand {
    #[inline]
    fn from(c: Condition) -> Self {
        MachineOperand::Condition(c)
    }
}

impl From<MemoryOperand> for MachineOperand {
    #[inline]
    fn from(m: MemoryOperand) -> Self {
        MachineOperand::Memory(m)
    }
}

impl From<ZaSlice> for MachineOperand {
    #[inline]
    fn from(z: ZaSlice) -> Self {
        MachineOperand::Za(z)
    }
}

impl From<SystemRegister> for MachineOperand {
    #[inline]
    fn from(s: SystemRegister) -> Self {
        MachineOperand::SystemRegister(s)
    }
}

impl From<Name> for MachineOperand {
    #[inline]
    fn from(n: Name) -> Self {
        MachineOperand::Name(n)
    }
}

impl Arrangement {
    /// `lanes` lanes of `element` (0 lanes: an SVE vector's or a lone
    /// element's size).
    #[inline]
    pub const fn new(lanes: u8, element: crate::Element) -> Self {
        Arrangement { lanes, element }
    }
}

impl RegisterOperand {
    /// `register`, with nothing else.
    #[inline]
    pub const fn new(register: Register) -> Self {
        RegisterOperand {
            register,
            arrangement: None,
            lane: None,
            predication: Predication::None,
            select: None,
            writeback: false,
        }
    }

    /// The same, arranged so (`v0.16b`, `z0.s`).
    #[inline]
    #[must_use]
    pub const fn with_arrangement(mut self, arrangement: Arrangement) -> Self {
        self.arrangement = Some(arrangement);
        self
    }

    /// The same, of lane `lane` (`v0.s[1]`).
    #[inline]
    #[must_use]
    pub const fn with_lane(mut self, lane: u8) -> Self {
        self.lane = Some(lane);
        self
    }

    /// The same, qualified so (`p0/m`).
    #[inline]
    #[must_use]
    pub const fn with_predication(mut self, predication: Predication) -> Self {
        self.predication = predication;
        self
    }
}

impl RegisterList {
    /// `count` consecutive registers from `first`, arranged so.
    #[inline]
    pub const fn new(first: Register, count: u8, arrangement: Option<Arrangement>) -> Self {
        RegisterList {
            first,
            count,
            stride: 1,
            arrangement,
            lane: None,
        }
    }
}

impl MemoryOperand {
    /// `[base, #displacement]`.
    #[inline]
    pub const fn offset(base: Register, displacement: i64) -> Self {
        MemoryOperand {
            base,
            base_arrangement: None,
            index: None,
            index_shift: None,
            displacement,
            vector_length_units: false,
            mode: crate::AddressingMode::Offset,
        }
    }

    /// `[base, #displacement]!`.
    #[inline]
    pub const fn pre_index(base: Register, displacement: i64) -> Self {
        let mut m = Self::offset(base, displacement);
        m.mode = crate::AddressingMode::PreIndex;
        m
    }

    /// `[base], #displacement`.
    #[inline]
    pub const fn post_index(base: Register, displacement: i64) -> Self {
        let mut m = Self::offset(base, displacement);
        m.mode = crate::AddressingMode::PostIndex;
        m
    }

    /// `[base, index{, shift}]`.
    #[inline]
    pub const fn indexed(base: Register, index: Register, shift: Option<(ShiftKind, u8)>) -> Self {
        let mut m = Self::offset(base, 0);
        m.index = Some(index);
        m.index_shift = shift;
        m
    }
}

/// How a machine instruction is encoded where its operands leave a choice:
/// the bits its word differs from the canonical encoding of its operands
/// in (should-be bits as decoded, bits no operand reads, an equal
/// alternative's). `Default`: canonical.
///
/// A preference: where it no longer holds (an edit changed the operands
/// so that these bits change their meaning), the canonical encoding is
/// used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Encoding {
    /// The bits that differ from the canonical encoding.
    pub toggled: u32,
}

/// An ARM64 instruction as a value: its opcode, operands, and encoding
/// choices. See [`turbonop_isa::Encode`].
///
/// It holds its word, not its operands: the word as it encodes (its
/// encoding choices in it) with the field of its reference, if it has one,
/// holding the reference's unresolved value (0: a distance of 0, an
/// immediate of 0); the encoding of the tables it is; its reference; and
/// which operand that is. Operands are read from the word when asked
/// ([`operands`](Self::operands)), and setting one encodes the operands
/// again ([`set_operand`](Self::set_operand)), so every machine instruction
/// encodes but for its reference's value (in reach, aligned).
///
/// An ARM64 instruction has at most one field that holds an address or a
/// relocated value (a label, `add`'s and loads' and stores' `:lo12:`, a
/// wide move's group: their bits overlap in every encoding), so at most
/// one operand is a reference ([`MachineOperand::Address`],
/// [`MachineOperand::Reference`], [`MachineOperand::MemoryReference`]); a
/// second is [`EncodeError::InvalidOperands`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MachineInstruction {
    pub(crate) reference: Option<Reference>,
    /// The word (its reference's field 0) and its encoding.
    pub(crate) instruction: EncodedInstruction,
    /// How many of the word's operands are its operands ([`ALL`]: every
    /// one; fewer where a hand-built instruction left optional ones out).
    pub(crate) len: u8,
    /// The reference's operand (low 4 bits) and its spec in the encoding
    /// (high 4).
    pub(crate) referring: u8,
}

const _: () = assert!(size_of::<MachineInstruction>() == 48);

/// [`MachineInstruction::len`]: every operand the word has.
pub(crate) const ALL: u8 = u8::MAX;

impl MachineInstruction {
    /// `opcode` with `operands`, checked against the opcode's templates
    /// (some encoding of it takes operands of these kinds, in this order;
    /// operands an encoding leaves optional may be left out, from the end)
    /// and encoded: a reference with its field 0 (as unresolved).
    ///
    /// # Errors
    ///
    /// [`EncodeError::InvalidOperands`]: no encoding of the opcode takes
    /// such operands (or more than [`MAX_OPERANDS`], or more than one
    /// reference); [`EncodeError::OutOfRange`] and
    /// [`EncodeError::Misaligned`]: an operand that doesn't fit its field.
    pub fn new(opcode: Opcode, operands: &[MachineOperand]) -> Result<Self, EncodeError> {
        if operands.len() > MAX_OPERANDS || !accepts(opcode, operands) {
            return Err(EncodeError::InvalidOperands);
        }
        crate::encode::build(opcode, operands, 0)
    }

    /// Its opcode.
    #[inline]
    pub fn opcode(&self) -> Opcode {
        self.instruction.opcode()
    }

    /// Its operands, read from its word.
    pub fn operands(&self) -> MachineOperands {
        let numbers = self.instruction.at(0).machine_operands();
        let len = if self.len == ALL {
            numbers.len
        } else {
            usize::from(self.len).min(numbers.len)
        };
        let mut out = MachineOperands {
            operands: [BLANK; MAX_OPERANDS],
            len: len as u8,
        };
        for (o, kind) in out.operands.iter_mut().zip(&numbers.kinds[..len]) {
            *o = MachineOperand::of(kind);
        }
        if let Some(r) = self.reference
            && let Some(o) = out.operands[..len].get_mut(usize::from(self.referring & 0xF))
        {
            *o = match *o {
                MachineOperand::Address(_) => MachineOperand::Address(r),
                MachineOperand::Memory(m) => MachineOperand::MemoryReference(m, r),
                _ => MachineOperand::Reference(r),
            };
        }
        out
    }

    /// Operand `index`, read from its word.
    #[inline]
    pub fn operand(&self, index: usize) -> Option<MachineOperand> {
        self.operands().get(index).copied()
    }

    /// Operand `index` set to `operand`: the operands encoded again, with
    /// its encoding choices where they still hold. Unchanged if they don't
    /// encode.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new)'s; [`EncodeError::InvalidOperands`] if it has
    /// no operand `index`.
    pub fn set_operand(
        &mut self,
        index: usize,
        operand: MachineOperand,
    ) -> Result<(), EncodeError> {
        let mut operands = self.operands();
        *operands
            .as_mut_slice()
            .get_mut(index)
            .ok_or(EncodeError::InvalidOperands)? = operand;
        self.set_operands(&operands)
    }

    /// Its operands replaced by `operands` (of the same opcode), as
    /// [`set_operand`](Self::set_operand).
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new)'s.
    pub fn set_operands(&mut self, operands: &[MachineOperand]) -> Result<(), EncodeError> {
        let toggled = self.encoding().toggled;
        *self = crate::encode::build(self.opcode(), operands, toggled)?;
        Ok(())
    }

    /// Its reference, if it has one, and which operand that is.
    #[inline]
    pub fn reference(&self) -> Option<(usize, Reference)> {
        self.reference
            .map(|r| (usize::from(self.referring & 0xF), r))
    }

    /// How it's encoded where there is a choice: the bits its word differs
    /// from the canonical encoding of its operands in. (Found by encoding
    /// them: not free.)
    pub fn encoding(&self) -> Encoding {
        Encoding {
            toggled: crate::encode::canonical(self)
                .map_or(0, |word| self.instruction.word() ^ word),
        }
    }

    /// The same operands encoded with these choices, where they hold (the
    /// canonical encoding where they don't: [`Encoding::default`] makes it
    /// canonical).
    pub fn set_encoding(&mut self, encoding: Encoding) {
        let operands = self.operands();
        if let Ok(m) = crate::encode::build(self.opcode(), &operands, encoding.toggled) {
            *self = m;
        }
    }
}

impl core::fmt::Debug for MachineInstruction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MachineInstruction")
            .field("opcode", &self.opcode().name())
            .field("operands", &&*self.operands())
            .field("word", &format_args!("{:#010x}", self.instruction.word()))
            .finish()
    }
}

/// A [`MachineInstruction`]'s operands, as read from its word: a slice
/// (`Deref`), and a value of its own.
#[derive(Clone, Copy)]
pub struct MachineOperands {
    operands: [MachineOperand; MAX_OPERANDS],
    len: u8,
}

impl MachineOperands {
    /// The operands.
    #[inline]
    pub fn as_slice(&self) -> &[MachineOperand] {
        &self.operands[..usize::from(self.len)]
    }

    /// The operands, to change (and give to
    /// [`MachineInstruction::set_operands`]).
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [MachineOperand] {
        &mut self.operands[..usize::from(self.len)]
    }
}

impl core::ops::Deref for MachineOperands {
    type Target = [MachineOperand];

    #[inline]
    fn deref(&self) -> &[MachineOperand] {
        self.as_slice()
    }
}

impl core::ops::DerefMut for MachineOperands {
    #[inline]
    fn deref_mut(&mut self) -> &mut [MachineOperand] {
        self.as_mut_slice()
    }
}

impl core::fmt::Debug for MachineOperands {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl PartialEq for MachineOperands {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for MachineOperands {}

impl PartialEq<[MachineOperand]> for MachineOperands {
    #[inline]
    fn eq(&self, other: &[MachineOperand]) -> bool {
        self.as_slice() == other
    }
}

impl<const N: usize> PartialEq<[MachineOperand; N]> for MachineOperands {
    #[inline]
    fn eq(&self, other: &[MachineOperand; N]) -> bool {
        self.as_slice() == other
    }
}

impl<const N: usize> PartialEq<&[MachineOperand; N]> for MachineOperands {
    #[inline]
    fn eq(&self, other: &&[MachineOperand; N]) -> bool {
        self.as_slice() == *other
    }
}

impl<'a> IntoIterator for &'a MachineOperands {
    type Item = &'a MachineOperand;
    type IntoIter = core::slice::Iter<'a, MachineOperand>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

/// What fills unused operand slots.
const BLANK: MachineOperand = MachineOperand::Immediate(0);

/// Whether an operand of this kind can be the operand `spec` describes.
pub(crate) fn fits(spec: &OpSpec, o: &MachineOperand) -> bool {
    use MachineOperand as M;
    // (An immediate's symbol says whether it is a label or a condition.)
    let value = spec
        .parts
        .iter()
        .find(|p| p.0 == role::VALUE && p.1 != NONE)
        .map(|p| symbol(usize::from(p.1)));
    let label = value.is_some_and(|s| matches!(s.kind, Kind::Label));
    let condition = value.is_some_and(|s| s.has(attr::CONDITION));
    match spec.kind {
        opk::REG => matches!(o, M::Register(_)),
        opk::LIST => matches!(o, M::List(_)),
        opk::IMM | opk::FPIMM if label => matches!(o, M::Address(_)),
        opk::IMM | opk::FPIMM if condition => matches!(o, M::Condition(_)),
        opk::IMM | opk::FPIMM => matches!(
            o,
            M::Immediate(_) | M::FloatImmediate(_) | M::Reference(_) | M::Name(_)
        ),
        opk::COND => matches!(o, M::Condition(_)),
        opk::SHIFT => matches!(o, M::Shift(..)),
        opk::MUL => matches!(o, M::Multiplier(_)),
        opk::MEM => matches!(o, M::Memory(_) | M::MemoryReference(..)),
        opk::ZA => matches!(o, M::Za(_) | M::Register(_)),
        opk::SYSREG => matches!(o, M::SystemRegister(_)),
        _ => matches!(
            o,
            M::Name(_) | M::Immediate(_) | M::FloatImmediate(_) | M::ZaTiles(_) | M::Reference(_)
        ),
    }
}

/// Whether some encoding of `opcode` takes operands of these kinds: each
/// in turn the next of its operands it can be (the others left out).
fn accepts(opcode: Opcode, operands: &[MachineOperand]) -> bool {
    encoding_range(opcode).any(|i| {
        let mut rest = operands.iter().peekable();
        for spec in semantics(i).specs() {
            if rest.peek().is_some_and(|o| fits(spec, o)) {
                rest.next();
            }
        }
        rest.peek().is_none()
    })
}
