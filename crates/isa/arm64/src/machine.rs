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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MachineInstruction {
    opcode: Opcode,
    len: u8,
    operands: [MachineOperand; MAX_OPERANDS],
    /// How it's encoded where there is a choice.
    pub encoding: Encoding,
}

// (8 operands of 64 bytes: a `Reference` is 40.)
const _: () = assert!(size_of::<MachineInstruction>() == 520);

/// What fills unused operand slots (so that equal instructions compare
/// equal).
const BLANK: MachineOperand = MachineOperand::Immediate(0);

impl MachineInstruction {
    /// `opcode` with `operands`, checked against the opcode's templates:
    /// that some encoding of it takes operands of these kinds, in this
    /// order (operands an encoding leaves optional may be left out, from
    /// the end).
    ///
    /// # Errors
    ///
    /// [`EncodeError::InvalidOperands`]: no encoding of the opcode takes
    /// such operands (or more than [`MAX_OPERANDS`]).
    pub fn new(opcode: Opcode, operands: &[MachineOperand]) -> Result<Self, EncodeError> {
        if operands.len() > MAX_OPERANDS || !accepts(opcode, operands) {
            return Err(EncodeError::InvalidOperands);
        }
        Ok(Self::unchecked(opcode, operands, Encoding::default()))
    }

    /// The same, not checked (`encode` checks).
    pub(crate) fn unchecked(
        opcode: Opcode,
        operands: &[MachineOperand],
        encoding: Encoding,
    ) -> Self {
        let mut ops = [BLANK; MAX_OPERANDS];
        let len = operands.len().min(MAX_OPERANDS);
        ops[..len].copy_from_slice(&operands[..len]);
        MachineInstruction {
            opcode,
            len: len as u8,
            operands: ops,
            encoding,
        }
    }

    /// Its opcode.
    #[inline]
    pub fn opcode(&self) -> Opcode {
        self.opcode
    }

    /// Its operands.
    #[inline]
    pub fn operands(&self) -> &[MachineOperand] {
        &self.operands[..usize::from(self.len)]
    }

    /// Its operands, to change (`encode` checks them).
    #[inline]
    pub fn operands_mut(&mut self) -> &mut [MachineOperand] {
        &mut self.operands[..usize::from(self.len)]
    }
}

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
