//! Machine instructions: x86 instructions as values that can be built,
//! changed, and encoded ([`turbonop_isa::Encode`]).
//!
//! A [`MachineInstruction`] is a [`Mnemonic`] (the encoder picks the form
//! from the operands), its operands ([`MachineOperand`]s: registers,
//! memory, immediates, branch targets, far pointers, with a [`Number`]
//! wherever the instruction holds one: a constant, or a [`Reference`]),
//! its decorations (prefixes, EVEX masking and rounding, APX's `{nf}`
//! and default flags), the operand and address sizes where its operands
//! don't say them, and its [`EncodingChoices`]: how its bytes differ from the
//! canonical encoding of all that.

use turbonop_isa::{EncodeError, Reference};

use crate::{MemorySize, Mnemonic, Register, Rounding};

/// A number an instruction holds: a constant, or a reference to what it
/// names (an address, an RVA, a GOT slot...).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Number {
    /// A constant.
    Constant(i64),
    /// What it names.
    Reference(Reference),
}

impl Default for Number {
    #[inline]
    fn default() -> Self {
        Number::Constant(0)
    }
}

impl From<i64> for Number {
    #[inline]
    fn from(n: i64) -> Self {
        Number::Constant(n)
    }
}

impl From<Reference> for Number {
    #[inline]
    fn from(r: Reference) -> Self {
        Number::Reference(r)
    }
}

/// A memory operand: `segment:[base + index*scale + displacement]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MemoryOperand {
    /// An explicit segment override, if any.
    pub segment: Option<Register>,
    /// The base register: `rip` or `eip` for RIP-relative addressing,
    /// whose displacement is then the address it reaches (a reference).
    pub base: Option<Register>,
    /// The index register (a vector register for VSIB).
    pub index: Option<Register>,
    /// The index's scale (1, 2, 4, or 8; 1 without an index).
    pub scale: u8,
    /// The displacement (sign-extended from the address size), or, for
    /// RIP-relative addressing, the address.
    pub displacement: Number,
    /// The size of what is accessed (with a broadcast, an element's).
    pub size: MemorySize,
    /// The address size in bytes (2, 4, or 8).
    pub address_size: u8,
    /// For an EVEX broadcast, the number of elements (otherwise 0).
    pub broadcast: u8,
}

impl MemoryOperand {
    /// `[base + displacement]`, of `size`, with `base`'s address size.
    #[inline]
    pub fn base(base: Register, displacement: i64, size: MemorySize) -> Self {
        let address_size = u8::try_from(base.size()).unwrap_or(8);
        Self {
            segment: None,
            base: Some(base),
            index: None,
            scale: 1,
            displacement: Number::Constant(displacement),
            size,
            address_size,
            broadcast: 0,
        }
    }

    /// `[rip + target]`: the datum at `target`, RIP-relative.
    #[inline]
    pub fn rip(target: Reference, size: MemorySize) -> Self {
        Self {
            segment: None,
            base: Some(Register::RIP),
            index: None,
            scale: 1,
            displacement: Number::Reference(target),
            size,
            address_size: 8,
            broadcast: 0,
        }
    }

    /// `[displacement]`: an absolute address, of `address_size` bytes.
    #[inline]
    pub fn absolute(displacement: Number, size: MemorySize, address_size: u8) -> Self {
        Self {
            segment: None,
            base: None,
            index: None,
            scale: 1,
            displacement,
            size,
            address_size,
            broadcast: 0,
        }
    }

    /// The same, indexed by `index` times `scale`.
    #[inline]
    #[must_use]
    pub fn with_index(mut self, index: Register, scale: u8) -> Self {
        self.index = Some(index);
        self.scale = scale;
        self
    }

    /// The same, with the segment override `segment`.
    #[inline]
    #[must_use]
    pub fn with_segment(mut self, segment: Register) -> Self {
        self.segment = Some(segment);
        self
    }

    /// The same, with `displacement`.
    #[inline]
    #[must_use]
    pub fn with_displacement(mut self, displacement: Number) -> Self {
        self.displacement = displacement;
        self
    }

    /// Whether it is relative to the next instruction.
    #[inline]
    pub fn is_rip_relative(&self) -> bool {
        self.base
            .is_some_and(|b| b.class() == crate::RegisterClass::Ip)
    }
}

/// An immediate: its value, and the operand size it applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ImmediateOperand {
    /// The value: a constant's bits, `size` bytes of them (as the decoder
    /// gives them: sign-extended where the instruction extends it, and
    /// truncated to `size`), or a reference.
    pub value: Number,
    /// The operand size in bytes it applies to (1, 2, 4, or 8).
    pub size: u8,
}

impl ImmediateOperand {
    /// `value`, as `size` bytes (its bits truncated to them).
    #[inline]
    pub fn new(value: i64, size: u8) -> Self {
        Self {
            value: Number::Constant(truncate(value, size)),
            size,
        }
    }
}

/// `value`'s low `size` bytes, zero-extended.
#[inline]
#[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)] // Bits.
pub(crate) fn truncate(value: i64, size: u8) -> i64 {
    crate::decode::truncate(value as u64, size) as i64
}

/// An operand of a [`MachineInstruction`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MachineOperand {
    /// A register.
    Register(Register),
    /// Memory.
    Memory(MemoryOperand),
    /// An immediate.
    Immediate(ImmediateOperand),
    /// A direct branch's target (a relative branch's, or `jmpabs`'s).
    Target(Reference),
    /// A far pointer.
    Far {
        /// The segment.
        segment: Number,
        /// The offset.
        offset: Number,
        /// The offset's size in bytes (2 or 4).
        offset_size: u8,
    },
}

impl From<Register> for MachineOperand {
    #[inline]
    fn from(r: Register) -> Self {
        MachineOperand::Register(r)
    }
}

impl From<MemoryOperand> for MachineOperand {
    #[inline]
    fn from(m: MemoryOperand) -> Self {
        MachineOperand::Memory(m)
    }
}

impl From<ImmediateOperand> for MachineOperand {
    #[inline]
    fn from(i: ImmediateOperand) -> Self {
        MachineOperand::Immediate(i)
    }
}

/// A branch's target.
impl From<Reference> for MachineOperand {
    #[inline]
    fn from(r: Reference) -> Self {
        MachineOperand::Target(r)
    }
}

/// How a machine instruction's bytes differ from the canonical encoding
/// of its form (or the form, from the canonical one): what decoding
/// found that its meaning doesn't say. `Default`: canonical.
///
/// Each is a preference: where it no longer holds (an edit changed the
/// operands so that it can't be encoded, or the bytes it gives mean
/// something else), the canonical encoding is used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodingChoices {
    /// The form, plus 1 (0: the canonical one).
    pub(crate) form: u16,
    /// [`choice`] bits.
    pub(crate) flags: u8,
    /// The displacement's width in bytes (0: the shortest).
    pub(crate) displacement: u8,
    /// The legacy prefix bytes (with any REX prefixes they cancel), in
    /// order, where `choice::PREFIXES` says so; zero-terminated.
    pub(crate) prefixes: [u8; 14],
    /// The REX prefix (or REX2's payload, with `choice::REX2`), where it
    /// differs (0: as canonical).
    pub(crate) rex: u8,
    /// The VEX, EVEX, or XOP payload's bits that differ.
    pub(crate) payload: [u8; 3],
    /// The ModRM byte's bits that differ.
    pub(crate) modrm: u8,
    /// The SIB byte's bits that differ (from one without an index, if
    /// `choice::SIB` adds it).
    pub(crate) sib: u8,
    /// The bits of an `is4` immediate no operand reads.
    pub(crate) is4: u8,
    /// The high half of a 32-bit branch displacement whose target is 16
    /// bits (64-bit code with 66): its bits that differ from the sign's.
    pub(crate) relative: u16,
}

/// `EncodingChoices::flags`.
pub(crate) mod choice {
    /// The legacy prefix bytes are `EncodingChoices::prefixes`.
    pub const PREFIXES: u8 = 1 << 0;
    /// A REX2 prefix, its payload `EncodingChoices::rex`.
    pub const REX2: u8 = 1 << 1;
    /// A three-byte VEX prefix where two would do.
    pub const VEX3: u8 = 1 << 2;
    /// A SIB byte where none is needed.
    pub const SIB: u8 = 1 << 3;
}

impl EncodingChoices {
    /// Whether it is the canonical encoding.
    #[inline]
    pub fn is_canonical(&self) -> bool {
        *self == EncodingChoices::default()
    }

    /// The form it prefers, if any (for tests and table tools).
    #[doc(hidden)]
    #[inline]
    pub fn form(&self) -> Option<u16> {
        self.form.checked_sub(1)
    }
}

/// The most operands an instruction has.
pub const MAX_OPERANDS: usize = 5;

/// An operand slot: a register, or where a memory operand or number is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Slot {
    Register(Register),
    /// `memories[_]`.
    Memory(u8),
    /// `numbers[number]`, of `size` bytes.
    Immediate {
        size: u8,
        number: u8,
    },
    /// `numbers[_]`, a reference.
    Target(u8),
    /// `numbers[segment]`, `numbers[offset]`.
    Far {
        offset_size: u8,
        segment: u8,
        offset: u8,
    },
}

/// A memory operand's registers and attributes; its displacement is
/// `numbers[number]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct MemorySlot {
    segment: Option<Register>,
    base: Option<Register>,
    index: Option<Register>,
    scale: u8,
    size: MemorySize,
    address_size: u8,
    broadcast: u8,
    number: u8,
}

const BLANK_MEMORY: MemorySlot = MemorySlot {
    segment: None,
    base: None,
    index: None,
    scale: 1,
    size: MemorySize::None,
    address_size: 0,
    broadcast: 0,
    number: 0,
};

/// An x86 instruction as a value: its mnemonic, operands, decorations,
/// sizes, and encoding choices. See [`turbonop_isa::Encode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MachineInstruction {
    /// The numbers its operands hold (a displacement, an immediate, a
    /// target), in operand order; unused ones `Constant(0)`.
    numbers: [Number; 2],
    memories: [MemorySlot; 2],
    slots: [Slot; MAX_OPERANDS],
    count: u8,
    mnemonic: Mnemonic,
    /// Its prefixes ([`prefix`](crate::prefix) bits but `VEX`): `lock`,
    /// `rep` and its kin, `bnd`, the HLE hints, branch hints.
    pub prefixes: u16,
    /// The EVEX opmask register (`k1` to `k7`), if masked.
    pub mask: Option<u8>,
    /// EVEX zeroing-masking (`{z}`).
    pub zeroing: bool,
    /// EVEX static rounding.
    pub rounding: Option<Rounding>,
    /// EVEX suppress-all-exceptions (`{sae}`).
    pub suppress_all_exceptions: bool,
    /// APX: the flags aren't updated (`{nf}`).
    pub no_flags: bool,
    /// APX CCMP/CTEST: the flags set when the condition is false (OF 8,
    /// SF 4, ZF 2, CF 1).
    pub default_flags: Option<u8>,
    /// The operand size in bytes, where the operands don't say it and it
    /// isn't the mode's (`66 C3`, a 16-bit `ret`); 0: as they say.
    pub operand_size: u8,
    /// The address size in bytes, where no memory operand says it and it
    /// isn't the mode's (`67 E2`, `loop` with `cx`); 0: as they say.
    pub address_size: u8,
    /// How it's encoded where there is a choice.
    pub encoding: EncodingChoices,
}

// (Two numbers of 40 bytes: a `Reference` is 40.)
const _: () = assert!(size_of::<MachineInstruction>() <= 176);

/// Up to [`MAX_OPERANDS`] machine operands, by value: a slice, by
/// `Deref`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MachineOperands {
    ops: [MachineOperand; MAX_OPERANDS],
    len: u8,
}

impl MachineOperands {
    /// The operands, as a slice.
    #[inline]
    pub fn as_slice(&self) -> &[MachineOperand] {
        &self.ops[..usize::from(self.len)]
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
        &mut self.ops[..usize::from(self.len)]
    }
}

const BLANK: MachineOperand = MachineOperand::Immediate(ImmediateOperand {
    value: Number::Constant(0),
    size: 0,
});

impl MachineInstruction {
    /// `mnemonic` with `operands` (in Intel order), and nothing else:
    /// checked against its forms, that some form takes operands of these
    /// kinds.
    ///
    /// # Errors
    ///
    /// [`EncodeError::InvalidOperands`]: no form of the mnemonic takes
    /// such operands; more than [`MAX_OPERANDS`] of them, more than two
    /// memory operands, or more than two numbers.
    pub fn new(mnemonic: Mnemonic, operands: &[MachineOperand]) -> Result<Self, EncodeError> {
        let m = Self::unchecked(mnemonic, operands)?;
        if !crate::encode::takes_kinds(mnemonic, operands) {
            return Err(EncodeError::InvalidOperands);
        }
        Ok(m)
    }

    /// `mnemonic` without operands.
    pub(crate) fn empty(mnemonic: Mnemonic) -> Self {
        MachineInstruction {
            numbers: [Number::Constant(0); 2],
            memories: [BLANK_MEMORY; 2],
            slots: [Slot::Register(Register::RAX); MAX_OPERANDS],
            count: 0,
            mnemonic,
            prefixes: 0,
            mask: None,
            zeroing: false,
            rounding: None,
            suppress_all_exceptions: false,
            no_flags: false,
            default_flags: None,
            operand_size: 0,
            address_size: 0,
            encoding: EncodingChoices::default(),
        }
    }

    /// The same, checked only that it can be held.
    pub(crate) fn unchecked(
        mnemonic: Mnemonic,
        operands: &[MachineOperand],
    ) -> Result<Self, EncodeError> {
        let mut m = Self::empty(mnemonic);
        m.set_operands(operands)?;
        Ok(m)
    }

    /// Replaces its operands.
    ///
    /// # Errors
    ///
    /// [`EncodeError::InvalidOperands`]: more than [`MAX_OPERANDS`], more
    /// than two memory operands, or more than two numbers (`encode`
    /// checks the rest). It is then unchanged.
    pub fn set_operands(&mut self, operands: &[MachineOperand]) -> Result<(), EncodeError> {
        if operands.len() > MAX_OPERANDS {
            return Err(EncodeError::InvalidOperands);
        }
        let mut numbers = [Number::Constant(0); 2];
        let mut memories = [BLANK_MEMORY; 2];
        let mut slots = [Slot::Register(Register::RAX); MAX_OPERANDS];
        let (mut n, mut k) = (0usize, 0usize);
        let mut number = |value: Number| -> Result<u8, EncodeError> {
            let slot = numbers.get_mut(n).ok_or(EncodeError::InvalidOperands)?;
            *slot = value;
            n += 1;
            Ok((n - 1) as u8)
        };
        for (slot, op) in slots.iter_mut().zip(operands) {
            *slot = match *op {
                MachineOperand::Register(r) => Slot::Register(r),
                MachineOperand::Memory(mo) => {
                    let number = number(mo.displacement)?;
                    let memory = memories.get_mut(k).ok_or(EncodeError::InvalidOperands)?;
                    *memory = MemorySlot {
                        segment: mo.segment,
                        base: mo.base,
                        index: mo.index,
                        scale: mo.scale,
                        size: mo.size,
                        address_size: mo.address_size,
                        broadcast: mo.broadcast,
                        number,
                    };
                    k += 1;
                    Slot::Memory((k - 1) as u8)
                }
                MachineOperand::Immediate(i) => Slot::Immediate {
                    size: i.size,
                    number: number(i.value)?,
                },
                MachineOperand::Target(r) => Slot::Target(number(Number::Reference(r))?),
                MachineOperand::Far {
                    segment,
                    offset,
                    offset_size,
                } => Slot::Far {
                    offset_size,
                    segment: number(segment)?,
                    offset: number(offset)?,
                },
            };
        }
        self.numbers = numbers;
        self.memories = memories;
        self.slots = slots;
        self.count = operands.len() as u8;
        Ok(())
    }

    /// Its mnemonic.
    #[inline]
    pub fn mnemonic(&self) -> Mnemonic {
        self.mnemonic
    }

    /// Changes its mnemonic (`encode` checks the operands still fit).
    #[inline]
    pub fn set_mnemonic(&mut self, mnemonic: Mnemonic) {
        self.mnemonic = mnemonic;
    }

    /// How many operands it has.
    #[inline]
    pub fn operand_count(&self) -> usize {
        usize::from(self.count)
    }

    /// Operand `index`, if it has one.
    pub fn operand(&self, index: usize) -> Option<MachineOperand> {
        let slot = self.slots[..usize::from(self.count)].get(index)?;
        let number = |n: u8| {
            self.numbers
                .get(usize::from(n))
                .copied()
                .unwrap_or_default()
        };
        Some(match *slot {
            Slot::Register(r) => MachineOperand::Register(r),
            Slot::Memory(k) => {
                let m = self
                    .memories
                    .get(usize::from(k))
                    .copied()
                    .unwrap_or(BLANK_MEMORY);
                MachineOperand::Memory(MemoryOperand {
                    segment: m.segment,
                    base: m.base,
                    index: m.index,
                    scale: m.scale,
                    displacement: number(m.number),
                    size: m.size,
                    address_size: m.address_size,
                    broadcast: m.broadcast,
                })
            }
            Slot::Immediate { size, number: n } => MachineOperand::Immediate(ImmediateOperand {
                value: number(n),
                size,
            }),
            Slot::Target(n) => match number(n) {
                Number::Reference(r) => MachineOperand::Target(r),
                Number::Constant(_) => BLANK,
            },
            Slot::Far {
                offset_size,
                segment,
                offset,
            } => MachineOperand::Far {
                segment: number(segment),
                offset: number(offset),
                offset_size,
            },
        })
    }

    /// Its operands.
    pub fn operands(&self) -> MachineOperands {
        let mut ops = [BLANK; MAX_OPERANDS];
        for (k, op) in ops.iter_mut().enumerate().take(usize::from(self.count)) {
            *op = self.operand(k).unwrap_or(BLANK);
        }
        MachineOperands {
            ops,
            len: self.count,
        }
    }

    /// Replaces operand `index`.
    ///
    /// # Errors
    ///
    /// [`EncodeError::InvalidOperands`]: there is no operand `index`, or
    /// the operands can't be held so (see
    /// [`set_operands`](Self::set_operands)).
    pub fn set_operand(
        &mut self,
        index: usize,
        operand: MachineOperand,
    ) -> Result<(), EncodeError> {
        let mut ops = self.operands();
        *ops.get_mut(index).ok_or(EncodeError::InvalidOperands)? = operand;
        self.set_operands(&ops)
    }

    /// The same, with its encoding choices cleared: encoded canonically.
    #[must_use]
    pub fn canonical(mut self) -> Self {
        self.encoding = EncodingChoices::default();
        self
    }

    /// Its numbers, in operand order (unused ones `Constant(0)`).
    #[inline]
    pub(crate) fn numbers(&self) -> &[Number; 2] {
        &self.numbers
    }

    /// Replaces its numbers (in operand order).
    #[inline]
    pub(crate) fn set_numbers(&mut self, numbers: [Number; 2]) {
        self.numbers = numbers;
    }
}
