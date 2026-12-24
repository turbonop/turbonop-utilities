//! ARM64 as [`turbonop_isa`] sees it: the decoder ([`Arm64`]), and its
//! instructions' control flow, attributes, registers, memory, operands,
//! and text.

use turbonop_isa::{
    Access as AccessKind, Attributes, Base, BitSet, ControlFlow, DecodeError, Extend, FlowKind,
    Format, Immediate, Index, Isa, Memory, MemoryAccess, Names, Offset, Operand as IsaOperand,
    Operands, RegisterAccess, Registers, Target, TokenKind, TokenSink, Update,
};

use crate::access::{Effects, Register};
use crate::access_size::access_size;
use crate::operand::{AddressingMode, MemoryOperand, OperandKind, ShiftKind};
use crate::{EncodedInstruction, Opcode, opcodes};

/// The A64 decoder: every encoding of the architecture, whatever the
/// features (as Microsoft's disassembler, and LLVM's with every feature
/// on, decode).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Arm64;

/// ARM64's text syntaxes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Syntax {
    /// Microsoft's disassembler's (`dumpbin /disasm`).
    #[default]
    Microsoft,
}

impl turbonop_isa::Opcode for Opcode {
    const COUNT: u32 = crate::tables::OPCODE_FIRST.len() as u32;

    #[inline]
    fn index(self) -> u32 {
        u32::from(self.0)
    }

    #[inline]
    fn mnemonic(self) -> &'static str {
        Opcode::mnemonic(self)
    }
}

/// Whether a word is in the system instruction space (SYS, SYSL, MSR,
/// MRS, and their pair forms), where op1 (bits 18:16) says the lowest
/// exception level that may run it: 3, EL0.
fn system_op1(w: u32) -> Option<u32> {
    matches!(w >> 22, 0x354 | 0x355).then_some(w >> 16 & 7)
}

impl EncodedInstruction {
    /// How control leaves it, at `address`.
    pub fn flow(&self, address: u64) -> ControlFlow {
        let e = self.effects();
        let target = |indirect: bool| match self.at(address).label() {
            Some(t) if !indirect => Target::Direct(t),
            _ => Target::Indirect,
        };
        let indirect = e.contains(Effects::INDIRECT);
        if e.contains(Effects::RETURN) {
            ControlFlow::RETURN
        } else if e.contains(Effects::CALL) {
            ControlFlow::new(FlowKind::Call, target(indirect))
        } else if e.contains(Effects::BRANCH) {
            ControlFlow::new(FlowKind::Jump, target(indirect))
                .when(!e.contains(Effects::NO_FALLTHROUGH))
        } else if e.contains(Effects::EXCEPTION) {
            let op = self.opcode();
            if [
                opcodes::SVC_EX_EXCEPTION,
                opcodes::HVC_EX_EXCEPTION,
                opcodes::SMC_EX_EXCEPTION,
            ]
            .contains(&op)
            {
                ControlFlow::SYSTEM_CALL
            } else {
                ControlFlow::TRAP
            }
        } else if e.contains(Effects::NO_FALLTHROUGH) {
            ControlFlow::TRAP
        } else {
            ControlFlow::NEXT
        }
    }

    /// What it does beyond its registers, memory, and control flow (each
    /// attribute one it *may* have: a superset).
    pub fn attributes(&self) -> Attributes {
        let e = self.effects();
        let op = self.opcode();
        let mut a = Attributes::NONE;
        if e.contains(Effects::SYSTEM) {
            a |= Attributes::SYSTEM;
        }
        if e.contains(Effects::FP_EXCEPTION) {
            a |= Attributes::FP_EXCEPTION;
        }
        if op.attrs() & 1 != 0 {
            a |= Attributes::ATOMIC;
        }
        if op.attrs() & 2 != 0 {
            a |= Attributes::BARRIER;
        }
        let privileged = system_op1(self.word()).is_some_and(|op1| op1 != 3)
            || [
                opcodes::HVC_EX_EXCEPTION,
                opcodes::SMC_EX_EXCEPTION,
                opcodes::ERET_64E_BRANCH_REG,
                opcodes::ERETAA_64E_BRANCH_REG,
                opcodes::ERETAB_64E_BRANCH_REG,
                opcodes::DCPS1_DC_EXCEPTION,
                opcodes::DCPS2_DC_EXCEPTION,
                opcodes::DCPS3_DC_EXCEPTION,
            ]
            .contains(&op);
        if privileged {
            a |= Attributes::PRIVILEGED;
        }
        if self.is_unpredictable() {
            a |= Attributes::UNPREDICTABLE;
        }
        if op == opcodes::NOP_HI_HINTS {
            a |= Attributes::NOP;
        }
        a
    }

    /// Every access of memory it (at `address`) makes: its memory
    /// operands', and a literal load's (`ldr x0, <label>`). SVE's and SME's
    /// sizes are none: the processor chooses its vectors' length.
    pub fn memory_accesses(
        &self,
        address: u64,
    ) -> impl Iterator<Item = MemoryAccess<Register>> + use<> {
        let at = self.at(address);
        let size = access_size(self.word());
        // (A load from a label is a literal's: PC-relative.)
        let literal = (self.reads_memory() && !self.effects().contains(Effects::BRANCH))
            .then(|| at.label())
            .flatten()
            .map(|t| {
                #[allow(clippy::cast_possible_wrap)] // An address's bits.
                MemoryAccess::new(AccessKind::READ, Base::Pc, t as i64, size)
            });
        at.memory_operands()
            .filter_map(move |o| match o.kind {
                OperandKind::Memory(m) => Some(memory(&m, o.access, size)),
                _ => None,
            })
            .chain(literal)
    }

    /// Its operands (at `address`), in [`turbonop_isa`]'s common form (see
    /// [`Operands`]): a register list's
    /// registers each an operand; a label a branch's
    /// [`Target`](IsaOperand::Target), a literal load's memory, or else
    /// (`adr`, `adrp`) an [`Address`](IsaOperand::Address); conditions,
    /// shifts, and the like [`Other`](IsaOperand::Other)
    /// ([`EncodedInstruction::detailed_operands`] has them).
    fn common_operands(&self, address: u64) -> impl Iterator<Item = IsaOperand<Register>> + use<> {
        let e = self.effects();
        let ops = self.detailed_operands(address);
        let size = access_size(self.word());
        let mut out = [None; 4 * crate::MAX_OPERANDS];
        let mut n = 0;
        let mut push = |o| {
            out[n] = Some(o);
            n += 1;
        };
        for o in &ops {
            match o.kind {
                OperandKind::Register(r) => push(IsaOperand::Register(r.register, o.access)),
                OperandKind::List(l) => {
                    for r in l.iter() {
                        push(IsaOperand::Register(r, o.access));
                    }
                }
                OperandKind::Immediate(v) => {
                    push(IsaOperand::Immediate(Immediate { value: v, bits: 0 }));
                }
                OperandKind::Label(t) if e.intersects(Effects::BRANCH | Effects::CALL) => {
                    push(IsaOperand::Target(t));
                }
                #[allow(clippy::cast_possible_wrap)] // An address's bits.
                OperandKind::Label(t) if e.contains(Effects::LOAD) => push(IsaOperand::Memory(
                    MemoryAccess::new(AccessKind::READ, Base::Pc, t as i64, size),
                )),
                OperandKind::Label(t) => push(IsaOperand::Address(t)),
                OperandKind::Memory(m) => push(IsaOperand::Memory(memory(&m, o.access, size))),
                _ => push(IsaOperand::Other),
            }
        }
        out.into_iter().flatten()
    }
}

/// A memory operand as an access, of `size` bytes.
fn memory(m: &MemoryOperand, a: AccessKind, size: Option<u32>) -> MemoryAccess<Register> {
    let index = |r: Register| Index {
        register: r,
        extend: match m.index_shift.map(|s| s.0) {
            Some(ShiftKind::Uxtw) => Extend::Zero(32),
            Some(ShiftKind::Sxtw) => Extend::Sign(32),
            Some(ShiftKind::Uxtb) => Extend::Zero(8),
            Some(ShiftKind::Sxtb) => Extend::Sign(8),
            Some(ShiftKind::Uxth) => Extend::Zero(16),
            Some(ShiftKind::Sxth) => Extend::Sign(16),
            _ => Extend::None,
        },
        shift: m.index_shift.map_or(0, |s| s.1),
    };
    let post = m.mode == AddressingMode::PostIndex;
    MemoryAccess {
        access: a,
        base: Base::Register(m.base),
        // (Post-indexed: the access is at the base; the index or offset is
        // what it's advanced by.)
        index: if post { None } else { m.index.map(index) },
        displacement: if post { 0 } else { m.displacement },
        segment: None,
        update: match m.mode {
            AddressingMode::Offset => Update::None,
            AddressingMode::PreIndex => Update::Pre,
            AddressingMode::PostIndex => Update::Post(match m.index {
                Some(r) => Offset::Register(r),
                None => Offset::Immediate(m.displacement),
            }),
        },
        size,
        vector_length_units: m.vector_length_units,
        memory: 0,
        implicit: false,
    }
}

impl Isa for Arm64 {
    type EncodedInstruction = EncodedInstruction;
    type Opcode = Opcode;
    type Context = ();

    const MIN_LENGTH: usize = 4;
    const MAX_LENGTH: usize = 4;
    const ALIGNMENT: usize = 4;

    #[inline]
    fn context(&self, _: &[u8], _: u64) {}

    #[inline]
    fn decode(&self, _: &(), bytes: &[u8], _: u64) -> Result<EncodedInstruction, DecodeError> {
        let word = bytes
            .first_chunk::<4>()
            .ok_or(DecodeError::Truncated { needed: 4 })?;
        crate::decode(u32::from_le_bytes(*word))
    }

    #[inline]
    fn bytes(i: &EncodedInstruction) -> &[u8] {
        i.bytes()
    }

    #[inline]
    fn len(_: &EncodedInstruction) -> usize {
        4
    }

    #[inline]
    fn opcode(i: &EncodedInstruction) -> Opcode {
        i.opcode()
    }

    #[inline]
    fn flow(&self, _: &(), i: &EncodedInstruction, address: u64) -> ControlFlow {
        i.flow(address)
    }

    #[inline]
    fn attributes(&self, i: &EncodedInstruction) -> Attributes {
        i.attributes()
    }
}

impl Registers for Arm64 {
    type Register = Register;
    type RegisterSet = BitSet<Register, 2>;

    #[inline]
    fn register_accesses(
        &self,
        _: &(),
        i: &EncodedInstruction,
        _: u64,
    ) -> impl Iterator<Item = RegisterAccess<Register>> {
        i.register_accesses()
    }

    /// As [`EncodedInstruction::read_registers`] and
    /// [`EncodedInstruction::written_registers`] have them: by its tables, built
    /// directly.
    #[inline]
    fn register_sets(
        &self,
        _: &(),
        i: &EncodedInstruction,
        _: u64,
    ) -> (Self::RegisterSet, Self::RegisterSet) {
        (i.read_registers(), i.written_registers())
    }
}

impl Memory for Arm64 {
    #[inline]
    fn memory_accesses(
        &self,
        _: &(),
        i: &EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = MemoryAccess<Register>> {
        i.memory_accesses(address)
    }
}

impl Operands for Arm64 {
    #[inline]
    fn operands(
        &self,
        _: &(),
        i: &EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = IsaOperand<Register>> {
        i.common_operands(address)
    }
}

impl turbonop_isa::Assignments for Arm64 {
    #[inline]
    fn assignments(
        &self,
        _: &(),
        i: &EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = turbonop_isa::Assignment<Register>> {
        i.assignments(address)
    }
}

impl Format for Arm64 {
    type Syntax = Syntax;

    /// The text as a [`TokenKind::Mnemonic`] token and [`TokenKind::Text`]
    /// (the formatter doesn't yet say what its pieces are).
    fn format<S: TokenSink + ?Sized, N: Names + ?Sized>(
        &self,
        _: &(),
        i: &EncodedInstruction,
        address: u64,
        _: Syntax,
        names: &N,
        out: &mut S,
    ) {
        /// `names` as a `dyn Names` (it may be unsized).
        struct Dyn<'a, N: ?Sized>(&'a N);
        impl<N: Names + ?Sized> Names for Dyn<'_, N> {
            fn address(&self, address: u64, out: &mut dyn TokenSink) -> bool {
                self.0.address(address, out)
            }
            fn referent(
                &self,
                referent: turbonop_isa::Referent,
                naming: turbonop_isa::Naming,
                out: &mut dyn TokenSink,
            ) -> bool {
                self.0.referent(referent, naming, out)
            }
        }
        let mut text = alloc::string::String::with_capacity(48);
        crate::format_into(i, address, &Dyn(names), &mut text);
        let (mnemonic, rest) = text.split_once(' ').unwrap_or((&text, ""));
        out.token(TokenKind::Mnemonic, mnemonic);
        if !rest.is_empty() {
            out.token(TokenKind::Text, " ");
            out.token(TokenKind::Text, rest);
        }
    }
}
