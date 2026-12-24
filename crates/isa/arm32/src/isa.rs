//! The decoder on [`turbonop_isa::Isa`]: [`A32`] and [`T32`], and the
//! capabilities beyond it (registers, memory, operands, assignments, and
//! text), which are the same for both.

use alloc::string::String;

use turbonop_isa::{
    Assignment, Assignments, Attributes, ControlFlow, DecodeError, Format, Isa, Memory,
    MemoryAccess, Names, Operand, Operands, RegisterAccess, Registers, Target, TokenKind,
    TokenSink,
};

use crate::access::RegisterSet;
use crate::format::{Targets, format_in_it};
use crate::operand::{Kind, Layout, bits};
use crate::{Condition, Context, EncodedInstruction, Opcode, Register, opcode_of, specs};

/// Which instruction set: A32 (ARM) or T32 (Thumb).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InstructionSet {
    /// A32: 32-bit instructions, aligned to 4.
    A32,
    /// T32: 16- and 32-bit instructions, aligned to 2.
    T32,
}

/// A32 (ARM) code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct A32;

/// T32 (Thumb) code. A reference to T32 code (a function, a label) carries
/// the Thumb bit: its value is the address plus 1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct T32;

/// How control leaves an encoding (tools/isa-gen's classification: the
/// fields it reads, by their low bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Flow(pub FlowKind, pub u8, pub u8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlowKind {
    Next,
    /// BL, BLX (immediate).
    Call,
    /// BLX (register): Rm's low bit.
    CallRegister,
    /// B.
    Jump,
    /// B<c> (T32), CBZ, CBNZ.
    ConditionalJump,
    /// BX: Rm's low bit.
    BranchExchange,
    /// TBB, TBH.
    Table,
    /// UDF, BKPT.
    Trap,
    /// SVC.
    SystemCall,
    /// LDM, POP: the PC's bit in the list.
    LoadMultiple,
    /// LDR: Rt's and Rn's low bits.
    LoadPc,
    /// MOV (register): Rd's and Rm's low bits.
    MovePc,
    /// MOV (register, 16-bit): D:Rd, Rm.
    MovePcNarrow,
    /// ADD (register, 16-bit, high registers): DN:Rdn.
    ComputePcNarrow,
    /// A32's data processing: Rd's low bit, and whether it sets flags (to
    /// the PC, an exception's return).
    ComputePc,
    /// ERET, RFE, SUBS PC, LR.
    ExceptionReturn,
}

/// Where a branch at `address` goes (its label operand's target), the
/// Thumb bit not included.
#[inline]
pub(crate) fn branch_target(i: &EncodedInstruction, address: u64) -> Option<u64> {
    let spec = specs(i.opcode).iter().find(|s| s.kind == Kind::Label)?;
    let layout = Layout::of(spec.param);
    layout
        .is_branch()
        .then(|| layout.target(i.word(), address & !1, i.thumb()))
}

/// How control leaves `i` (at `address`; `it`: the condition an IT block
/// gives it).
pub(crate) fn flow(i: &EncodedInstruction, address: u64, it: Option<Condition>) -> ControlFlow {
    let w = i.word();
    let thumb = i.thumb();
    let conditional = if thumb {
        it.is_some_and(|c| (c as u8) < Condition::Al as u8)
    } else {
        w >> 28 < 14
    };
    let field = |lo: u8| bits(w, lo + 3, lo);
    let Flow(kind, a, b) = crate::flow_of(i.opcode);
    let direct = || branch_target(i, address).map_or(Target::Indirect, Target::Direct);
    use turbonop_isa::FlowKind as K;
    let flow = match kind {
        FlowKind::Next => return ControlFlow::NEXT,
        FlowKind::Call => ControlFlow::new(K::Call, direct()),
        FlowKind::CallRegister => ControlFlow::new(K::Call, Target::Indirect),
        FlowKind::Jump => ControlFlow::new(K::Jump, direct()),
        FlowKind::ConditionalJump => ControlFlow::new(K::Jump, direct()).when(true),
        FlowKind::BranchExchange if field(a) == 14 => ControlFlow::RETURN,
        FlowKind::BranchExchange => ControlFlow::new(K::Jump, Target::Indirect),
        FlowKind::Table => ControlFlow::new(K::Jump, Target::Table),
        FlowKind::Trap => ControlFlow::TRAP,
        FlowKind::SystemCall => ControlFlow::SYSTEM_CALL,
        FlowKind::LoadMultiple if w >> a & 1 == 1 => ControlFlow::RETURN,
        FlowKind::LoadPc if !i.opcode.is_narrow() && field(a) == 15 => {
            if field(b) == 13 {
                ControlFlow::RETURN
            } else {
                ControlFlow::new(K::Jump, Target::Indirect)
            }
        }
        FlowKind::MovePc if field(a) == 15 => {
            if field(b) == 14 {
                ControlFlow::RETURN
            } else {
                ControlFlow::new(K::Jump, Target::Indirect)
            }
        }
        FlowKind::MovePcNarrow if (w >> 7 & 1) << 3 | w & 7 == 15 => {
            if bits(w, 6, 3) == 14 {
                ControlFlow::RETURN
            } else {
                ControlFlow::new(K::Jump, Target::Indirect)
            }
        }
        FlowKind::ComputePcNarrow if (w >> 7 & 1) << 3 | w & 7 == 15 => {
            ControlFlow::new(K::Jump, Target::Indirect)
        }
        FlowKind::ComputePc if field(a) == 15 && b == 1 => ControlFlow::RETURN,
        FlowKind::ComputePc if field(a) == 15 => ControlFlow::new(K::Jump, Target::Indirect),
        FlowKind::ExceptionReturn => ControlFlow::RETURN,
        _ => return ControlFlow::NEXT,
    };
    if conditional { flow.when(true) } else { flow }
}

impl Isa for A32 {
    type EncodedInstruction = EncodedInstruction;
    type Opcode = Opcode;
    type Context = Context;

    const MIN_LENGTH: usize = 4;
    const MAX_LENGTH: usize = 4;
    const ALIGNMENT: usize = 4;

    /// The data in `code` (see [`Context`]).
    fn context(&self, code: &[u8], address: u64) -> Context {
        Context::of(InstructionSet::A32, code, address)
    }

    #[inline]
    fn decode(&self, _: &Context, bytes: &[u8], _: u64) -> Result<EncodedInstruction, DecodeError> {
        let Some(&[a, b, c, d]) = bytes.first_chunk::<4>() else {
            return Err(DecodeError::Truncated { needed: 4 });
        };
        let word = u32::from_le_bytes([a, b, c, d]);
        let opcode = opcode_of(InstructionSet::A32, word).ok_or(DecodeError::Undefined)?;
        Ok(EncodedInstruction {
            bytes: [a, b, c, d],
            opcode,
        })
    }

    #[inline]
    fn bytes(i: &EncodedInstruction) -> &[u8] {
        i.bytes()
    }

    #[inline]
    fn opcode(i: &EncodedInstruction) -> Opcode {
        i.opcode
    }

    #[inline]
    fn flow(&self, _: &Context, i: &EncodedInstruction, address: u64) -> ControlFlow {
        flow(i, address, None)
    }

    #[inline]
    fn attributes(&self, i: &EncodedInstruction) -> Attributes {
        i.attributes()
    }

    #[inline]
    fn table_targets(
        &self,
        cx: &Context,
        _: &EncodedInstruction,
        address: u64,
        f: &mut dyn FnMut(u64),
    ) {
        cx.table_targets(address, f);
    }

    #[inline]
    fn data_end(&self, cx: &Context, address: u64) -> Option<u64> {
        cx.data_end(address)
    }
}

impl Isa for T32 {
    type EncodedInstruction = EncodedInstruction;
    type Opcode = Opcode;
    type Context = Context;

    const MIN_LENGTH: usize = 2;
    const MAX_LENGTH: usize = 4;
    const ALIGNMENT: usize = 2;

    /// The IT blocks of `code`, and the data in it (see [`Context`]).
    fn context(&self, code: &[u8], address: u64) -> Context {
        Context::of(InstructionSet::T32, code, address)
    }

    #[inline]
    fn decode(&self, _: &Context, bytes: &[u8], _: u64) -> Result<EncodedInstruction, DecodeError> {
        let Some(&[a, b]) = bytes.first_chunk::<2>() else {
            return Err(DecodeError::Truncated { needed: 2 });
        };
        let first = u16::from_le_bytes([a, b]);
        if crate::is_t32_wide(first) {
            let Some(&[_, _, c, d]) = bytes.first_chunk::<4>() else {
                return Err(DecodeError::Truncated { needed: 4 });
            };
            let word = u32::from(first) << 16 | u32::from(u16::from_le_bytes([c, d]));
            let opcode = opcode_of(InstructionSet::T32, word).ok_or(DecodeError::Undefined)?;
            Ok(EncodedInstruction {
                bytes: [a, b, c, d],
                opcode,
            })
        } else {
            let opcode =
                opcode_of(InstructionSet::T32, u32::from(first)).ok_or(DecodeError::Undefined)?;
            Ok(EncodedInstruction {
                bytes: [a, b, 0, 0],
                opcode,
            })
        }
    }

    #[inline]
    fn bytes(i: &EncodedInstruction) -> &[u8] {
        i.bytes()
    }

    #[inline]
    fn opcode(i: &EncodedInstruction) -> Opcode {
        i.opcode
    }

    #[inline]
    fn flow(&self, cx: &Context, i: &EncodedInstruction, address: u64) -> ControlFlow {
        flow(i, address, cx.it_condition(address))
    }

    #[inline]
    fn attributes(&self, i: &EncodedInstruction) -> Attributes {
        i.attributes()
    }

    #[inline]
    fn table_targets(
        &self,
        cx: &Context,
        _: &EncodedInstruction,
        address: u64,
        f: &mut dyn FnMut(u64),
    ) {
        cx.table_targets(address, f);
    }

    #[inline]
    fn data_end(&self, cx: &Context, address: u64) -> Option<u64> {
        cx.data_end(address)
    }
}

/// The syntaxes the text can be in: one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Syntax {
    /// LLVM's disassembler's.
    #[default]
    Llvm,
}

macro_rules! capabilities {
    ($isa:ty) => {
        impl Registers for $isa {
            type Register = Register;
            type RegisterSet = RegisterSet;

            #[inline]
            fn register_accesses(
                &self,
                cx: &Context,
                i: &EncodedInstruction,
                address: u64,
            ) -> impl Iterator<Item = RegisterAccess<Register>> {
                i.registers(cx.it_condition(address))
            }
        }

        impl Memory for $isa {
            #[inline]
            fn memory_accesses(
                &self,
                cx: &Context,
                i: &EncodedInstruction,
                address: u64,
            ) -> impl Iterator<Item = MemoryAccess<Register>> {
                i.memory(cx.it_condition(address), address).into_iter()
            }
        }

        impl Operands for $isa {
            #[inline]
            fn operands(
                &self,
                cx: &Context,
                i: &EncodedInstruction,
                address: u64,
            ) -> impl Iterator<Item = Operand<Register>> {
                i.common_operands(cx.it_condition(address), address)
            }
        }

        impl Assignments for $isa {
            #[inline]
            fn assignments(
                &self,
                cx: &Context,
                i: &EncodedInstruction,
                address: u64,
            ) -> impl Iterator<Item = Assignment<Register>> {
                i.computes(cx.it_condition(address), address)
            }

            #[inline]
            fn possible_assignments(
                &self,
                _: &Context,
                i: &EncodedInstruction,
                address: u64,
            ) -> impl Iterator<Item = Assignment<Register>> {
                i.computes_if_run(address)
            }
        }

        impl Format for $isa {
            type Syntax = Syntax;

            /// The text as a [`TokenKind::Mnemonic`] token and
            /// [`TokenKind::Text`] (the formatter doesn't yet say what its
            /// pieces are, nor name addresses).
            fn format<S: TokenSink + ?Sized, N: Names + ?Sized>(
                &self,
                cx: &Context,
                i: &EncodedInstruction,
                address: u64,
                _: Syntax,
                _: &N,
                out: &mut S,
            ) {
                let mut text = String::new();
                let it = cx.it_condition(address).map(Condition::bits);
                let address = address & !1;
                format_in_it(i, address, Targets::Addresses, it, &mut text);
                let (mnemonic, rest) = text.split_once(' ').unwrap_or((&text, ""));
                out.token(TokenKind::Mnemonic, mnemonic);
                if !rest.is_empty() {
                    out.token(TokenKind::Text, " ");
                    out.token(TokenKind::Text, rest);
                }
            }
        }
    };
}

capabilities!(A32);
capabilities!(T32);
