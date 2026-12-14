//! The decoder on [`turbonop_isa::Isa`]: [`A32`] and [`T32`], and T32's
//! [`Context`] (which instructions IT blocks make conditional).

use alloc::vec::Vec;

use turbonop_isa::{Attributes, ControlFlow, DecodeError, Isa, Target};

use crate::operand::{Kind, Layout, bits};
use crate::{Condition, EncodedInstruction, Opcode, opcode_of, opcodes, specs};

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

/// T32 code's context: the instructions IT blocks make conditional (by
/// address), and their conditions.
///
/// [`Isa::context`] finds them by reading the code from its start; a
/// hand-assembled function's are given with [`insert`](Context::insert).
/// Keyed by address: code moved elsewhere needs a context for its new
/// place.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Context {
    /// Sorted by address.
    conditions: Vec<(u64, Condition)>,
}

impl Context {
    /// No IT blocks.
    pub const fn new() -> Context {
        Context {
            conditions: Vec::new(),
        }
    }

    /// The condition an IT block gives the instruction at `address`, if
    /// one does.
    #[inline]
    pub fn it_condition(&self, address: u64) -> Option<Condition> {
        if self.conditions.is_empty() {
            return None;
        }
        let address = address & !1;
        self.conditions
            .binary_search_by_key(&address, |&(a, _)| a)
            .ok()
            .and_then(|k| self.conditions.get(k))
            .map(|&(_, c)| c)
    }

    /// Whether the instruction at `address` is in an IT block.
    #[inline]
    pub fn in_it_block(&self, address: u64) -> bool {
        self.it_condition(address).is_some()
    }

    /// Puts the instruction at `address` in an IT block, with condition
    /// `condition`.
    pub fn insert(&mut self, address: u64, condition: Condition) {
        let address = address & !1;
        match self.conditions.binary_search_by_key(&address, |&(a, _)| a) {
            Ok(k) => {
                if let Some(e) = self.conditions.get_mut(k) {
                    e.1 = condition;
                }
            }
            Err(k) => self.conditions.insert(k, (address, condition)),
        }
    }

    /// The instructions in IT blocks, and their conditions, by address.
    pub fn conditions(&self) -> &[(u64, Condition)] {
        &self.conditions
    }
}

/// The conditions of an IT block's instructions (`firstcond` and `mask`
/// are the IT instruction's), in order: as many as it has.
fn it_conditions(firstcond: u32, mask: u32) -> impl Iterator<Item = Condition> {
    let mask = mask & 15;
    let n = if mask == 0 {
        0
    } else {
        4 - mask.trailing_zeros()
    };
    let state = (firstcond & 15) << 4 | mask;
    (0..n).map(move |k| Condition::from_bits(firstcond & 0xE | (state >> (4 - k)) & 1))
}

/// Whether `h` is an IT instruction (a nonzero mask: else a hint).
#[inline]
fn is_it(h: u16) -> bool {
    h & 0xFF00 == 0xBF00 && h & 0xF != 0
}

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
    /// LDR (immediate): Rt's and Rn's low bits.
    LoadPc,
    /// MOV (register): Rd's and Rm's low bits.
    MovePc,
    /// MOV (register, 16-bit): D:Rd, Rm.
    MovePcNarrow,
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
fn flow(i: &EncodedInstruction, address: u64, it: Option<Condition>) -> ControlFlow {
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
        _ => return ControlFlow::NEXT,
    };
    if conditional { flow.when(true) } else { flow }
}

/// The attributes of `i`.
fn attributes(i: &EncodedInstruction) -> Attributes {
    let mut a = Attributes::NONE;
    if i.breaks_should_be() {
        a |= Attributes::UNPREDICTABLE;
    }
    if matches!(
        i.opcode,
        opcodes::NOP_A1 | opcodes::NOP_T1 | opcodes::NOP_T2
    ) {
        a |= Attributes::NOP;
    }
    a
}

impl Isa for A32 {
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
    fn flow(&self, _: &(), i: &EncodedInstruction, address: u64) -> ControlFlow {
        flow(i, address, None)
    }

    #[inline]
    fn attributes(&self, i: &EncodedInstruction) -> Attributes {
        attributes(i)
    }
}

impl Isa for T32 {
    type EncodedInstruction = EncodedInstruction;
    type Opcode = Opcode;
    type Context = Context;

    const MIN_LENGTH: usize = 2;
    const MAX_LENGTH: usize = 4;
    const ALIGNMENT: usize = 2;

    /// The IT blocks of `code`, read from its start (each instruction's
    /// length from its first halfword: nothing else decoded).
    fn context(&self, code: &[u8], address: u64) -> Context {
        let address = address & !1;
        let mut cx = Context::new();
        let mut at = 0usize;
        let halfword = |at: usize| {
            code.get(at..at + 2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
        };
        let len = |h: u16| if crate::is_t32_wide(h) { 4 } else { 2 };
        while let Some(h) = halfword(at) {
            at += len(h);
            if !is_it(h) {
                continue;
            }
            for c in it_conditions(u32::from(h >> 4), u32::from(h)) {
                let Some(next) = halfword(at) else { break };
                cx.conditions.push((address.wrapping_add(at as u64), c));
                at += len(next);
            }
        }
        // (Sorted, unless the addresses wrapped.)
        cx.conditions.sort_unstable_by_key(|&(a, _)| a);
        cx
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
        attributes(i)
    }
}
