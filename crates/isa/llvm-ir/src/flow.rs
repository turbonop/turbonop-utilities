//! The IR's instructions in turbonop-isa's vocabulary: opcodes
//! ([`turbonop_isa::Opcode`]), control flow ([`ControlFlow`], basic blocks
//! as the addresses), and attributes ([`Attributes`]).
//!
//! What doesn't fit: turbonop-isa's [`Isa`](turbonop_isa::Isa) decodes an
//! instruction from bytes at an address; an IR instruction is a record of
//! a bitstream, read with its block's abbreviations, the function's value
//! numbering, and the module's types, so a body is decoded whole
//! ([`FunctionBody`]), not an instruction at a time. And a terminator has
//! successors, not a next instruction: [`FunctionBody::successors`] says
//! where each goes.

use turbonop_isa::{Attributes, ControlFlow, FlowKind, Target};

use crate::function::{Callee, FunctionBody, Opcode, Operand};

impl turbonop_isa::Opcode for Opcode {
    const COUNT: u32 = Opcode::COUNT;

    #[inline]
    fn index(self) -> u32 {
        Opcode::index(self)
    }

    #[inline]
    fn mnemonic(self) -> &'static str {
        self.name()
    }
}

impl FunctionBody<'_> {
    /// The basic blocks instruction `index` (of
    /// [`instructions`](FunctionBody::instructions)) may go to, if it's a
    /// terminator: its operands' blocks, in order (`br`'s true then false,
    /// `invoke`'s normal then unwind, `switch`'s default then its cases');
    /// nothing for any other instruction (a `phi`'s blocks are where it
    /// came from), or no instruction.
    pub fn successors(&self, index: usize) -> impl Iterator<Item = u32> + '_ {
        let operands = match self.instructions.get(index) {
            Some(i) if i.opcode.is_terminator() => self.operands_of(i),
            _ => &[],
        };
        operands.iter().filter_map(|o| match o {
            Operand::Block(b) => Some(*b),
            _ => None,
        })
    }

    /// How control leaves instruction `index`, blocks numbered as
    /// addresses (none for no instruction: [`ControlFlow::NEXT`]): a `br` to
    /// one block jumps there (`Target::Direct`), a branch to one of several
    /// (a conditional `br`, `switch`, `indirectbr`, `catchswitch`) jumps to
    /// one of [`successors`](FunctionBody::successors) (`Target::Table`);
    /// `catchret`, and `cleanupret` to a block, jump; `ret`, `resume`, and
    /// `cleanupret` to the caller return; `unreachable` traps; `call`
    /// calls (a function, `Target::None`; a pointer, `Target::Indirect`),
    /// and `invoke` and `callbr` call, then go on at one of their
    /// successors (`Target::Table`).
    pub fn flow(&self, index: usize) -> ControlFlow {
        let Some(i) = self.instructions.get(index) else {
            return ControlFlow::NEXT;
        };
        let successors = self.successors(index).count();
        let jump = || match (successors, self.successors(index).next()) {
            (1, Some(b)) => ControlFlow::new(FlowKind::Jump, Target::Direct(u64::from(b))),
            _ => ControlFlow::new(FlowKind::Jump, Target::Table),
        };
        match i.opcode {
            Opcode::Ret | Opcode::Resume => ControlFlow::RETURN,
            Opcode::CleanupRet if successors == 0 => ControlFlow::RETURN,
            Opcode::Unreachable => ControlFlow::TRAP,
            Opcode::Br
            | Opcode::Switch
            | Opcode::IndirectBr
            | Opcode::CatchSwitch
            | Opcode::CatchRet
            | Opcode::CleanupRet => jump(),
            Opcode::Call => {
                let indirect = self
                    .calls
                    .iter()
                    .find(|c| c.instruction as usize == index)
                    .is_some_and(|c| c.callee == Callee::Indirect);
                ControlFlow::new(
                    FlowKind::Call,
                    if indirect {
                        Target::Indirect
                    } else {
                        Target::None
                    },
                )
            }
            Opcode::Invoke | Opcode::CallBr => ControlFlow::new(FlowKind::Call, Target::Table),
            _ => ControlFlow::NEXT,
        }
    }

    /// The blocks a [`Target::Table`] transfer may go to, each given to `f`
    /// (its [`successors`](FunctionBody::successors)).
    pub fn table_targets(&self, index: usize, f: &mut dyn FnMut(u64)) {
        if self.flow(index).target == Target::Table {
            for b in self.successors(index) {
                f(u64::from(b));
            }
        }
    }
}

/// What `opcode` does beyond its values, memory, and control flow: a
/// `fence` orders memory (`BARRIER`), `cmpxchg` and `atomicrmw` are
/// atomic (and order memory as their orderings say: `ATOMIC | BARRIER`).
pub fn attributes(opcode: Opcode) -> Attributes {
    match opcode {
        Opcode::Fence => Attributes::BARRIER,
        Opcode::AtomicCmpXchg | Opcode::AtomicRmw => Attributes::ATOMIC | Attributes::BARRIER,
        _ => Attributes::NONE,
    }
}
