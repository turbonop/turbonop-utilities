//! LLVM IR's instructions as an instruction set, in turbonop-isa's
//! vocabulary: opcodes ([`IrOpcode`], a [`turbonop_isa::Opcode`]), control
//! flow ([`flow`], a [`ControlFlow`] with basic blocks as the addresses),
//! and [`attributes`]; and IR as text ([`text`]), as llvm-dis writes it.
//!
//! The modules, and their functions' bodies, decoded from bitcode, are
//! turbonop-llvm-module's.
//!
//! What doesn't fit: turbonop-isa's [`Isa`](turbonop_isa::Isa) decodes an
//! instruction from bytes at an address; an IR instruction is a record of
//! a bitstream, read with its block's abbreviations, the function's value
//! numbering, and the module's types, so a body is decoded whole
//! ([`FunctionBody`]), not an instruction at a time. And a terminator has
//! successors, not a next instruction: [`FunctionBody::successors`] says
//! where each goes.
//!
//! # Evidence
//!
//! `tests/vocabulary.rs` (CI) checks every instruction of
//! testdata/llvm-bitcode's fixtures: its opcode's number dense and one per
//! opcode, and its control flow what its opcode is, to blocks its body
//! has. That the opcodes and blocks are LLVM's is turbonop-llvm-module's
//! to show (against llvm-dis).
//!
//! `tests/text.rs` (CI) checks that the text of each of testdata/llvm-bitcode's
//! modules is llvm-dis's (LLVM 24), every line of it, but for what
//! [`text`] says it leaves out; and that damaged ones' ends.
//!
//! By hand (`llvm_test_inputs` there, 2026-12-24): the same of LLVM's own
//! test inputs, all of `llvm/test`'s Assembler, Bitcode, DebugInfo, Feature,
//! Linker, LTO, ThinLTO, and Verifier directories, and some of Transforms'
//! and CodeGen's, 8,866 modules, after LLVM's upgrade of old ones
//! (llvm-dis's text, assembled again). All are alike but one, where LLVM
//! renames a block called `phi.constexpr`, a name its reader keeps for
//! itself. The text of old bitcode as it is, not upgraded, isn't checked:
//! llvm-dis can't write it. And the summaries LLVM makes of its ThinLTO, LTO,
//! and Bitcode tests' inputs, and of those of the passes that use them
//! (`opt -module-summary`): 869 modules' are alike, and 75 have memory
//! profiles, which aren't written. Relative frequencies of calls (`relbf`)
//! are in none of them.
//!
//! # Provenance
//!
//! The text is written as `AsmWriter.cpp` and `Attributes.cpp` write it,
//! metadata is numbered as `AsmWriter.cpp`'s `SlotTracker` numbers it, and
//! the names of what debug information, attributes, and calling conventions
//! number are LLVM's headers' (`src/text/names.rs`, which
//! tools/llvm-bitcode/names.py makes). All as of LLVM 24 (llvm-project
//! `c74b358f44c3`) (Apache License 2.0 with LLVM Exceptions: see
//! LICENSE-LLVM).

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod text;

use turbonop_isa::{Attributes, ControlFlow, FlowKind, Target};
use turbonop_llvm_module::{Callee, FunctionBody, Opcode};

/// An IR instruction's opcode as turbonop-isa's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IrOpcode(pub Opcode);

impl turbonop_isa::Opcode for IrOpcode {
    const COUNT: u32 = Opcode::COUNT;

    #[inline]
    fn index(self) -> u32 {
        self.0.index()
    }

    #[inline]
    fn mnemonic(self) -> &'static str {
        self.0.name()
    }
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
pub fn flow(body: &FunctionBody<'_>, index: usize) -> ControlFlow {
    let Some(i) = body.instructions.get(index) else {
        return ControlFlow::NEXT;
    };
    let successors = body.successors(index).count();
    let jump = || match (successors, body.successors(index).next()) {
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
            let indirect = body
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
pub fn table_targets(body: &FunctionBody<'_>, index: usize, f: &mut dyn FnMut(u64)) {
    if flow(body, index).target == Target::Table {
        for b in body.successors(index) {
            f(u64::from(b));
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
