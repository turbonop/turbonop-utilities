//! Control flow, independent of the instruction set: a function's basic
//! blocks and the edges between them (its control-flow graph), from its
//! instructions as a sweep gives them ([`turbonop_isa_code::sweep`]: each
//! one's length, how control leaves it, and where to).
//!
//! Analyses that care how control moves (disassembly listings by block,
//! graphs, fingerprints) start here, not at a decoder: an architecture
//! with a decoder works with all of them.

#![no_std]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

use alloc::vec::Vec;

use turbonop_isa_code::{Flow, InstructionFlow};

/// How control goes from one block to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Edge {
    /// The block falls into the next.
    Next,
    /// A conditional branch's target.
    Taken,
    /// A conditional branch's way on.
    NotTaken,
    /// An unconditional jump's target.
    Jump,
}

/// A basic block: the instructions from `first`, `count` of them, and
/// where control goes from its last (by the blocks' indexes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// Its first instruction's index.
    pub first: usize,
    /// How many instructions it has.
    pub count: usize,
    /// The blocks control goes to from it, and how.
    pub successors: Vec<(usize, Edge)>,
}

/// A function's basic blocks, from its instructions (in address order,
/// from its entry): a block starts at the entry, at each branch's target
/// within the instructions, and after each branch, jump, return, or trap.
/// Branches to elsewhere (tail calls) and indirect jumps have no edge.
/// (Code that runs past the last address there is, as a damaged image's may,
/// has blocks up to there.)
pub fn blocks(instructions: &[InstructionFlow]) -> Vec<Block> {
    blocks_with(instructions, &[], &[])
}

/// [`blocks`], of a function that says more than its instructions do: where
/// its exception handlers start (`handlers`: blocks no branch goes to), and
/// where each branch through a table (its address) goes if its condition
/// holds (`tables`, by that address): a .NET method's.
pub fn blocks_with(
    instructions: &[InstructionFlow],
    handlers: &[u64],
    tables: &[(u64, Vec<u64>)],
) -> Vec<Block> {
    let ordered = instructions
        .windows(2)
        .position(|w| w[1].address <= w[0].address)
        .map_or(instructions.len(), |i| i + 1);
    let instructions = &instructions[..ordered];
    let Some(first) = instructions.first() else {
        return Vec::new();
    };
    let starts_instruction = |t: &u64| instructions.binary_search_by_key(t, |i| i.address).is_ok();
    let mut starts: Vec<u64> = instructions
        .iter()
        .filter(|i| matches!(i.flow, Flow::Jump | Flow::Branch))
        .filter_map(|i| i.target)
        .chain(handlers.iter().copied())
        .chain(tables.iter().flat_map(|t| t.1.iter().copied()))
        .filter(starts_instruction)
        .collect();
    starts.push(first.address);
    for w in instructions.windows(2) {
        if w[0].flow.ends_block() {
            starts.push(w[1].address);
        }
    }
    starts.sort_unstable();
    starts.dedup();
    let index_of = |a: u64| {
        instructions
            .binary_search_by_key(&a, |i| i.address)
            .unwrap_or(instructions.len())
    };
    let mut out: Vec<Block> = Vec::with_capacity(starts.len());
    for (k, &s) in starts.iter().enumerate() {
        let first = index_of(s);
        let next = starts
            .get(k + 1)
            .map_or(instructions.len(), |&n| index_of(n));
        out.push(Block {
            first,
            count: next - first,
            successors: Vec::new(),
        });
    }
    let block_of = |a: u64| starts.binary_search(&a).ok();
    for k in 0..out.len() {
        let last = &instructions[out[k].first + out[k].count - 1];
        let on = (k + 1 < out.len()).then_some(k + 1);
        let to = last.target.and_then(block_of);
        let table = tables.binary_search_by_key(&last.address, |t| t.0);
        let mut cases: Vec<usize> = table
            .map_or(&[][..], |t| &tables[t].1)
            .iter()
            .filter_map(|&a| block_of(a))
            .collect();
        cases.sort_unstable();
        cases.dedup();
        out[k].successors = match last.flow {
            Flow::Next | Flow::Call => on.map(|n| (n, Edge::Next)).into_iter().collect(),
            Flow::Jump => to.map(|t| (t, Edge::Jump)).into_iter().collect(),
            Flow::Branch => to
                .into_iter()
                .chain(cases)
                .map(|t| (t, Edge::Taken))
                .chain(on.map(|n| (n, Edge::NotTaken)))
                .collect(),
            Flow::Return | Flow::Stop => Vec::new(),
        };
    }
    out
}

/// The addresses branched to within `instructions` (a function's): where
/// labels go.
pub fn branch_targets(instructions: &[InstructionFlow]) -> Vec<u64> {
    let mut t: Vec<u64> = instructions
        .iter()
        .filter(|i| matches!(i.flow, Flow::Jump | Flow::Branch))
        .filter_map(|i| i.target)
        .filter(|t| instructions.binary_search_by_key(t, |i| i.address).is_ok())
        .collect();
    t.sort_unstable();
    t.dedup();
    t
}

#[cfg(test)]
mod tests;
