//! Listings of functions' code, of each instruction set, with the names of
//! what it refers to; the addresses it refers to; and two listings compared
//! line by line.

// (A function's instructions and lines are numbered in 32 bits.)
#![allow(clippy::cast_possible_truncation)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod disasm;
pub mod linediff;
pub mod wasm;
