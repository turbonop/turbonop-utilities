//! What a program's functions and data refer to: the graph of its
//! references, of any format ([`xref`]), and what is found from it:
//! functions with the same code ([`fingerprint`]), exception handling's
//! cost, what runs at startup, and what can panic.

// (A program's functions and data are numbered in 32 bits: each has a
// symbol, or bytes, of its own in a file.)
#![allow(clippy::cast_possible_truncation)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod compiled;
pub mod exceptions;
pub mod fingerprint;
mod initializer_lists;
pub mod panics;
pub mod startup;
pub mod wasm_fingerprint;
pub mod xref;
