//! Relocation types (`R_<machine>_*`), by machine: what a relocation's
//! type means depends on the file's machine.
//!
//! Each machine's types keep their psABI names whole (`R_X86_64_64` has
//! nothing left without its prefix).

mod types;

pub use types::*;
