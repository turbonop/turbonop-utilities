//! The integration tests, as one binary (one link, not one per file):
//! each module was a file of its own.

use turbonop_global_alloc as _;

mod bitcode;
mod bytecode;
mod clr;
mod dwarf;
mod dwarf_tables;
mod hostile_dwarf;
mod hostile_pdb;
mod locate;
mod options;
mod pdb;
mod rust_enums;
mod rust_statics;
mod split_dwarf;
mod units_at_once;
mod values;
mod values_golden;
mod variants;
mod xz;
