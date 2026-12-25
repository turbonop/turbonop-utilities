//! Each platform's search, a rule at a time: trees of small images
//! (tools/deps/build.py), put where the rule looks.

use turbonop_global_alloc as _;

#[path = "../../../advice/tests/it/archive.rs"]
mod archive;
mod bytecode;
mod dotnet;
mod elf;
mod macho;
mod order;
mod pe;
mod run_time;
mod tree;
