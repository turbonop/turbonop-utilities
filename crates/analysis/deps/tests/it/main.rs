//! Each platform's search, a rule at a time: trees of small images
//! (tools/deps/build.py), put where the rule looks.

use turbonop_global_alloc as _;

mod elf;
mod macho;
mod pe;
mod tree;
