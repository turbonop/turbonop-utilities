//! The integration tests, as one binary (one link, not one per file):
//! each module was a file of its own.

use turbonop_global_alloc as _;

mod support;

mod any;
mod apple_compact;
mod arm_ehabi;
mod arm_ehabi_readobj;
mod dwarf_cfi;
mod unwind_encoding;
mod windows_arm32;
mod windows_arm64;
mod windows_x64;
mod windows_x86;
