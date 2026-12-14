//! The integration tests, as one binary (one link, not one per file):
//! each module was a file of its own.

use turbonop_global_alloc as _;

mod debugmap;
mod dylibs;
mod fixups;
mod image_file;
mod objc;
mod unwind_info;
