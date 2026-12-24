//! The integration tests, as one binary (one link, not one per file):
//! each module was a file of its own.

use turbonop_global_alloc as _;

mod cache;
mod crates;
mod debug_map_paths;
mod every_byte;
mod loads;
mod locate;
mod split_dwarf;
