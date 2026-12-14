//! The integration tests, as one binary.

use turbonop_global_alloc as _;

// The corpus example's checks, run on the committed fixtures.
#[allow(dead_code)]
#[path = "../../examples/corpus/check.rs"]
mod check;

#[allow(dead_code)]
#[path = "../../examples/rebuild/check.rs"]
mod rebuild_check;

mod c13;
mod objects;
mod rebuild;
mod remap;
mod type_refs;
mod write;
