//! The integration tests, as one binary.

use turbonop_global_alloc as _;

mod eh_corpus;
mod eh_encode;
mod eh_rebuild;
mod eh_round_trip;
mod extras;
mod image_file;
mod model;
mod unwind_encode;
mod unwind_round_trip;
