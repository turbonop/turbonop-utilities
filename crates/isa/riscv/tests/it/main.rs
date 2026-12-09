//! The integration tests, as one binary (one link, not one per file).

use turbonop_global_alloc as _;

mod encode;
mod golden;
mod hermetic;
mod isa;
