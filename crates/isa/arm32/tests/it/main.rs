//! The integration tests, as one binary (one link, not one per file):
//! each module was a file of its own.

#![allow(clippy::cast_possible_truncation)]

use turbonop_global_alloc as _;

mod access;
mod context;
mod corrections;
mod decode;
mod encode;
mod golden;
mod isa;
mod semantics;
