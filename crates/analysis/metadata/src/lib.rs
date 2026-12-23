//! What a file is, and what it holds besides its code, of any format:
//!
//! - [`describe`]: its format and architecture, in a phrase;
//! - [`details`]: what it says of itself, a line each;
//! - [`Facts`]: what a program needs to know before it asks more of it;
//! - [`resources`]: its resources, notes, and custom sections, decoded.

mod facts;
mod identify;
pub mod resources;
mod summary;

pub use facts::{Debug, DebugKind, Facts, Format, Kind};
pub use identify::describe;
pub use summary::details;

#[cfg(test)]
use turbonop_global_alloc as _;
