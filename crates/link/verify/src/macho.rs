//! Mach-O: `turbolib verify` for Darwin archives of Mach-O objects
//! ([`library`]), and `turbolib compare-images` for two Mach-O images
//! ([`image`]).

mod debug;
pub mod image;
pub mod library;
mod pruned;
