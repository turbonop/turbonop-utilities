//! Mach-O: `turbonop-lib verify` for Darwin archives of Mach-O objects
//! ([`library`]), and `turbonop-lib compare-images` for two Mach-O images
//! ([`image`]).

mod debug;
pub mod image;
pub mod library;
mod pruned;
