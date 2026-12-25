//! Size attribution: which sections, groups, libraries, and compilands
//! account for each byte of an executable.
//!
//! What a program is made of is [`turbonop_program_model`]'s to say; this
//! crate answers questions of size with it: reports by data source, as
//! Bloaty's ([`sources`], [`rollup`]), for images, objects, and libraries;
//! and what SizeBench reports of an image ([`describe`], [`report`]).

// Sizes and indices are counted in 32 bits where the formats do so.
#![allow(clippy::cast_possible_truncation)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod crates;
pub mod custom;
pub mod describe;
pub mod dwarf_units;
pub mod elf;
pub mod rust_builds;
pub mod rust_names;

pub mod attached;
mod bitcode_member;
mod builder;
mod bytecode;
mod charging;
pub mod libraries;
pub mod macho;
mod naming;
pub mod objects;
#[cfg(test)]
mod oracle;
mod pe;
pub mod rangemap;
pub mod relocations;
mod remainder;
pub mod report;
pub mod rollup;
pub mod sourcemap;
pub mod sources;
pub mod strip;
mod stripped;
pub mod terms;
#[cfg(test)]
#[path = "../../program-model/src/testimage.rs"]
mod testimage;
pub mod unixmap;
pub mod wasm;
