//! Advice on an image's size: what wastes space in it (findings), what
//! would make it smaller (recommendations: compilers' and linkers' options,
//! Cargo's profiles, exports, inlining, strings), and whether it keeps to
//! limits (budgets).

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod budget;
pub mod cargo_profile;
pub mod exports;
pub mod findings;
pub mod inlining;
mod instantiations;
pub mod recommend;
pub mod strings;
