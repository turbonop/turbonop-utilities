//! The `ar` personality: GNU `ar`'s and `llvm-ar`'s command lines (and
//! their `ranlib`s'), followed as each tool behaves: being rewritten in a
//! clean room (docs/clean-room/),
//! so turbolib can stand in for either.

mod args;
pub mod libtool;
mod localtime;
mod mri;
mod run;

pub use args::{Flavor, flavor};
pub use run::{Env, run};
