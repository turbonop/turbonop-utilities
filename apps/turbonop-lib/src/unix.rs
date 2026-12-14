//! The `ar` personalities: GNU `ar`'s and `ranlib`'s, `llvm-ar`'s and
//! `llvm-ranlib`'s command lines, followed as each tool behaves (written in
//! a clean room from docs/clean-room/ar-commands.md and, for LLVM's, from
//! `llvm-ar.cpp`), so that turbonop-lib can stand in for either; and
//! `libtool -static`'s.
//!
//! Without turbonop-lib's own options, every run writes, prints, and returns
//! what the tool it stands in for does.
//!
//! # Provenance
//!
//! The LLVM personalities follow LLVM 24 (llvm-project `c74b358f44c3`):
//! `llvm/tools/llvm-ar/llvm-ar.cpp` (`llvm_ar_main`, `ar_main`,
//! `parseCommandLine`, `ranlib_main`, the operations, `runMRIScript`, and
//! the messages' wording), `llvm/lib/Support/CommandLine.cpp` (response files),
//! and `llvm/lib/Object/Archive.cpp` (reading archives). See the
//! repository's LICENSE-LLVM files.

mod args;
mod fold;
mod gnu;
pub mod libtool;
mod listing;
mod llvm;
mod localtime;
mod mri;
mod read;
mod response_files;
mod run;
mod texts;

pub use args::{Flavor, LlvmTool, flavor, llvm_tool};
pub use run::{Env, run};

/// What turbonop-lib runs as when its own file is named for a tool (a copy or
/// a hard link named `ar`, `ranlib`, `llvm-ar`, `llvm-ranlib`): GNU's tools
/// whatever their `argv[0]`, as GNU's are separate programs (C1); LLVM's
/// by `argv[0]`, as `llvm-ar` is (C2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Executable {
    /// GNU `ar` or `ranlib`.
    Gnu(Flavor),
    /// `llvm-ar`'s program, which `argv[0]` makes one tool or another.
    Llvm,
}

/// What a file name (turbonop-lib's own, without directory) makes turbonop-lib.
pub fn executable(file: &str) -> Option<Executable> {
    let lower = file.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    match stem {
        "ar" => Some(Executable::Gnu(Flavor::GnuAr)),
        "ranlib" => Some(Executable::Gnu(Flavor::GnuRanlib)),
        "llvm-ar" | "llvm-ranlib" => Some(Executable::Llvm),
        _ => None,
    }
}

#[cfg(test)]
#[path = "unix_tests.rs"]
mod tests;
