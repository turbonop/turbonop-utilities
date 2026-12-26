// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Rust symbol demangling: the v0 mangling (`_RNvCs1234_5crate4name`, RFC
//! 2603) and the legacy one (`_ZN5crate4name17h0123456789abcdefE`, Itanium
//! in shape).
//!
//! v0 output is exactly what LLVM's `llvm::rustDemangle` (and so
//! `llvm-cxxfilt`) gives, which the tests check against; the grammar and
//! printing rules follow LLVM's `RustDemangle.cpp` (part of the LLVM
//! Project, under the Apache License v2.0 with LLVM Exceptions; see
//! the crate's `LICENSE-LLVM`). Legacy output follows `rustc-demangle`'s
//! alternate form: the path, escapes decoded, without the hash.
//!
//! [`debugger`] reads the names rustc gives types in PDBs, which are
//! spelled for debuggers of C++.
//!
//! Both are bounded: nesting is limited, and so is the output (a backref
//! can repeat what it refers to, so a short name can ask for a lot); and
//! the thread's stack holds a bounded number of levels (see
//! `Printer::drive`).

pub mod debugger;
mod legacy;
mod v0;

use alloc::string::String;

/// The deepest nesting of paths, types, and constants.
const MAX_DEPTH: u32 = 500;
/// How many levels of nesting the v0 printer recurses through on the
/// thread's stack (a constant bound on what that takes). Deeper levels:
/// see `Printer::drive`.
const NATIVE_DEPTH: u32 = if cfg!(debug_assertions) { 128 } else { 256 };

/// The most output one name may produce.
const MAX_OUTPUT: usize = 1 << 20;

/// Whether `name` is a Rust symbol: v0 (`_R`, or `R`/`__R`), or legacy
/// (`_ZN...E` whose last element is the `h` + 16 hex digit hash rustc
/// always adds).
pub fn is_rust(name: &str) -> bool {
    v0::input(name).is_some() || legacy::elements(name).is_some()
}

/// Appends the demangled form of a Rust symbol to `out`; returns `false`
/// (appending nothing) if `name` isn't one.
pub fn demangle_into(name: &str, out: &mut String) -> bool {
    demangle_with_native_depth(name, out, NATIVE_DEPTH)
}

/// [`demangle_into`], recursing at most `levels` levels on the thread's
/// stack (for testing the handling of deeper names: the output is the
/// same, whatever the levels).
#[doc(hidden)]
pub fn demangle_with_native_depth(name: &str, out: &mut String, levels: u32) -> bool {
    let start = out.len();
    let ok = if let Some(input) = v0::input(name) {
        v0::demangle(input, out, levels.clamp(1, MAX_DEPTH))
    } else if let Some((elements, suffix)) = legacy::elements(name) {
        legacy::demangle(elements, suffix, out)
    } else {
        false
    };
    if !ok || out.len() - start > MAX_OUTPUT {
        out.truncate(start);
        return false;
    }
    true
}
