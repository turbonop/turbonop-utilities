//! Rust programs'.

use super::*;

/// Whether `symbols` are a Rust program's: what only Rust's runtime has
/// among them (`core::panicking`, `rust_begin_unwind`,
/// `rust_eh_personality`, `__rust_alloc`, `std::rt::lang_start`). (Not
/// merely `std::`, which is C++'s too.)
pub fn is_rust(symbols: &[turbonop_program_model::symbols::Symbol]) -> bool {
    symbols.iter().any(|s| {
        let n = s.name.as_str();
        n.starts_with("core::panicking::")
            || n.starts_with("std::rt::lang_start")
            || n.starts_with("rust_begin_unwind")
            || n.starts_with("rust_eh_personality")
            || n.starts_with("__rust_")
    })
}

/// The recommendations a Rust program's panics and formatting make (if
/// `symbols` are of one: some in `core`, `std`, or `alloc`):
///
/// - `panic-abort`: `-C panic=abort`, which needs no unwinding: the
///   functions' cleanups' tables ([`turbonop_references::exceptions`]), and the
///   `panic_unwind` crate (at least: not the landing pads' code). Of a
///   program that aborts already (`panic_abort` is linked), `build-std`:
///   the cleanups left are the standard library's, which is compiled to
///   unwind unless it is built with the program.
/// - `fmt-debug`: `-Zfmt-debug=none` (nightly), which makes `Debug`
///   output nothing: the `<T as core::fmt::Debug>::fmt` implementations.
///
/// `debug_impls`: the addresses of `Debug` implementations named so by
/// other symbols than the functions' own ([`debug_impls`]: a PDB's
/// publics, as CodeView names a trait method by its impl block's number,
/// `m::impl$12::fmt`, which says nothing of the trait).
pub fn rust(
    symbols: &[turbonop_program_model::symbols::Symbol],
    eh: &turbonop_references::exceptions::Exceptions,
    debug_impls: &turbonop_hash::Set<u64>,
) -> Vec<Recommendation> {
    use turbonop_program_model::symbols::SymbolKind;
    use turbonop_size::sources::crate_of;
    let functions: Vec<&turbonop_program_model::symbols::Symbol> = symbols
        .iter()
        .filter(|s| {
            matches!(
                s.kind,
                SymbolKind::Function | SymbolKind::PrimaryBlock | SymbolKind::SeparatedBlock
            )
        })
        .collect();
    let crate_is = |s: &turbonop_program_model::symbols::Symbol, c: &str| {
        crate_of(&s.name).as_deref() == Some(c)
    };
    if !is_rust(symbols) {
        return Vec::new();
    }
    let mut out = Vec::new();
    // Unwinding: the cleanups' tables, and panic_unwind.
    let cleanups: Vec<&turbonop_references::exceptions::FunctionEh> =
        eh.functions.iter().filter(|f| f.handlers > 0).collect();
    let unwinder: u64 = functions
        .iter()
        .filter(|s| crate_is(s, "panic_unwind"))
        .map(|s| s.size.vm)
        .sum();
    let saving = cleanups.iter().map(|f| f.handlers).sum::<u64>() + unwinder;
    let aborts = unwinder == 0 && functions.iter().any(|s| crate_is(s, "panic_abort"));
    if saving >= MIN_SAVING && !cleanups.is_empty() && aborts {
        out.push(Recommendation {
            kind: "build-std",
            advice: format!(
                "build the standard library with the program (-Z build-std=std,panic_abort, nightly): it aborts on a panic, but {} cleanups for unwinding (landing pads, and their tables), as the library that comes with Rust has them",
                count(cleanups.len(), "a function carries", "functions carry"),
            ),
            saving,
            examples: Vec::new(),
        });
    } else if saving >= MIN_SAVING && !cleanups.is_empty() {
        out.push(Recommendation {
            kind: "panic-abort",
            advice: format!(
                "build with -C panic=abort (Cargo: panic = \"abort\" in the profile), if nothing catches a panic: {} cleanups for unwinding (landing pads, and their tables), which aborting doesn't need{}",
                count(cleanups.len(), "a function carries", "functions carry"),
                if unwinder > 0 { ", nor the panic_unwind crate" } else { "" }
            ),
            saving,
            examples: Vec::new(),
        });
    }
    // Debug formatting.
    let debug: Vec<&&turbonop_program_model::symbols::Symbol> = functions
        .iter()
        .filter(|s| s.name.contains(" as core::fmt::Debug>::fmt") || debug_impls.contains(&s.addr))
        .collect();
    let saving: u64 = debug.iter().map(|s| s.size.vm).sum();
    if saving >= MIN_SAVING {
        let mut ex: Vec<(String, u64)> =
            debug.iter().map(|s| (s.name.clone(), s.size.vm)).collect();
        ex.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out.push(Recommendation {
            kind: "fmt-debug",
            advice: format!(
                "build with -Zfmt-debug=none (nightly; or shallow, which keeps types' names), if its Debug output isn't needed: {}",
                count(debug.len(), "a Debug implementation", "Debug implementations")
            ),
            saving,
            examples: ex,
        });
    }
    out
}

/// The addresses of a Rust program's `Debug` implementations by its PDB's
/// public symbols (`<T as core::fmt::Debug>::fmt`, mangled: in Rust's
/// legacy scheme or v0), for [`rust`]: CodeView's own names for them
/// (`m::impl$12::fmt`) don't say which trait's they are.
pub fn debug_impls(debug: &turbonop_debuginfo::DebugInfo<'_>) -> turbonop_hash::Set<u64> {
    // (The mangled names first, by the trait's name in them: legacy
    // `core..fmt..Debug`; v0 `5Debug`, the identifier where it first
    // appears, its path a back-reference when the type named `core::fmt`
    // before it. Demangling then says whose it is.)
    let found = debug.publics_matching(maybe_debug_impl);
    let mut demangler = turbonop_demangle::Demangler::new();
    found
        .into_iter()
        .filter(|(_, raw)| is_debug_impl(&mut demangler, raw))
        .map(|(addr, _)| addr)
        .collect()
}

/// Whether a mangled Rust name may be a `Debug` implementation's (a test
/// of its bytes, before demangling).
pub(super) fn maybe_debug_impl(name: &[u8]) -> bool {
    let has = |pat: &[u8]| name.windows(pat.len()).any(|w| w == pat);
    has(b"fmt..Debug") || has(b"5Debug")
}

/// Whether a mangled Rust name is a `Debug` implementation's `fmt`.
pub(super) fn is_debug_impl(demangler: &mut turbonop_demangle::Demangler, name: &[u8]) -> bool {
    maybe_debug_impl(name)
        && demangler
            .demangle(&String::from_utf8_lossy(name), 0)
            .is_some_and(|d| d.ends_with(" as core::fmt::Debug>::fmt"))
}
