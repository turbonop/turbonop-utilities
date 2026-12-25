//! Demangling: Microsoft C++ names ([`msvc`]), the Itanium C++ ABI's
//! ([`itanium`], whose demangler also takes Rust and Swift names), Rust's
//! v0 and legacy manglings ([`rust`]), and Swift's ([`swift`]); and
//! [`Demangler`], which takes a name mangled any of those ways, from a
//! binary of any format.

#![no_std]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod itanium;
pub mod msvc;
pub mod rust;
pub mod swift;

use alloc::string::String;

/// A demangler for every scheme: Microsoft's (`?f@@YAXXZ`), the Itanium
/// C++ ABI's (`_Z1fv`, with Mach-O's extra `_` too: `__Z1fv`), Rust's (v0
/// and legacy), and Swift's, whichever mangled a name.
#[derive(Default)]
pub struct Demangler {
    msvc: msvc::Demangler,
    itanium: itanium::Demangler,
}

impl Demangler {
    /// A demangler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `name` demangled to `out` (a Microsoft name as
    /// `msvc_flags`, [`msvc::flags`], say); `false` (appending nothing) if
    /// no scheme mangled it.
    pub fn demangle_into(&mut self, name: &str, msvc_flags: u32, out: &mut String) -> bool {
        if name.starts_with('?') {
            return self.msvc.demangle_into(name, msvc_flags, out);
        }
        if let Some((what, function)) = exception_data(name) {
            out.push_str(what);
            out.push_str(" of ");
            if !self.demangle_into(function, msvc_flags, out) {
                out.push_str(function);
            }
            return true;
        }
        if self.itanium.demangle_symbol_into(name, out) {
            return true;
        }
        // (Mach-O's names, and x86 Windows' C names, have a `_` before the
        // name as mangled.)
        match name.strip_prefix('_') {
            Some(rest) if !rest.is_empty() && rest.starts_with(['_', '$']) => {
                self.itanium.demangle_symbol_into(rest, out)
            }
            _ => false,
        }
    }

    /// `name` demangled (see [`Demangler::demangle_into`]), if a scheme
    /// mangled it.
    pub fn demangle(&mut self, name: &str, msvc_flags: u32) -> Option<String> {
        let mut out = String::new();
        self.demangle_into(name, msvc_flags, &mut out)
            .then_some(out)
    }

    /// `name` as its source names it: demangled, or else (a C name) as is,
    /// without `c_prefix`, what its symbol table puts before a C name
    /// (Mach-O's `_`; an image's is its view's `symbol_prefix`).
    pub fn source_name(&mut self, name: &str, msvc_flags: u32, c_prefix: &str) -> String {
        if let Some(d) = self.demangle(name, msvc_flags) {
            return d;
        }
        String::from(name.strip_prefix(c_prefix).unwrap_or(name))
    }
}

/// What Microsoft's compiler names the exception data it makes for a
/// function (`$unwind$?f@@YAXXZ`, or `$chain$0$?f@@YAXXZ`, of one of
/// several): what it is, and the function's name.
fn exception_data(name: &str) -> Option<(&'static str, &str)> {
    let (kind, function) = name.strip_prefix('$')?.split_once('$')?;
    let what = match kind {
        "pdata" => "function table entry",
        "unwind" => "unwind data",
        "chain" => "chained unwind data",
        "cppxdata" => "exception data",
        "stateUnwindMap" => "state unwind map",
        "tryMap" => "try block map",
        "handlerMap" => "handler map",
        "ip2state" => "address to state map",
        _ => return None,
    };
    // (Which of a function's several.)
    let function = match function.split_once('$') {
        Some((n, rest)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => rest,
        _ => function,
    };
    // (A function's name isn't itself such a name.)
    (!function.is_empty() && !function.starts_with('$')).then_some((what, function))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_scheme() {
        let mut d = Demangler::new();
        let f = msvc::flags::NO_PTR64;
        assert_eq!(
            d.demangle("?f@@YAXXZ", f).as_deref(),
            Some("void __cdecl f(void)")
        );
        assert_eq!(d.demangle("_Z1fv", f).as_deref(), Some("f()"));
        // (Mach-O's.)
        assert_eq!(d.demangle("__Z1fv", f).as_deref(), Some("f()"));
        assert!(
            d.demangle("_RNvCs1234_7mycrate3foo", f)
                .is_some_and(|n| n.ends_with("mycrate::foo"))
        );
        assert!(d.demangle("main", f).is_none());
        // (Microsoft's, of the exception data of a function.)
        for (name, told) in [
            ("$unwind$?f@@YAXXZ", "unwind data of void __cdecl f(void)"),
            ("$pdata$main", "function table entry of main"),
            (
                "$chain$2$?f@@YAXXZ",
                "chained unwind data of void __cdecl f(void)",
            ),
            ("$handlerMap$0$main", "handler map of main"),
        ] {
            assert_eq!(d.demangle(name, f).as_deref(), Some(told));
        }
        for name in ["$unwind$", "$unwind$$unwind$f", "$LN5$f", "$unwind$1$", "$"] {
            assert!(d.demangle(name, f).is_none(), "{name}");
        }
        // A C name that is a type's mangling is a name, not the type.
        for c in ["a", "b", "c", "f", "i", "v", "Pc", "St"] {
            assert!(d.demangle(c, f).is_none(), "{c}");
        }
        assert_eq!(d.source_name("c", f, ""), "c");
        // (Blocks', and Swift's, still.)
        assert!(d.demangle("___Z1fv_block_invoke", f).is_some());
        assert_eq!(
            d.demangle("__alloc_token_0__Z1fv", f).as_deref(),
            Some("f() (.alloc_token)")
        );
        assert_eq!(d.source_name("_main", f, "_"), "main");
        assert_eq!(d.source_name("_main", f, ""), "_main");
    }
}
