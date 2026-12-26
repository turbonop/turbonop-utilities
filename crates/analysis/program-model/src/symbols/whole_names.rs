//! Functions' whole names, where their debug information doesn't have them,
//! by their symbols.
//!
//! With line tables only (`debug = "line-tables-only"`), rustc describes a
//! function in DWARF by the last part of its name: `drop_glue<shop::Order>`,
//! `new`, of no module, type, or crate. Its symbol has its whole name:
//! `core::ptr::drop_glue::<shop::Order>`, `<shop::Order>::new`.
//!
//! Clang's line tables (`-gline-tables-only`) are the same of C++'s
//! functions, and without their parameters: `grow`, for
//! `a::Table<int>::grow(unsigned long)`. And a lambda's class has no name in
//! any DWARF, nor a scope: `(anonymous class)::operator()`, for
//! `a::f(int)::$_0::operator()(bool) const`.

use turbonop_debuginfo::{DebugInfo, Symbol, SymbolKind, TypeRef};
use turbonop_hash::{Map as HashMap, Set as HashSet};
use turbonop_image::{AnyImage, ImageView, SymbolKind as ImageKind, SymbolSource};

use crate::names::Namer;
use crate::templates::{less_than_operator, strip_parameters, without_return_type};

/// The whole names (demangled, without the return type a C++ template's
/// begins with) of the functions at each address where `shown` has one
/// without its path: by the symbol table (a stripped image's
/// debug file's), or a WebAssembly module's names.
pub(super) fn of(
    image: &AnyImage<'_>,
    debug: &DebugInfo<'_>,
    shown: &[Symbol],
) -> HashMap<u64, Vec<String>> {
    let mut wanted: HashMap<u64, Vec<String>> = shown
        .iter()
        .filter(|s| pathless(s))
        .map(|s| (function(s), Vec::new()))
        .collect();
    let Some(dwarf) = debug.dwarf().filter(|_| !wanted.is_empty()) else {
        return HashMap::default();
    };
    // (One the compiler made, `_GLOBAL__sub_I_a.cpp`, has its symbol's name.)
    let unnamed: HashSet<u64> = shown
        .iter()
        .filter(|s| pathless(s) && s.name == UNNAMED)
        .map(function)
        .collect();
    let mut fill = |image: &AnyImage<'_>| {
        let mut any = false;
        let c_prefix = image.symbol_prefix();
        let mut demangler = turbonop_demangle::Demangler::new();
        for s in image.symbols() {
            if s.kind == ImageKind::Function
                && matches!(s.source, SymbolSource::SymbolTable | SymbolSource::Names)
                && let Some(names) = wanted.get_mut(&s.address)
                && let Ok(name) = std::str::from_utf8(s.name)
                && let mangled = name.strip_prefix(c_prefix).unwrap_or(name)
                && let rust = turbonop_demangle::rust::is_rust(name)
                && (rust || mangled.starts_with("_Z") || unnamed.contains(&s.address))
                && let Some(name) = demangler
                    .demangle(if rust { name } else { mangled }, 0)
                    .or_else(|| Some(format!("{mangled}()")))
            {
                any = true;
                // (`f (.llvm.123)`: one that link-time optimization renamed.)
                let name = match name.split_once(" (.") {
                    Some((name, _)) => name.to_string(),
                    None => name,
                };
                let name = if rust {
                    name
                } else {
                    without_return(&name).to_string()
                };
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        any
    };
    if !fill(image)
        && let Ok(file) = AnyImage::parse(dwarf.file_data())
    {
        fill(&file);
    }
    wanted.retain(|_, names| !names.is_empty());
    wanted
}

/// The whole name of the function `s`, if it is named without its path and
/// `paths` (see [`of`]) has just one that ends so.
pub(super) fn whole(
    paths: &HashMap<u64, Vec<String>>,
    namer: &mut Namer<'_, '_>,
    s: &Symbol,
) -> Option<String> {
    // (A quick answer, for the usual program: it has none.)
    if paths.is_empty() || !pathless(s) {
        return None;
    }
    let names = paths.get(&function(s))?;
    if !namer.is_rust(s.compiland) {
        let last = last_of_cpp(&s.name);
        let unnamed = last == UNNAMED;
        let mut same = names.iter().filter(|n| unnamed || last_of_cpp(n) == last);
        // (Of several the linker folded together, which one isn't known.)
        let (Some(one), None) = (same.next(), same.next()) else {
            return None;
        };
        // (A global function that is described in full is.)
        let described = !unnamed
            && !unnamed_scope(&s.name)
            && !scoped(one)
            && (namer.signature_suffix(TypeRef(s.type_index)) != "()" || one.ends_with("()"));
        return (!described).then(|| one.clone());
    }
    let last = without_arguments(&s.name);
    let same: Vec<&String> = names.iter().filter(|n| last_part(n) == last).collect();
    if let [one] = same[..] {
        return Some(one.clone());
    }
    // Of several the linker folded together, the one of its arguments; or,
    // that one's symbol being gone, theirs with its arguments, if they are
    // all in one place.
    let end = format!("{last}::{}", s.name.get(last.len()..)?);
    let mut exact = same.iter().filter(|n| n.ends_with(&end));
    if let (Some(one), None) = (exact.next(), exact.next()) {
        return Some((*one).clone());
    }
    let start = |n: &str| Some(n.get(..n.find(last)?)?.to_string());
    let path = start(same.first()?)?;
    let one_place = end.contains('<')
        && !path.contains('<')
        && same.iter().all(|n| start(n).as_ref() == Some(&path));
    one_place.then(|| format!("{path}{end}"))
}

/// Where the function `s` is, or is a piece of, starts.
fn function(s: &Symbol) -> u64 {
    match s.kind {
        SymbolKind::SeparatedBlock => s.parent.unwrap_or(s.addr),
        _ => s.addr,
    }
}

/// What a function with no name in its DWARF is called.
const UNNAMED: &str = "(anonymous)";

/// Whether `s` is a function whose name has no path, or one through a class
/// with no name.
fn pathless(s: &Symbol) -> bool {
    matches!(s.kind, SymbolKind::Function | SymbolKind::SeparatedBlock)
        && (!without_arguments(&s.name).contains("::") || unnamed_scope(&s.name))
}

/// Whether `name` is of a class with no name: a lambda's.
fn unnamed_scope(name: &str) -> bool {
    name.contains("(anonymous class)::") || name.contains("(anonymous struct)::")
}

/// A demangled C++ function's name, without its return type.
fn without_return(name: &str) -> &str {
    if name.contains(" thunk to ") {
        return name;
    }
    let start = strip_parameters(name)
        .len()
        .saturating_sub(without_return_type(name).len());
    name.get(start..).unwrap_or(name)
}

/// Whether a C++ function's name (without its return type) is in a namespace
/// or a class.
fn scoped(name: &str) -> bool {
    let path = strip_parameters(name);
    last_part(path).len() < path.len()
}

/// The last part of a C++ function's name (without its return type), less
/// its template arguments and ABI tags: `a::Table<int>::grow(int)`'s `grow`.
fn last_of_cpp(name: &str) -> &str {
    let last = last_part(strip_parameters(name));
    let last = last.split("[abi:").next().unwrap_or(last);
    let Some(operator) = last.strip_prefix("operator") else {
        return without_arguments(last);
    };
    // (An operator's own brackets are of its name.)
    let end = match operator.chars().next() {
        Some('<') => less_than_operator(operator).len(),
        Some(c) if !(c == ' ' || c == '_' || c.is_alphanumeric()) => {
            operator.find(['<', ' ']).unwrap_or(operator.len())
        }
        _ => return without_arguments(last),
    };
    &last[.."operator".len() + end]
}

/// `name` without its generic arguments: `drop_glue<a::T>`'s `drop_glue`.
fn without_arguments(name: &str) -> &str {
    let end = name.find('<').filter(|&i| i > 0).unwrap_or(name.len());
    &name[..end]
}

/// The last part of a demangled name's path that names something (its
/// generic arguments don't, nor that it is a shim):
/// `core::ptr::drop_glue::<a::T>`'s `drop_glue`, `<a::T as b::U>::f`'s `f`.
fn last_part(name: &str) -> &str {
    let mut depth = 0usize;
    let mut previous = ' ';
    let mut last = "";
    let mut start = 0;
    let names = |part: &str| !(part.starts_with('<') || part.starts_with("{shim:"));
    for (i, c) in name.char_indices() {
        match c {
            '<' | '(' | '[' | '{' => depth += 1,
            '>' if previous == '-' => {}
            '>' | ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ':' if depth == 0 && previous == ':' => {
                let part = &name[start..i - 1];
                if names(part) {
                    last = part;
                }
                start = i + 1;
            }
            _ => {}
        }
        previous = c;
    }
    let part = &name[start..];
    if names(part) { part } else { last }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_parts() {
        for (name, last) in [
            ("core::ptr::drop_glue::<a::T>", "drop_glue"),
            ("<a::T as b::U<c::V>>::f", "f"),
            ("<a::T>::new", "new"),
            ("a::f::{closure#0}", "{closure#0}"),
            (
                "a::f::<fn(b::T) -> c::U>::{closure#1}::<d::V>",
                "{closure#1}",
            ),
            (
                "<a::F as core::ops::FnOnce<(u32,)>>::call_once::{shim:vtable#0}",
                "call_once",
            ),
            ("main", "main"),
            ("", ""),
        ] {
            assert_eq!(last_part(name), last, "{name}");
        }
        for (name, last) in [
            ("a::Table<int>::grow(unsigned long)", "grow"),
            ("grow<a::T>(a::T)", "grow"),
            ("a::f(int)::$_0::operator()(bool) const", "operator()"),
            (
                "a::f(int)::{lambda(bool)#1}::operator()(bool) const",
                "operator()",
            ),
            ("operator()", "operator()"),
            ("a::C::g[abi:cxx11]()", "g"),
            ("a::C::~C()", "~C"),
            ("a::C::operator<(a::C const&) const", "operator<"),
            ("a::operator<< <a::T>(a::T)", "operator<<"),
            ("a::C::operator-><a::T>() const", "operator->"),
            ("a::C::operator bool() const", "operator bool"),
            ("a::C::operator new(unsigned long)", "operator new"),
            ("", ""),
        ] {
            assert_eq!(last_of_cpp(name), last, "{name}");
        }
        for (name, whole) in [
            ("void f<a::T>(a::T)", "f<a::T>(a::T)"),
            ("a::T a::f<int>(int) const", "a::f<int>(int) const"),
            ("a::f(int)", "a::f(int)"),
            (
                "non-virtual thunk to a::C::f()",
                "non-virtual thunk to a::C::f()",
            ),
        ] {
            assert_eq!(without_return(name), whole);
        }
        assert!(scoped("a::f(int)") && !scoped("f<a::T>(a::T)"));
        assert_eq!(without_arguments("drop_glue<a::T>"), "drop_glue");
        assert_eq!(without_arguments("new"), "new");
        assert_eq!(without_arguments("<impl a::T>"), "<impl a::T>");
    }
}
