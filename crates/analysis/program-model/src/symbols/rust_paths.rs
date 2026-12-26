//! Rust's functions' whole names, where its debug information doesn't have
//! them.
//!
//! With line tables only (`debug = "line-tables-only"`), rustc describes a
//! function in DWARF by the last part of its name: `drop_glue<shop::Order>`,
//! `new`, of no module, type, or crate. Its symbol has its whole name:
//! `core::ptr::drop_glue::<shop::Order>`, `<shop::Order>::new`.

use turbonop_debuginfo::{DebugInfo, Symbol, SymbolKind};
use turbonop_hash::Map as HashMap;
use turbonop_image::{AnyImage, ImageView, SymbolKind as ImageKind, SymbolSource};

use crate::names::Namer;

/// The whole names (demangled) of the functions at each address where
/// `shown` has one without its path: by the symbol table (a stripped image's
/// debug file's), or a WebAssembly module's names.
pub(super) fn of(
    image: &AnyImage<'_>,
    debug: &DebugInfo<'_>,
    namer: &Namer<'_, '_>,
    shown: &[Symbol],
) -> HashMap<u64, Vec<String>> {
    let mut wanted: HashMap<u64, Vec<String>> = shown
        .iter()
        .filter(|s| pathless(namer, s))
        .map(|s| (function(s), Vec::new()))
        .collect();
    let Some(dwarf) = debug.dwarf().filter(|_| !wanted.is_empty()) else {
        return HashMap::default();
    };
    let mut fill = |image: &AnyImage<'_>| {
        let mut any = false;
        let mut demangler = turbonop_demangle::Demangler::new();
        for s in image.symbols() {
            if s.kind == ImageKind::Function
                && matches!(s.source, SymbolSource::SymbolTable | SymbolSource::Names)
                && let Some(names) = wanted.get_mut(&s.address)
                && let Ok(name) = std::str::from_utf8(s.name)
                && turbonop_demangle::rust::is_rust(name)
                && let Some(name) = demangler.demangle(name, 0)
            {
                any = true;
                // (`f (.llvm.123)`: one that link-time optimization renamed.)
                let name = match name.split_once(" (.") {
                    Some((name, _)) => name.to_string(),
                    None => name,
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
    namer: &Namer<'_, '_>,
    s: &Symbol,
) -> Option<String> {
    // (A quick answer, for the usual program: it has none.)
    if paths.is_empty() || !pathless(namer, s) {
        return None;
    }
    let names = paths.get(&function(s))?;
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

/// Whether `s` is a function of rustc's whose name has no path.
fn pathless(namer: &Namer<'_, '_>, s: &Symbol) -> bool {
    matches!(s.kind, SymbolKind::Function | SymbolKind::SeparatedBlock)
        && !without_arguments(&s.name).contains("::")
        && namer.is_rust(s.compiland)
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
        assert_eq!(without_arguments("drop_glue<a::T>"), "drop_glue");
        assert_eq!(without_arguments("new"), "new");
        assert_eq!(without_arguments("<impl a::T>"), "<impl a::T>");
    }
}
