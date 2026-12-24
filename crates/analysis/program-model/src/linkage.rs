//! What the linker calls a PE image's functions and data (`?add@@YAHHH@Z`):
//! a PDB's public symbols, a linker's map's, or an image's own symbol table
//! and exports.
//!
//! They are kept beside the [`Symbol`]s, which are named as their source has
//! them.

use turbonop_debuginfo::DebugInfo;
use turbonop_demangle::Demangler;
use turbonop_demangle::msvc::flags::{NAME_ONLY, NO_PTR64};
use turbonop_hash::Map as HashMap;
use turbonop_image::{AnyImage, ImageView, SymbolSource};
use turbonop_linkmap::LinkMap;

use crate::symbols::Symbol;

/// The linker's names, by address.
#[derive(Clone, Debug, Default)]
pub struct LinkageNames {
    /// Sorted, each once.
    names: Vec<(u64, String)>,
}

impl LinkageNames {
    fn new(mut names: Vec<(u64, String)>) -> Self {
        names.retain(|n| !n.1.is_empty());
        names.sort_unstable();
        names.dedup();
        Self { names }
    }

    /// Those `debug` has, if it is a PDB; else those of the image's symbol
    /// table, and where it has none, its exports.
    pub fn read(image: &AnyImage<'_>, debug: &DebugInfo<'_>) -> Self {
        let text = |name: &[u8]| String::from_utf8_lossy(name).into_owned();
        let publics = debug.publics_matching(|_| true);
        if !publics.is_empty() {
            return Self::new(publics.iter().map(|(at, n)| (*at, text(n))).collect());
        }
        let symbols = image.symbols();
        let of = |source: SymbolSource| {
            let symbols = symbols.iter().filter(move |s| s.source == source);
            symbols.map(|s| (s.address, text(s.name))).collect()
        };
        let mut all = Self::new(of(SymbolSource::SymbolTable));
        let exports: Vec<(u64, String)> = of(SymbolSource::Exported);
        let more = exports.into_iter().filter(|e| all.at(e.0).is_empty());
        let more: Vec<(u64, String)> = more.collect();
        if !more.is_empty() {
            all.names.extend(more);
            all = Self::new(all.names);
        }
        all
    }

    /// Those `map` has of `image`.
    pub fn of_map(image: &AnyImage<'_>, map: &LinkMap) -> Self {
        let sections = image.sections();
        let named = map.symbols.iter().filter_map(|s| {
            let section = sections.get(usize::from(s.section).checked_sub(1)?)?;
            let at = section.address.checked_add(u64::from(s.offset))?;
            Some((at, s.name.clone()))
        });
        Self::new(named.collect())
    }

    /// The names of what is at `address`: several, where identical functions
    /// or data were folded into one.
    pub fn at(&self, address: u64) -> &[(u64, String)] {
        let start = self.names.partition_point(|n| n.0 < address);
        let rest = self.names.get(start..).unwrap_or_default();
        &rest[..rest.partition_point(|n| n.0 == address)]
    }

    /// The linker's name of each of `symbols` that has one, by address: of
    /// several, the one that is the symbol's own as far as names tell, or
    /// else the least. What describes a function (its exception data) has
    /// the function's.
    pub fn of<'n>(&'n self, symbols: &[Symbol]) -> HashMap<u64, &'n str> {
        let mut demangler = Demangler::new();
        let mut names: HashMap<u64, &str> = HashMap::default();
        let mut functions: HashMap<&str, &str> = HashMap::default();
        let kept = || symbols.iter().filter(|s| !s.folded);
        for s in kept().filter(|s| s.kind.prefix().is_none()) {
            let name = match self.at(s.addr) {
                [] => continue,
                [(_, only)] => only,
                several => {
                    let likeness = |n: &'n (u64, String)| {
                        let name = n.1.as_str();
                        (likeness(name, &s.name, &mut demangler), name)
                    };
                    let mut ranked: Vec<(usize, &str)> = several.iter().map(likeness).collect();
                    // (Stable: the least name of those alike stays first.)
                    ranked.sort_by_key(|r| std::cmp::Reverse(r.0));
                    ranked[0].1
                }
            };
            names.entry(s.addr).or_insert(name);
            functions.entry(&s.name).or_insert(name);
        }
        for s in kept() {
            let function = s.kind.prefix().and_then(|p| s.name.strip_prefix(p));
            if let Some(function) = function
                && let Some(name) = functions.get(function.trim_start())
            {
                names.entry(s.addr).or_insert(name);
            }
        }
        names
    }
}

/// How much `raw`, a linker's name, is like `shown`, a symbol's: whole, by
/// its name alone (as long as that is), or not at all.
fn likeness(raw: &str, shown: &str, demangler: &mut Demangler) -> usize {
    let mut demangled = |flags| demangler.demangle(raw, flags);
    let whole = demangled(NO_PTR64);
    if raw == shown || whole.is_some_and(|w| w.ends_with(shown)) {
        return usize::MAX;
    }
    let name = demangled(NAME_ONLY).unwrap_or_else(|| raw.to_string());
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let found = shown.match_indices(name.as_str()).any(|(at, _)| {
        let (before, after) = (&shown[..at], &shown[at + name.len()..]);
        !before.ends_with(is_word) && !after.starts_with(is_word)
    });
    if found { name.len() } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Size;
    use crate::symbols::SymbolKind;

    fn symbol(addr: u64, kind: SymbolKind, name: &str) -> Symbol {
        Symbol {
            addr,
            size: Size::new(4, 4),
            kind,
            folded: false,
            name: name.to_string(),
            compiland: None,
            file_static: false,
        }
    }

    #[test]
    fn of_several_names_a_symbols_own() {
        let at = |a: u64, n: &str| (a, n.to_string());
        let names = LinkageNames::new(vec![
            at(0x10, "?b@@YAHH@Z"),
            at(0x10, "?a@@YAHH@Z"),
            at(0x10, "?b@@YAHJ@Z"),
            at(0x20, "main"),
            at(0x30, "z"),
            at(0x30, "y"),
            at(0x30, "y"),
            at(0x40, ""),
        ]);
        assert_eq!(names.at(0x30).len(), 2);
        assert!(names.at(0x40).is_empty() && names.at(0x11).is_empty());
        let mut folded = symbol(0x10, SymbolKind::Function, "a(int)");
        folded.folded = true;
        let symbols = [
            folded,
            symbol(0x10, SymbolKind::Function, "b(long)"),
            symbol(0x20, SymbolKind::Function, "main(int, char**)"),
            symbol(0x30, SymbolKind::Data, "x"),
            symbol(0x50, SymbolKind::Data, "unnamed"),
            symbol(0x60, SymbolKind::Pdata, "[pdata] b(long)"),
            symbol(0x70, SymbolKind::Unwind, "[unwind] other()"),
        ];
        let of = names.of(&symbols);
        assert_eq!(of.get(&0x10), Some(&"?b@@YAHJ@Z"));
        assert_eq!(of.get(&0x20), Some(&"main"));
        // (Neither is its name: the least.)
        assert_eq!(of.get(&0x30), Some(&"y"));
        assert_eq!(of.get(&0x60), Some(&"?b@@YAHJ@Z"));
        assert_eq!(of.len(), 4);
    }
}
