//! Aliases: weak externals' defaults and alternate names.

use super::Linker;
use super::file::FileKind;
use super::global::Referrer;
use super::global::{Def, globals_where};
use crate::index::GlobalId;
use crate::object::SymbolKind;
use turbonop_coff::weak_search;
use turbonop_hash::Set;

impl Linker {
    /// Makes the aliases that lead back to themselves undefined, as link.exe
    /// reports them: every alias left ends at something else.
    pub fn end_alias_cycles(&mut self) {
        let aliases = globals_where(&self.globals, |g| matches!(g.def, Def::Alias(_)));
        // (The aliases known to end.)
        let mut ends: Set<GlobalId> = Set::default();
        for &start in &aliases {
            let mut path = Vec::new();
            let mut g = start;
            while let Def::Alias(target) = self.globals[g].def {
                if ends.contains(&g) {
                    break;
                }
                if path.contains(&g) {
                    for g in path.drain(..) {
                        self.globals[g].def = Def::Undefined;
                    }
                    break;
                }
                path.push(g);
                g = target;
            }
            ends.extend(path);
        }
    }

    /// Weak externals take their defaults; `/ALTERNATENAME`s their
    /// targets (for names still undefined, after the libraries were
    /// searched for them). A target becomes wanted itself (the libraries
    /// are searched for it next). Returns whether anything changed.
    pub fn resolve_aliases(&mut self) -> bool {
        let mut changed = false;
        for g in self.globals.places() {
            if self.globals[g].def != Def::Undefined || self.globals[g].referenced_by.is_none() {
                continue;
            }
            if let Some((file, default, _)) = self.globals[g].weak
                && let FileKind::Object {
                    globals, object, ..
                } = &self.files[file].kind
            {
                let target = globals.get(default).copied().flatten();
                // (Not a default that is itself only an anti-dependency's
                // alias: link.exe doesn't follow such a chain, and the
                // name stays undefined.)
                let anti_chain = target.is_some_and(|t| {
                    let t = &self.globals[t];
                    matches!(t.def, Def::Undefined | Def::Alias(_))
                        && matches!(t.weak, Some((_, _, weak_search::ANTI_DEPENDENCY)))
                });
                if anti_chain {
                    continue;
                }
                if let Some(target) = target.filter(|&target| target != g) {
                    self.globals[g].def = Def::Alias(target);
                    changed = true;
                    if self.globals[target].referenced_by.is_none() {
                        self.globals[target].referenced_by = Referrer::file(file);
                    }
                } else if let Some(s) = object.symbols.get(default)
                    && let SymbolKind::Local { section, value } = s.kind
                {
                    // A weak external whose default is a static symbol.
                    self.globals[g].def = Def::Section {
                        file,
                        section,
                        value,
                    };
                    changed = true;
                }
            }
        }
        // (Taken while read, not copied; given back after.)
        let alternates = std::mem::take(&mut self.config.alternate_names);
        loop {
            // Each undefined name an /ALTERNATENAME names (the first that
            // names it), logged in the directives' order, as link.exe logs
            // them.
            let mut taken: Vec<(GlobalId, &str)> = Vec::new();
            let mut seen: Set<GlobalId> = Set::default();
            for (from, to) in &alternates {
                let Some(g) = self.names.get(from.as_bytes()) else {
                    continue;
                };
                let global = &self.globals[g];
                if global.def != Def::Undefined
                    || global.referenced_by.is_none()
                    || from == to
                    || !seen.insert(g)
                {
                    continue;
                }
                // (Not to an anti-dependency's alias: link.exe leaves the
                // name undefined.)
                if let Some(t) = self.names.get(to.as_bytes()) {
                    let t = &self.globals[t];
                    if matches!(t.def, Def::Undefined | Def::Alias(_))
                        && matches!(t.weak, Some((_, _, weak_search::ANTI_DEPENDENCY)))
                    {
                        continue;
                    }
                }
                if self.config.verbose {
                    self.log
                        .push(format!("    {from} -> {to} (/ALTERNATENAME)"));
                }
                taken.push((g, to));
            }
            if taken.is_empty() {
                break;
            }
            // The targets join the symbols in the order of the names they
            // stand for, not the directives': link.exe searches the
            // libraries for them in that order. (C++/WinRT names its
            // imports `WINRT_IMPL_X=X` in every object, all in one order,
            // and each object refers to some of them.)
            taken.sort_by_key(|&(g, _)| g);
            for (g, to) in taken {
                let by = self.globals[g].referenced_by;
                let t = self.intern(Box::leak(to.as_bytes().to_vec().into_boxed_slice()));
                self.globals[g].def = Def::Alias(t);
                self.globals[g].alternate = true;
                if self.globals[t].referenced_by.is_none() {
                    self.globals[t].referenced_by = by;
                    self.globals[t].alias_only = true;
                }
            }
            changed = true;
        }
        self.config.alternate_names = alternates;
        changed
    }
}
