//! Aliases: weak externals' defaults and alternate names.

use super::Linker;
use super::file::FileKind;
use super::global::{Def, NONE, globals_where};
use crate::object::SymbolKind;
use turbonop_hash::Set;

impl Linker {
    /// Makes the aliases that lead back to themselves undefined, as link.exe
    /// reports them: every alias left ends at something else.
    pub fn end_alias_cycles(&mut self) {
        let aliases = globals_where(&self.globals, |_, g| matches!(g.def, Def::Alias(_)));
        // (The aliases known to end.)
        let mut ends: Set<u32> = Set::default();
        for &start in &aliases {
            let mut path = Vec::new();
            let mut g = start;
            while let Def::Alias(target) = self.globals[g as usize].def {
                if ends.contains(&g) {
                    break;
                }
                if path.contains(&g) {
                    for g in path.drain(..) {
                        self.globals[g as usize].def = Def::Undefined;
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
        for g in 0..self.globals.len() {
            if self.globals[g].def != Def::Undefined || self.globals[g].referenced_by == NONE {
                continue;
            }
            if let Some((file, default, _)) = self.globals[g].weak
                && let FileKind::Object {
                    globals, object, ..
                } = &self.files[file as usize].kind
            {
                let target = globals.get(default as usize).copied().unwrap_or(NONE);
                // (Not a default that is itself only an anti-dependency's
                // alias: link.exe doesn't follow such a chain, and the
                // name stays undefined.)
                let anti_chain = target != NONE && {
                    let t = &self.globals[target as usize];
                    matches!(t.def, Def::Undefined | Def::Alias(_))
                        && matches!(t.weak, Some((_, _, 4)))
                };
                if anti_chain {
                    continue;
                }
                if target != NONE && target != crate::n32(g) {
                    self.globals[g].def = Def::Alias(target);
                    changed = true;
                    if self.globals[target as usize].referenced_by == NONE {
                        self.globals[target as usize].referenced_by = file;
                    }
                } else if let Some(s) = object.symbols.get(default as usize)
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
            let mut taken: Vec<(u32, &str)> = Vec::new();
            let mut seen: Set<u32> = Set::default();
            for (from, to) in &alternates {
                let Some(g) = self.names.get(from.as_bytes()) else {
                    continue;
                };
                let global = &self.globals[g as usize];
                if global.def != Def::Undefined
                    || global.referenced_by == NONE
                    || from == to
                    || !seen.insert(g)
                {
                    continue;
                }
                // (Not to an anti-dependency's alias: link.exe leaves the
                // name undefined.)
                if let Some(t) = self.names.get(to.as_bytes()) {
                    let t = &self.globals[t as usize];
                    if matches!(t.def, Def::Undefined | Def::Alias(_))
                        && matches!(t.weak, Some((_, _, 4)))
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
                let by = self.globals[g as usize].referenced_by;
                let t = self.intern(Box::leak(to.as_bytes().to_vec().into_boxed_slice()));
                self.globals[g as usize].def = Def::Alias(t);
                self.globals[g as usize].alternate = true;
                if self.globals[t as usize].referenced_by == NONE {
                    self.globals[t as usize].referenced_by = by;
                    self.globals[t as usize].alias_only = true;
                }
            }
            changed = true;
        }
        self.config.alternate_names = alternates;
        changed
    }
}
