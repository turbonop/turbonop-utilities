//! What the command line, the `.def` file and the directives want by name:
//! the entry point, the `/INCLUDE`s, and the exports.
//!
//! link.exe searches the libraries for the first two with what the objects
//! refer to. The exports wait until that search is done: link.exe makes the
//! export object (`.exp`) then, and links it as one more object, whose
//! references the next search finds. As it makes it, it looks up each
//! export the command line or the `.def` file names, among the objects'
//! definitions and the libraries' indexes: that is where an undecorated name
//! finds its symbol, where a forwarder's name is checked (and nothing is
//! loaded for it), and where an export is unresolved. What a member loaded
//! after that exports by a directive is too late: it isn't exported.

use super::entry_point::entry_symbol;
use super::global::Referrer;
use super::library::Searched;
use super::names::{UndecoratedMatch, undecorated_match};
use super::{Def, Linker, shown_symbol, undecorated};
use crate::config::Entry;
use crate::diagnostic::{Code, Diagnostic, member_name};
use crate::index::{GlobalId, Place};
use turbonop_hash::Map;

/// The exports, as the search for what they name goes.
#[derive(Default)]
pub(super) struct ExportSearch {
    /// How many there were when they were looked up (those after them are
    /// too late to be exported).
    count: Option<usize>,
    /// Whether the libraries were searched (or are being searched) for them.
    wanted: bool,
    /// Those the command line or the `.def` file names that nothing defines,
    /// by index.
    missing: Vec<usize>,
}

impl ExportSearch {
    /// Whether export `k` was looked up, and nothing found.
    pub(super) fn is_missing(&self, k: usize) -> bool {
        self.missing.contains(&k)
    }
}

/// A symbol whose undecorated name is one looked for, and where it is
/// defined (a file, as link.exe names it).
#[derive(Clone)]
pub(super) struct Candidate {
    pub(super) symbol: &'static [u8],
    defined_in: String,
}

impl Linker {
    /// The command line's `/INCLUDE`s, then its `/ENTRY`, join the names
    /// before any object's, so that the libraries are searched for them
    /// first, as link.exe searches (an entry point it infers, or that a
    /// directive names, joins after the objects').
    pub(super) fn name_command_line_wants(&mut self) {
        let mut names = self.config.includes.clone();
        if let Entry::Named(name) = &self.config.entry {
            names.push(entry_symbol(name, self.config.target_machine().is_x86()));
        }
        for name in names {
            self.intern(Box::leak(name.into_bytes().into_boxed_slice()));
        }
    }

    /// The entry point and the `/INCLUDE`s are wanted (by the command
    /// line, for messages); the exports are again, once the libraries were
    /// searched for the rest.
    pub(super) fn want_named(&mut self, entry: Option<GlobalId>) {
        if let Some(g) = entry {
            self.want_for_command_line(g);
        }
        self.command_line_wants.clear();
        for name in self.config.includes.clone() {
            let g = self.intern(Box::leak(name.into_bytes().into_boxed_slice()));
            self.want_for_command_line(g);
            if !self.command_line_wants.contains(&g) {
                self.command_line_wants.push(g);
            }
        }
        if let Some(g) = entry
            && !self.command_line_wants.contains(&g)
        {
            self.command_line_wants.push(g);
        }
        self.exports.wanted = false;
    }

    /// `g` is wanted by the command line, if by nothing else.
    pub(super) fn want_for_command_line(&mut self, g: GlobalId) {
        let global = &mut self.globals[g];
        if global.referenced_by.is_none() {
            global.referenced_by = Referrer::COMMAND_LINE;
        }
    }

    /// What is exported is wanted, if it isn't yet (looked up first, if it
    /// wasn't), in the order of the exported names. Returns whether the
    /// libraries are to be searched for any of it.
    pub(super) fn want_exports(&mut self) -> bool {
        if std::mem::replace(&mut self.exports.wanted, true) {
            return false;
        }
        let count = match self.exports.count {
            Some(count) => count,
            None => {
                self.look_up_exports();
                self.export_object_at = crate::n32(self.files.len());
                self.config.exports.len()
            }
        };
        self.exports.count = Some(count);
        // (A forwarder names no symbol of this image.)
        let mut targets: Vec<(String, String)> = self.config.exports[..count]
            .iter()
            .enumerate()
            .filter(|&(k, e)| {
                !self.exports.is_missing(k) && crate::exports::forwarded_symbol(e).is_none()
            })
            .map(|(_, e)| (e.name.clone(), crate::exports::target(e).to_owned()))
            .collect();
        targets.sort();
        let names_before = self.globals.len();
        // (Names there already, which nothing wanted: they may have been
        // dropped from those pending.)
        let mut again = Vec::new();
        for (_, target) in targets {
            let g = self.intern(Box::leak(target.into_bytes().into_boxed_slice()));
            let wanted = Self::wanted(&self.globals[g]);
            self.want_for_command_line(g);
            if g.index() < names_before && !wanted && Self::wanted(&self.globals[g]) {
                again.push(g);
            }
        }
        if !again.is_empty() {
            self.pending.extend(&again);
            self.forget_lookups();
        }
        !again.is_empty() || names_before != self.globals.len()
    }

    /// The exports a member loaded after they were looked up gave: none, as
    /// link.exe has none.
    pub(super) fn drop_late_exports(&mut self) {
        if let Some(count) = self.exports.count {
            self.config.exports.truncate(count);
        }
    }

    /// Finds the symbol each export of the command line's or the `.def`
    /// file's names, as its [`crate::config::Export::symbol`], or else that nothing
    /// defines it. A name is looked up as it is (x86's `f` as `_f`), and
    /// then as the undecorated name of the symbols there (`/EXPORT:f` takes
    /// `_f@4`, `@f@8`, `f@@4`, `?f@@YAXXZ`; on x64 too), each among the
    /// objects' definitions and the libraries' indexes, as
    /// [`undecorated_match`] chooses: on x64 the name as it is first, on
    /// x86 `_f` only if no other symbol but C++ names is `f` (`_f` and
    /// `@f@4` are two). More than one is LNK4022, with an LNK4002 for each,
    /// about the `.def` file for its exports, and the export unresolved.
    /// On x86 one named `_f` that is found as nothing is the one named `f`,
    /// if that was found as given, as link.exe takes it: dropped
    /// ([`crate::config::Config::drop_given_export`]).
    ///
    /// What isn't an object's definition yet doesn't count: an alternate
    /// name, a weak external's default, what the linker defines itself. A
    /// decorated name (one with an `@`) isn't looked up: the export object
    /// refers to it, as it does to what a directive exports.
    fn look_up_exports(&mut self) {
        let x86 = self.config.target_machine().is_x86();
        let chosen = self.config.exports_given();
        // (Those looked for by their undecorated names: each one's index,
        // the name, and on x86, the symbol of the name as given, if
        // found.)
        let mut looked_for: Vec<(usize, String, Option<Vec<u8>>)> = Vec::new();
        for k in 0..chosen.min(self.config.exports.len()) {
            let e = &self.config.exports[k];
            let forwarded = crate::exports::forwarded_symbol(e);
            let name = forwarded.unwrap_or(crate::exports::given(e)).to_owned();
            if crate::exports::decorated(&name) {
                continue;
            }
            let symbol = self.config.symbol(name.as_bytes());
            if !self.defined_or_in_library(&symbol) {
                looked_for.push((k, name, None));
            } else if x86 {
                self.config.exports[k].symbol = Some(String::from_utf8_lossy(&symbol).into_owned());
                looked_for.push((k, name, Some(symbol)));
            }
        }
        if looked_for.is_empty() {
            return;
        }
        let mut by_name: Map<&[u8], Vec<Candidate>> = looked_for
            .iter()
            .map(|(_, name, _)| (name.as_bytes(), Vec::new()))
            .collect();
        self.find_undecorated(&mut by_name, x86);
        let def_name = self.config.def.as_ref().map(|d| d.display().to_string());
        let def_exports = self.config.def_file.exports;
        let mut warnings = Vec::new();
        // (The exports found as given, and those found as nothing.)
        let mut found_as_given: Vec<usize> = Vec::new();
        let mut unfound: Vec<usize> = Vec::new();
        for (k, name, exact) in &looked_for {
            let found = by_name.get(name.as_bytes()).map_or(&[][..], Vec::as_slice);
            let symbols: Vec<&[u8]> = found.iter().map(|c| c.symbol).collect();
            match undecorated_match(&symbols, exact.as_deref()) {
                UndecoratedMatch::Exact => found_as_given.push(*k),
                UndecoratedMatch::One(i) => {
                    if let (Some(one), Some(e)) = (found.get(i), self.config.exports.get_mut(*k)) {
                        e.symbol = Some(String::from_utf8_lossy(one.symbol).into_owned());
                    }
                }
                UndecoratedMatch::None => unfound.push(*k),
                UndecoratedMatch::Several => {
                    if let Some(e) = self.config.exports.get_mut(*k) {
                        e.symbol = None;
                    }
                    self.exports.missing.push(*k);
                    let about = def_name.as_deref().filter(|_| *k < def_exports);
                    warnings.extend(ambiguous(name, found).into_iter().map(|w| match about {
                        Some(def) => w.about(def),
                        None => w,
                    }));
                }
            }
        }
        self.errors.extend(warnings);
        // (x86: `_f`, found as nothing, is `f`'s, found as given.)
        let found_as_given: turbonop_hash::Set<&str> = (found_as_given.iter())
            .filter_map(|&k| self.config.exports.get(k))
            .map(|e| e.name.as_str())
            .collect();
        let mut dropped: Vec<usize> = Vec::new();
        for k in unfound {
            let is_another = x86
                && (self.config.exports.get(k))
                    .and_then(|e| e.name.strip_prefix('_'))
                    .is_some_and(|name| found_as_given.contains(name));
            if is_another {
                dropped.push(k);
            } else {
                self.exports.missing.push(k);
            }
        }
        drop(found_as_given);
        if dropped.is_empty() {
            return;
        }
        for &k in dropped.iter().rev() {
            self.config.drop_given_export(k);
        }
        for k in &mut self.exports.missing {
            *k -= dropped.partition_point(|&d| d < *k);
        }
    }

    /// Whether an object defines `symbol`, or a library that was opened has
    /// it.
    fn defined_or_in_library(&mut self, symbol: &[u8]) -> bool {
        if let Some(g) = self.names.get(symbol)
            && is_definition(&self.globals[g].def)
        {
            return true;
        }
        self.libraries
            .iter_mut()
            .filter(|l| l.unread.is_none())
            .any(|l| l.index.get().contains_key(symbol))
    }

    /// Each symbol whose undecorated name is one of `wanted`'s, under it:
    /// the objects' definitions by name, then each library's, by name, in
    /// the order they are searched (but not the first one again).
    fn find_undecorated(&mut self, wanted: &mut Map<&[u8], Vec<Candidate>>, x86: bool) {
        for found in self.definitions(|symbol| wanted.contains_key(undecorated(symbol, x86))) {
            if let Some(candidates) = wanted.get_mut(undecorated(found.symbol, x86)) {
                candidates.push(found);
            }
        }
        for searched in self.search_order() {
            let Searched::Library(lib) = searched else {
                continue;
            };
            let library = &mut self.libraries[lib];
            if library.unread.is_some() {
                continue;
            }
            let path = shown_path(&library.path.display().to_string());
            let mut names: Vec<&'static [u8]> = library
                .index
                .get()
                .iter()
                .map(|(name, _)| name)
                .filter(|name| wanted.contains_key(undecorated(name, x86)))
                .collect();
            names.sort_unstable();
            for symbol in names {
                if let Some(candidates) = wanted.get_mut(undecorated(symbol, x86))
                    && candidates.first().is_none_or(|c| c.symbol != symbol)
                {
                    candidates.push(Candidate {
                        symbol,
                        defined_in: path.clone(),
                    });
                }
            }
        }
    }

    /// The objects' definitions whose symbols `is` holds for, by name.
    pub(super) fn definitions(&self, is: impl Fn(&[u8]) -> bool) -> Vec<Candidate> {
        let mut found: Vec<Candidate> = self
            .globals
            .iter()
            .filter_map(|global| match global.def {
                Def::Section { file, .. } if is(global.name) => {
                    let name = &self.files[file].name;
                    Some(Candidate {
                        symbol: global.name,
                        // (A member by its own name, as its library has it.)
                        defined_in: shown_path(member_name(name).unwrap_or(name)),
                    })
                }
                _ => None,
            })
            .collect();
        found.sort_by_key(|c| c.symbol);
        found
    }
}

/// Whether `def` is an object's (or an import's) definition.
fn is_definition(def: &Def) -> bool {
    !matches!(
        def,
        Def::Undefined | Def::Alias(_) | Def::Synthetic(_) | Def::LocalImport(_)
    )
}

/// A path as link.exe shows it: as given, with backslashes.
fn shown_path(path: &str) -> String {
    path.replace('/', "\\")
}

/// link.exe's warnings about a name given without its decoration that more
/// than one symbol has.
pub(super) fn ambiguous(name: &str, found: &[Candidate]) -> Vec<Diagnostic> {
    let mut warnings = vec![Diagnostic::warning(
        Code::SEVERAL_SYMBOLS_MATCH,
        format!("more than one symbol could be '{name}'"),
    )];
    warnings.extend(found.iter().map(|c| {
        let symbol = shown_symbol(&String::from_utf8_lossy(c.symbol));
        Diagnostic::warning(
            Code::DEFINED_IN,
            format!("{symbol} defined in {}", c.defined_in),
        )
    }));
    warnings
}
