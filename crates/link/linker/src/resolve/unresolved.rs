//! What is said of symbols that nothing defines.

use super::Linker;
use super::file::{File, FileKind};
use super::global::{ends_undefined, globals_where};
use super::hints::Hints;
use super::names::shown_symbol;
use super::undefined_exports::ExportFrom;
use crate::config::Entry;
use crate::diagnostic::{Code, Diagnostic};
use crate::index::GlobalId;
use crate::object::SymbolKind;
use std::path::Path;
use turbonop_hash::{Map, Set};

/// The function of file `file` whose code first refers to global `g`
/// (its name), if a function does.
pub(super) fn referring_function(l: &Linker, file: u32, g: GlobalId) -> Option<String> {
    let FileKind::Object {
        object, globals, ..
    } = &l.files.get(file as usize)?.kind
    else {
        return None;
    };
    for (s, section) in object.sections.iter().enumerate() {
        for rel in section.relocations(object) {
            let i = rel.symbol_table_index.get() as usize;
            if globals.get(i) != Some(&Some(g)) {
                continue;
            }
            let at = rel.virtual_address.get();
            let s = crate::n32(s);
            // The function symbol at or before the reference, in its
            // section.
            let f = object
                .symbols
                .iter()
                .filter(|sym| turbonop_coff::symbol_type::is_function(sym.ty))
                .filter_map(|sym| match sym.kind {
                    SymbolKind::Defined { section, value }
                    | SymbolKind::Local { section, value }
                        if section == s && value <= at =>
                    {
                        Some((value, sym.name(object)))
                    }
                    _ => None,
                })
                .max_by_key(|&(v, _)| v);
            // (The first reference decides, in the sections' order: one
            // from data (a table of functions) is LNK2001's, though a
            // function refers to it later.)
            return f.map(|(_, name)| shown_symbol(&String::from_utf8_lossy(name)));
        }
    }
    None
}

/// How the names begin that a precompiled header's object (`/Yc`) defines
/// and those that use it (`/Yu`) want by an `/INCLUDE` directive.
pub(super) const PRECOMPILED_HEADER: &[u8] = b"__@@_PchSym_";

/// link.exe's error for precompiled header symbol `name`, which nothing
/// defines: about the first object that wants it. (With /FORCE, the link
/// goes on.)
pub(super) fn precompiled_not_linked(l: &Linker, name: &[u8]) -> Diagnostic {
    let e = Diagnostic::error(
        Code::PRECOMPILED_HEADER_NOT_LINKED,
        "its precompiled header's object isn't in the link; the image may not work",
    )
    .forced_if(l.config.force_unresolved);
    let wants = |f: &&File| match &f.kind {
        FileKind::Object { object, .. } => object.directives.iter().any(|d| {
            matches!(d, crate::args::Arg::Option { name: option, value: Some(v), .. }
                if *option == crate::options::LinkOption::Include && v.as_bytes() == name)
        }),
        FileKind::Import { .. } => false,
    };
    match l.files.iter().find(wants) {
        Some(f) => e.about(&f.name),
        None => e,
    }
}

/// A symbol that nothing defines, as link.exe's LNK2001 says it: an error,
/// or with `/FORCE` a warning.
fn undefined_symbol(symbol: &str, forced: bool) -> Diagnostic {
    let message = format!("undefined symbol {}", shown_symbol(symbol));
    if forced {
        Diagnostic::warning(Code::UNDEFINED_SYMBOL, message)
    } else {
        Diagnostic::error(Code::UNDEFINED_SYMBOL, message)
    }
}

/// The export object's name in messages: `x.exp`, beside `path` (the output
/// or the import library), without a directory.
fn export_object_name(path: &Path) -> Option<String> {
    path.file_stem()
        .map(|s| format!("{}.exp", s.to_string_lossy()))
}

impl Linker {
    /// Says what is still undefined, an alias of something undefined
    /// included: a weak external is said besides its default, and an
    /// `/ALTERNATENAME`'s source instead of its target (unless something
    /// refers to that too). Then the export object's references
    /// (`decorated`), after the objects', as link.exe loads it after them.
    /// Returns how many symbols that was.
    pub fn say_unresolved(&mut self, entry: Option<GlobalId>, decorated: &[String]) -> usize {
        let globals = &self.globals;
        let reported = globals_where(globals, |g| {
            g.referenced_by.is_some() && !g.optional && !g.alias_only && ends_undefined(globals, g)
        });
        if reported.is_empty() && decorated.is_empty() {
            return 0;
        }
        // (An entry point that's undefined ends the link whatever /FORCE says,
        // as link.exe has it: no image could start.)
        if entry.is_some_and(|entry| reported.contains(&entry)) {
            self.config.force_unresolved = false;
        }
        let mut said = Lines::of(self, &reported, decorated);
        for g in self.in_order(&reported, entry) {
            said.add(g);
        }
        said.add_export_object();
        let Lines { lines, symbols, .. } = said;
        self.errors.extend(lines);
        // (With /FORCE, reported and linked to the image base, as link.exe
        // does: not fatal.)
        self.forced |= self.config.force_unresolved;
        symbols
    }

    /// The symbols `reported`, in the order they're said: what the command
    /// line wants first, in its order, then the rest.
    fn in_order(&self, reported: &[GlobalId], entry: Option<GlobalId>) -> Vec<GlobalId> {
        let wants = &self.command_line_wants;
        let is_reported: Set<GlobalId> = reported.iter().copied().collect();
        let wanted: Set<GlobalId> = wants.iter().copied().collect();
        let mut order: Vec<GlobalId> = (wants.iter().copied())
            .filter(|g| is_reported.contains(g))
            .chain(reported.iter().copied().filter(|g| !wanted.contains(g)))
            .collect();
        // (An entry point no option names is said last.)
        if self.config.entry == Entry::Inferred
            && let Some(at) = order.iter().position(|&g| Some(g) == entry)
        {
            order[at..].rotate_left(1);
        }
        order
    }
}

/// The lines about the symbols that nothing defines, as they're gathered.
struct Lines<'a> {
    l: &'a Linker,
    /// What the command line wants.
    wanted: Set<GlobalId>,
    /// The objects that refer to each symbol, in order: every one to what the
    /// command line wants, every one but the first to the others.
    referrers: Map<GlobalId, Vec<u32>>,
    /// Where each symbol's export came from.
    exports: Map<&'a [u8], ExportFrom>,
    /// The export object's references: the decorated names of exports.
    decorated: &'a [String],
    hints: Hints<'a>,
    lines: Vec<Diagnostic>,
    /// How many symbols the lines are about.
    symbols: usize,
}

impl<'a> Lines<'a> {
    /// No lines yet, about the symbols `reported` and the export object's
    /// `decorated`.
    fn of(l: &'a Linker, reported: &[GlobalId], decorated: &'a [String]) -> Lines<'a> {
        let wanted: Set<GlobalId> = l.command_line_wants.iter().copied().collect();
        let is_reported: Set<GlobalId> = reported.iter().copied().collect();
        let mut referrers: Map<GlobalId, Vec<u32>> = Map::default();
        for (f, file) in (0..).zip(&l.files) {
            let FileKind::Object { globals, .. } = &file.kind else {
                continue;
            };
            for &g in globals.iter().flatten() {
                if is_reported.contains(&g)
                    && (wanted.contains(&g) || l.globals[g].referenced_by.of_file() != Some(f))
                {
                    let files = referrers.entry(g).or_default();
                    if files.last() != Some(&f) {
                        files.push(f);
                    }
                }
            }
        }
        let names = reported.iter().map(|&g| l.globals[g].name);
        let hints = Hints::of(l, names.chain(decorated.iter().map(String::as_bytes)));
        Lines {
            l,
            wanted,
            referrers,
            exports: l.exports_by_symbol(),
            decorated,
            hints,
            lines: Vec::new(),
            symbols: 0,
        }
    }

    /// The lines about symbol `g`, then its hint.
    fn add(&mut self, g: GlobalId) {
        let l = self.l;
        let global = &l.globals[g];
        match self.exports.get(global.name).copied() {
            // (The export object's, below.)
            Some(ExportFrom::Options | ExportFrom::Def)
                if !l.config.force_unresolved
                    || self.decorated.iter().any(|s| s.as_bytes() == global.name) =>
            {
                return;
            }
            // (About the export object, `<out>.exp`.)
            Some(ExportFrom::Directive) => {
                let output = crate::output_paths::output_path(&l.config);
                self.lines.push(Diagnostic {
                    source: output.as_deref().and_then(export_object_name),
                    ..self.first_line(g)
                });
            }
            _ if self.wanted.contains(&g) => self.add_wanted(g),
            _ => {
                let line = self.first_line(g);
                let by = global.referenced_by.of_file().map(|f| &l.files[f as usize]);
                self.lines.push(match by {
                    Some(f) if f.refers_to(g) => line.about(&f.name),
                    _ => line,
                });
                self.add_referrers(g);
            }
        }
        self.symbols += 1;
        self.lines.extend(self.hints.lines(global.name));
    }

    /// A symbol's first line: LNK2019 if a function refers to it (named as
    /// link.exe names it), LNK2001 if not. (Never with `/GL` objects whose
    /// code wasn't generated.)
    fn first_line(&self, g: GlobalId) -> Diagnostic {
        let l = self.l;
        let global = &l.globals[g];
        let symbol = shown_symbol(&String::from_utf8_lossy(global.name));
        let by = (global.referenced_by.of_file()).filter(|_| l.stand_ins.is_empty());
        let (code, message) = match by.and_then(|by| referring_function(l, by, g)) {
            Some(f) => (
                Code::UNDEFINED_SYMBOL_IN_FUNCTION,
                format!("undefined symbol {symbol}, used by function {f}"),
            ),
            None => (Code::UNDEFINED_SYMBOL, format!("undefined symbol {symbol}")),
        };
        Diagnostic::error(code, message).forced_if(l.config.force_unresolved)
    }

    /// The lines about symbol `g`, which the command line wants: each
    /// object's that refers to it, or, if none does, the object's whose
    /// directive wants it, or the link's.
    fn add_wanted(&mut self, g: GlobalId) {
        let l = self.l;
        let global = &l.globals[g];
        if global.name.starts_with(PRECOMPILED_HEADER) {
            self.lines.push(precompiled_not_linked(l, global.name));
        } else if self.referrers.contains_key(&g) {
            self.add_referrers(g);
        } else {
            let name = String::from_utf8_lossy(global.name);
            let line = undefined_symbol(&name, l.config.force_unresolved);
            let by = global.referenced_by.of_file().map(|f| &l.files[f as usize]);
            self.lines.push(match by {
                Some(object) => line.about(&object.name),
                None => line,
            });
        }
    }

    /// LNK2001 about each of symbol `g`'s [`Lines::referrers`], as link.exe's.
    fn add_referrers(&mut self, g: GlobalId) {
        let l = self.l;
        let name = String::from_utf8_lossy(l.globals[g].name);
        for &f in self.referrers.get(&g).into_iter().flatten() {
            let line = undefined_symbol(&name, l.config.force_unresolved);
            self.lines.push(line.about(&l.files[f as usize].name));
        }
    }

    /// The lines about the export object's references, by name: each about
    /// it, by its file's name, with link.exe's hint of what is defined and
    /// could be meant.
    fn add_export_object(&mut self) {
        let library = self.l.import_library();
        let object = library.as_deref().and_then(export_object_name);
        for symbol in self.decorated {
            self.lines.push(Diagnostic {
                source: object.clone(),
                ..undefined_symbol(symbol, self.l.config.force_unresolved)
            });
            self.symbols += 1;
            self.lines.extend(self.hints.lines(symbol.as_bytes()));
        }
    }
}
