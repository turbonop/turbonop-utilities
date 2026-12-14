//! The exports, once everything is loaded: those whose symbols nothing
//! defines, and what else is wrong with them.
//!
//! link.exe builds an image's exports before it says which of the objects'
//! symbols are undefined: an export of the command line's or of the `.def`
//! file's, undefined, ends the link before those are said (LNK1120, about
//! the import library). One that's decorated, or a directive's, is the
//! export object's (`<out>.exp`) to refer to: it is said with the objects'.

use super::global::ends_undefined;
use super::{Ended, Linker, Step, shown_symbol};
use crate::diagnostic::{Code, Diagnostic};
use turbonop_hash::Map;

/// Where an export came from.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum ExportFrom {
    /// The `.def` file.
    Def,
    /// The command line.
    Options,
    /// An object's directive.
    Directive,
}

impl Linker {
    /// Where export `k` came from.
    fn export_from(&self, k: usize) -> ExportFrom {
        let from_def = self.config.def_file.exports;
        if k < from_def {
            ExportFrom::Def
        } else if k < from_def + self.config.found.option_exports {
            ExportFrom::Options
        } else {
            ExportFrom::Directive
        }
    }

    /// Where the exports of each symbol first came from, by the symbol.
    /// (Not the name of one found as another: if an object refers to that
    /// too, it's the object's.)
    pub fn exports_by_symbol(&self) -> Map<&[u8], ExportFrom> {
        let mut by_symbol = Map::default();
        for (k, e) in self.config.exports.iter().enumerate() {
            let target = crate::exports::given(e);
            if e.symbol.as_deref().is_none_or(|s| s == target) {
                (by_symbol.entry(target.as_bytes())).or_insert_with(|| self.export_from(k));
            }
        }
        by_symbol
    }

    /// The messages about the exports, as link.exe's pass over them says
    /// them after the inputs are loaded: the command line's, then each
    /// object's directives', to the first fatal one, which ends the link.
    pub fn say_exports(&mut self) -> Step {
        for e in std::mem::take(&mut self.config.unsaid.exports) {
            let fatal = e.is_fatal();
            self.errors.push(e);
            if fatal {
                return Err(Ended);
            }
        }
        Ok(())
    }

    /// The `.def` file as given, as link.exe names it.
    fn def_name(&self) -> Option<String> {
        self.config.def.as_ref().map(|d| d.display().to_string())
    }

    /// Ends the link if the `.def` file or the options export what nothing
    /// defines: one line for each, by the exports' names, as link.exe, even
    /// with `/FORCE`. The decorated names among them (with an `@`, as
    /// link.exe takes it) are left to the export object, which refers to
    /// them: returned, in order, each once. (Only these does
    /// `/FORCE:UNRESOLVED` let through, as link.exe: exported with no
    /// address.)
    pub fn stop_at_undefined_exports(&mut self) -> Step<Vec<String>> {
        let def_name = self.def_name();
        let mut lines: Vec<(&str, Diagnostic)> = Vec::new();
        let mut decorated: Vec<String> = Vec::new();
        for (k, e) in self.config.exports.iter().enumerate() {
            let from = self.export_from(k);
            if from == ExportFrom::Directive {
                break;
            }
            // (A forwarder was only looked up: nothing defines its name here.)
            let forwarded = crate::exports::forwarded_symbol(e);
            // (By the symbol it was found as, if any: x86's `_f` for `f`.)
            let symbol = forwarded.unwrap_or(crate::exports::target(e));
            let undefined = self.exports.is_missing(k)
                || forwarded.is_none()
                    && (self.names.get(symbol.as_bytes()))
                        .is_none_or(|g| ends_undefined(&self.globals, &self.globals[g as usize]));
            if !undefined {
                continue;
            }
            if crate::exports::decorated(symbol) {
                decorated.push(symbol.to_owned());
                continue;
            }
            let error = Diagnostic::error(
                Code::UNDEFINED_SYMBOL,
                format!("undefined symbol {}", shown_symbol(symbol)),
            );
            let error = match (&def_name, from) {
                (Some(d), ExportFrom::Def) => error.about(d),
                _ => error,
            };
            lines.push((&e.name, error));
        }
        if lines.is_empty() {
            decorated.sort_unstable();
            decorated.dedup();
            return Ok(decorated);
        }
        lines.sort_by(|a, b| a.0.cmp(b.0));
        let n = lines.len();
        let library = self.import_library().map(|p| p.display().to_string());
        let end = Diagnostic::error(Code::UNDEFINED_SYMBOLS, format!("{n} undefined symbols"));
        let lines = lines.into_iter().map(|(_, line)| line);
        self.errors.extend(lines.chain([end.about_maybe(library)]));
        Err(Ended)
    }

    /// An ordinal given twice ends the link as the export table is built:
    /// LNK1121, about the `.def` file if there is one, else the link's.
    pub fn stop_at_repeated_ordinal(&mut self) -> Step {
        let repeated = crate::exports::repeated_ordinal(&self.config.exports);
        let def = self.def_name();
        self.stop_at(repeated.map(|ordinal| Diagnostic {
            source: def,
            ..Diagnostic::error(
                Code::ORDINAL_TWICE,
                format!("two exports have ordinal {ordinal}"),
            )
        }))
    }
}
