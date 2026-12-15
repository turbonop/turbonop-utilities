//! Imports that aren't: symbols imported by name that the image has itself,
//! and DLLs to load late that nothing is imported from.

use super::global::globals_where;
use super::unresolved::referring_function;
use super::{Def, FileKind, Linker, definition};
use crate::diagnostic::{Code, Diagnostic, member_name, shown_name};
use turbonop_coff::import_names;

impl Linker {
    /// `__imp_x` still undefined while `x` is defined: link.exe points it
    /// at `x` (a pointer it adds), with a warning (LNK4217 if a function
    /// refers to it, LNK4286 if not). (An `x` that is a weak external no
    /// one else refers to takes its default for this.)
    pub fn import_local_symbols(&mut self) {
        let undefined = |l: &Linker| {
            globals_where(&l.globals, |g| {
                g.def == Def::Undefined && g.referenced_by.is_some()
            })
        };
        let mut still_undefined = undefined(self);
        let mut wanted_weak = false;
        for &g in &still_undefined {
            let global = &self.globals[g];
            let by = global.referenced_by;
            if let Some(x) = global.name.strip_prefix(import_names::ADDRESS_PREFIX)
                && let Some(t) = self.names.get(x)
            {
                let t = &mut self.globals[t];
                if t.def == Def::Undefined && t.weak.is_some() && t.referenced_by.is_none() {
                    t.referenced_by = by;
                    wanted_weak = true;
                }
            }
        }
        if wanted_weak {
            self.resolve_aliases();
            still_undefined = undefined(self);
        }
        for g in still_undefined {
            let global = &self.globals[g];
            let Some(x) = global.name.strip_prefix(import_names::ADDRESS_PREFIX) else {
                continue;
            };
            let Some(t) = self.names.get(x) else {
                continue;
            };
            // (Through aliases, to what defines it.)
            let d = definition(&self.globals, t);
            if matches!(self.globals[d].def, Def::Undefined | Def::Alias(_)) {
                continue;
            }
            let by = global.referenced_by;
            self.globals[g].def = Def::LocalImport(t);
            let definer = match self.globals[d].def {
                Def::Section { file, .. } | Def::Common { file, .. } => {
                    self.files.get(file).map(|f| shown_name(&f.name))
                }
                _ => None,
            };
            let user_name = (by.of_file())
                .and_then(|f| self.files.get(f))
                .map(|f| f.name.clone())
                .unwrap_or_default();
            let user = shown_name(&user_name);
            let x = String::from_utf8_lossy(x).into_owned();
            let defined = definer.map_or_else(String::new, |d| format!(" defined in '{d}'"));
            let warning = match by.of_file().and_then(|by| referring_function(self, by, g)) {
                Some(f) => Diagnostic::warning(
                    Code::LOCAL_SYMBOL_IMPORTED_IN_FUNCTION,
                    format!(
                        "'{x}'{defined} is in this image, yet '{user}' imports it, in function '{f}'"
                    ),
                ),
                None => Diagnostic::warning(
                    Code::LOCAL_SYMBOL_IMPORTED,
                    format!("'{x}'{defined} is in this image, yet imported by '{user}'"),
                ),
            };
            // (About the link, as link.exe says it; not in an incremental
            // link, whose imports go through its table anyway.)
            if !self.config.link_exe_incremental() {
                self.errors.push(warning);
            }
        }
    }

    /// A `/DELAYLOAD` DLL nothing imports from: link.exe's warning (by the
    /// name an import is delay-loaded by: its archive member's).
    pub fn say_unused_delay_loads(&mut self) {
        for dll in &self.config.delay_load {
            let imported = self.files.iter().any(|f| match &f.kind {
                FileKind::Import { import, .. } => {
                    let by = match f.library.and_then(|_| member_name(&f.name)) {
                        Some(member) => member.as_bytes(),
                        None => import.dll,
                    };
                    by.eq_ignore_ascii_case(dll.as_bytes())
                }
                FileKind::Object { .. } => false,
            });
            if !imported {
                self.errors.push(Diagnostic::warning(
                    Code::DELAY_LOAD_UNUSED,
                    format!("/DELAYLOAD:{dll} has no effect: nothing is imported from {dll}"),
                ));
            }
        }
    }
}
