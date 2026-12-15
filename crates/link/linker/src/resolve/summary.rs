//! What is said of the link as a whole, once its symbols are resolved, and
//! the names of its files.

use super::library::library_machine;
use super::{Ended, Linker, Step};
use crate::config::{Machine, machine_name};
use crate::diagnostic::{Code, Diagnostic};
use std::path::PathBuf;
use turbonop_hash::Set;

impl Linker {
    /// The output's path as the command line names it (`out\x.exe`, its
    /// directory too): what link.exe's summaries are about.
    pub fn output_name(&self) -> Option<String> {
        crate::output_paths::output_path(&self.config).map(|p| p.display().to_string())
    }

    /// The import library's path: `/IMPLIB`'s, or the output's with `.lib`.
    pub fn import_library(&self) -> Option<PathBuf> {
        (self.config.implib.clone()).or_else(|| {
            crate::output_paths::output_path(&self.config).map(|o| o.with_extension("lib"))
        })
    }

    /// A default library that is disallowed: LNK4098, about the object that
    /// says so if it came first, else the link's.
    pub fn say_default_library_clashes(&mut self) {
        for d in &self.disallowed {
            if !self.default_libs_seen.contains(&d.stem) {
                continue;
            }
            // (The library as the default library was named: 'MSVCRT'.)
            let named = match self.default_lib_names.get(&d.stem) {
                Some(named) if !d.named_after => named,
                _ => &d.given,
            };
            let warning = Diagnostic::warning(
                Code::DEFAULT_LIBRARY_CLASH,
                format!(
                    "default library '{named}' clashes with another C runtime in the link; /NODEFAULTLIB can leave one out"
                ),
            );
            self.errors.push(if d.named_after {
                warning.about(&d.by)
            } else {
                warning
            });
        }
    }

    /// Once symbols are unresolved, the libraries that may be why: each whose
    /// members are of another machine, LNK4272, as link.exe says it. (Every
    /// library was searched, its members of that machine passed over: only
    /// one that gave the link nothing is said, told by its first symbol's
    /// member. A machine link.exe doesn't know ends the link there.)
    pub fn say_libraries_for_other_machines(&mut self) -> Step {
        let target = self.config.machine.unwrap_or(Machine::DEFAULT);
        let gave: Set<u32> = self.files.iter().filter_map(|f| f.library).collect();
        for (k, library) in self.libraries.iter().enumerate() {
            if library.unread.is_some() || gave.contains(&crate::n32(k)) {
                continue;
            }
            let Some(m) = library_machine(library).filter(|&m| !target.searches(m)) else {
                continue;
            };
            // (ARM64EC's is known, though no image is made for it.)
            if Machine::of_coff(m).is_none() && m != turbonop_coff::Machine::ARM64EC {
                self.errors.push(Diagnostic::error(
                    Code::BAD_MACHINE,
                    format!("a library for machine 0x{:X}, which isn't known", m.0),
                ));
                return Err(Ended);
            }
            let warning = Diagnostic::warning(
                Code::LIBRARY_FOR_OTHER_MACHINE,
                format!(
                    "a library for {}, in a link for {}",
                    machine_name(m),
                    machine_name(target.coff())
                ),
            );
            (self.errors).push(warning.about_as_given(&library.path.display().to_string()));
        }
        Ok(())
    }

    /// The errors that end the link for all that is wrong with it, about its
    /// output (`a.exe : fatal error LNK1120: 2 undefined symbols`), given
    /// how many symbols are `unresolved`; or the warning that `/FORCE` makes
    /// the image all the same.
    pub fn say_summary(&mut self, unresolved: usize) {
        let output = self.output_name();
        let about_output = |e: Diagnostic| Diagnostic {
            source: output.clone(),
            ..e
        };
        let ended_unresolved = unresolved > 0 && !self.config.force_unresolved;
        // Mismatches end the link (LNK1319), unless unresolved symbols end it
        // first (LNK1120, as link.exe reports it: the LNK1319 only with
        // /FORCE:UNRESOLVED).
        if self.mismatches > 0 && !ended_unresolved {
            self.errors.push(about_output(Diagnostic::error(
                Code::MISMATCHES,
                format!(
                    "{} disagreements between objects (/FAILIFMISMATCH)",
                    self.mismatches
                ),
            )));
        }
        // (Not LNK1169 after LNK1120: link.exe stops at that.)
        if ended_unresolved {
            self.errors.push(about_output(Diagnostic::error(
                Code::UNDEFINED_SYMBOLS,
                format!("{unresolved} undefined symbols"),
            )));
        } else if (self.errors.iter())
            .any(|e| e.code == Some(Code::DUPLICATE_SYMBOL) && e.is_error())
        {
            self.errors.push(about_output(Diagnostic::error(
                Code::DUPLICATE_SYMBOLS,
                "no image made, because of the duplicate symbols above",
            )));
        }
        // (Only when the image is still made: no error ends the link.)
        if self.forced && !self.errors.iter().any(Diagnostic::is_error) {
            self.errors.push(about_output(Diagnostic::warning(
                Code::FORCED_IMAGE,
                "the image is made in spite of the errors, as /FORCE asks; it may not work",
            )));
        }
    }
}
