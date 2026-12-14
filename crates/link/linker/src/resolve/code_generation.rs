//! `/GL` objects, and the code generated for them.

use super::Linker;
use super::file::{File, FileKind, GlObject};
use super::global::{Def, Global, Globals, Referrer};
use super::input::LoadedKind;
use super::library::member_file;
use super::linker_symbols::SYNTHETIC;
use crate::config::Config;
use crate::diagnostic::{Code, Diagnostic};
use crate::index::GlobalId;
use crate::object::Object;
use std::path::{Path, PathBuf};

/// The link's link-time code generation (`ltcg.rs`'s), which resolution
/// drives: each `/GL` object as it loads, then the code for them all.
pub trait Ltcg {
    /// Opens the `/GL` object `data`, at `offset` in `path` (a library's
    /// member is opened in its library), to be the link's file `place`:
    /// returns a COFF object to stand in for it while symbols are resolved.
    ///
    /// # Errors
    ///
    /// When the back end can't be loaded or can't read the object.
    fn open(
        &mut self,
        config: &Config,
        place: u32,
        path: &Path,
        offset: u64,
        data: &'static [u8],
    ) -> Result<&'static [u8], String>;

    /// Generates code for the `/GL` objects, from the link as resolved.
    ///
    /// # Errors
    ///
    /// When code generation fails.
    fn generate(&mut self, link: &LtcgView<'_>) -> Result<GeneratedCode, Vec<Diagnostic>>;
}

/// The code generated for the `/GL` objects ([`Ltcg::generate`]).
#[derive(Clone, Debug, Default)]
pub struct GeneratedCode {
    /// The COFF object.
    pub coff: &'static [u8],
    /// For each of its symbol records, the place (in `link.files`) of the
    /// `/GL` object its definition came from, if one did (an empty
    /// list: none known).
    pub places: Vec<Option<u32>>,
    /// Its sections (by index, 0-based) whose address the back end says
    /// is taken: the data `/OPT:ICF` must keep apart. The rest of its
    /// read-only data may fold (an empty list: none known, none folds).
    pub address_taken: Vec<bool>,
}

/// The link as resolved before code generation, for [`Ltcg::generate`].
pub struct LtcgView<'a> {
    /// The files (the stand-ins are those [`Ltcg::open`] made).
    pub files: &'a [File],
    /// The globals.
    pub globals: &'a Globals,
    /// Each name's global.
    pub names: &'a crate::global_names::GlobalNames,
    /// The entry point's global.
    pub entry: Option<GlobalId>,
    /// The configuration, the objects' directives in it.
    pub config: &'a Config,
}

/// The generated code's file name, as link.exe names it.
pub const LTCG_FILE: &str = "* CIL library *(* CIL module *)";

impl Linker {
    /// A `/GL` object, loaded: opened by the link's [`Ltcg`], its stand-in
    /// added in its place.
    pub fn add_il(&mut self, name: String, data: &'static [u8], path: Option<PathBuf>) {
        let place = crate::n32(self.files.len());
        let (file, offset) = match (self.loading_from, self.loading_member) {
            (Some(lib), Some(member)) => {
                // (The member's file: the library's, or a thin library's
                // member's own.)
                let library = &self.libraries[lib as usize];
                let at = library.path.display().to_string();
                library
                    .archive
                    .member_at_offset(member)
                    .map_or((library.path.clone(), 0), |m| {
                        member_file(&library.archive, &at, &m)
                    })
            }
            _ => (path.unwrap_or_else(|| PathBuf::from(&name)), 0),
        };
        let Some(ltcg) = self.ltcg.as_mut() else {
            let why = if self.generated {
                "found after the code was generated"
            } else {
                "but link-time code generation isn't available here"
            };
            self.errors.push(
                Diagnostic::error(
                    Code::CODE_GENERATION_FAILED,
                    format!("an LTCG (/GL) object, {why}"),
                )
                .about(&name),
            );
            return;
        };
        let machine = data
            .get(6..8)
            .map_or(0, |m| u16::from_le_bytes([m[0], m[1]]));
        if ![0, turbonop_coff::Machine::AMD64.0].contains(&machine) {
            self.errors.push(
                Diagnostic::error(Code::CODE_GENERATION_FAILED,
                    format!(
                        "an LTCG (/GL) object for {}: link-time code generation is only for x64 yet",
                        crate::config::machine_name(turbonop_coff::Machine(machine))
                    ),
                )
                .about(&name),
            );
            return;
        }
        let stand_in = ltcg
            .open(&self.config, place, &file, offset, data)
            .and_then(|b| {
                Object::parse(b).map_err(|e| format!("{name}: its stand-in: {}", e.message))
            });
        match stand_in {
            Ok(object) => {
                // (The options it would change the code of, said once.)
                for option in std::mem::take(&mut self.config.unsaid.ltcg) {
                    self.errors.push(Diagnostic::warning(None,
                        format!(
                            "'{option}' is not supported yet, so it has no effect on the /GL objects' code"
                        ),
                    ));
                }
                if self.stand_ins.is_empty() && !self.config.ltcg {
                    // As link.exe restarts such a link with /LTCG, and
                    // says so (on its output, with no number).
                    crate::say(&format!(
                        "{name} : compiled with /GL, so the link starts over with /LTCG; give /LTCG to save that time"
                    ));
                }
                self.stand_ins.push(place);
                self.config
                    .machine
                    .get_or_insert(crate::config::Machine::X64);
                self.add_file(name, LoadedKind::Object(object));
            }
            Err(m) => self
                .errors
                .push(Diagnostic::error(Code::CODE_GENERATION_FAILED, m)),
        }
    }

    /// Whether the link ends at a symbol nothing defines, before any code is
    /// generated: what the objects refer to, `/GL` or not, as link.exe looks
    /// at it then. (Not what the linker itself defines later.)
    pub fn ends_before_code(&self, entry: Option<GlobalId>) -> bool {
        let undefined = |g: &Global| {
            g.def == Def::Undefined
                && g.referenced_by.is_some()
                && !g.optional
                && !g.alias_only
                && g.weak.is_none()
        };
        let defined_later = |g: &Global| {
            SYNTHETIC
                .iter()
                .any(|name| self.config.symbol(name)[..] == *g.name)
                || g.name
                    .strip_prefix(b"__imp_")
                    .and_then(|x| self.names.get(x))
                    .is_some_and(|x| {
                        let x = &self.globals[x];
                        x.def != Def::Undefined || x.weak.is_some()
                    })
        };
        let entry_undefined = entry.is_some_and(|entry| undefined(&self.globals[entry]));
        entry_undefined
            || (!self.config.force_unresolved
                && self
                    .globals
                    .iter()
                    .any(|g| undefined(g) && !defined_later(g)))
    }

    /// Code generation, once the search is over: the stand-ins leave the
    /// link, the generated object joins it first (where link.exe lays it
    /// out), and the libraries are searched for what it refers to.
    pub fn generate_code(&mut self, entry: Option<GlobalId>) {
        let Some(mut ltcg) = self.ltcg.take() else {
            return;
        };
        self.generated = true;
        if self.errors.iter().any(Diagnostic::is_error) {
            return;
        }
        crate::link_is_long();
        let view = LtcgView {
            files: &self.files,
            globals: &self.globals,
            names: &self.names,
            entry,
            config: &self.config,
        };
        let code = ltcg.generate(&view);
        // (The back end is done with: released.)
        drop(ltcg);
        let object = match code.and_then(|code| {
            Object::parse(code.coff).map(|o| (o, code)).map_err(|e| {
                vec![Diagnostic::error(
                    Code::CODE_GENERATION_FAILED,
                    format!("the generated code: {}", e.message),
                )]
            })
        }) {
            Ok((o, code)) => {
                self.ltcg_address_taken = code.address_taken;
                // (What the map names each generated symbol's object by, and
                // whose module each section is in the PDB's.)
                let mut of_file = vec![None; self.files.len()];
                for (k, &f) in self.stand_ins.iter().enumerate() {
                    of_file[f as usize] = Some(crate::n32(k));
                }
                self.ltcg_origins = code
                    .places
                    .iter()
                    .map(|&p| of_file.get(p? as usize).copied().flatten())
                    .collect();
                o
            }
            Err(mut e) => {
                self.errors.append(&mut e);
                return;
            }
        };
        // What the stand-ins defined is dropped until the generated object
        // defines it (what it leaves out isn't looked for again, as
        // link.exe doesn't), and what only they referred to is no longer
        // wanted.
        let mut stand_in = vec![false; self.files.len()];
        for &f in &self.stand_ins {
            stand_in[f as usize] = true;
        }
        let gone = |f: u32| stand_in.get(f as usize).copied().unwrap_or(false);
        for g in &mut self.globals {
            match g.def {
                Def::Section { file, .. } | Def::Common { file, .. } if gone(file) => {
                    g.def = Def::Dropped;
                }
                _ => {}
            }
            if g.referenced_by.of_file().is_some_and(gone) {
                g.referenced_by = Referrer::NONE;
            }
            if g.weak.is_some_and(|(f, _, _)| gone(f)) {
                g.weak = None;
            }
        }
        // The generated object, then the files in their order, without the
        // stand-ins.
        let generated = self.files.len();
        self.loading_from = None;
        self.loading_member = None;
        self.add(LTCG_FILE.to_owned(), LoadedKind::Object(object));
        let mut new_place = vec![None; self.files.len()];
        new_place[generated] = Some(0);
        let mut next = 1;
        for (f, place) in new_place.iter_mut().enumerate().take(generated) {
            if !stand_in[f] {
                *place = Some(next);
                next += 1;
            }
        }
        self.ltcg_objects = self
            .stand_ins
            .iter()
            .map(|&f| GlObject {
                name: self.files[f as usize].name.clone(),
                library: self.files[f as usize].library,
                member: self.files[f as usize].member,
                // (The kept files before it are numbered 1 to `after`.)
                after: new_place[..f as usize]
                    .iter()
                    .rev()
                    .find_map(|&p| p)
                    .unwrap_or(0),
            })
            .collect();
        // (The export object's place: as many of the files left before it.)
        self.export_object_at = 1 + crate::n32(
            stand_in
                .iter()
                .take(self.export_object_at as usize)
                .filter(|&&s| !s)
                .count(),
        );
        self.renumber_files(&new_place);
        self.ltcg_join = crate::n32(self.files.len());
        self.stand_ins.clear();
        // What the files left refer to is wanted (by the first of them to
        // name it), as are the command line's names.
        for (place, file) in self.files.iter().enumerate() {
            if let FileKind::Object { globals, .. } = &file.kind {
                for &g in globals.iter().flatten() {
                    if self.globals[g].referenced_by.of_file().is_none() {
                        self.globals[g].referenced_by = Referrer::file(crate::n32(place));
                    }
                }
            }
        }
        self.want_named(entry);
        self.pending = self.globals.places().collect();
        self.forget_lookups();
        self.search_libraries();
    }

    /// Moves each file `f` to `new_place[f]` (none: it leaves the link),
    /// and what refers to it with it.
    fn renumber_files(&mut self, new_place: &[Option<u32>]) {
        // (Nothing is left that refers to one that leaves.)
        let at = |f: u32| {
            new_place
                .get(f as usize)
                .copied()
                .flatten()
                .unwrap_or(u32::MAX)
        };
        for g in &mut self.globals {
            match &mut g.def {
                Def::Section { file, .. }
                | Def::Common { file, .. }
                | Def::ImportAddress(file)
                | Def::ImportThunk(file) => *file = at(*file),
                _ => {}
            }
            if let Some(f) = g.referenced_by.of_file() {
                g.referenced_by = Referrer::file(at(f));
            }
            if let Some((f, _, _)) = &mut g.weak {
                *f = at(*f);
            }
        }
        let mut files: Vec<Option<File>> = std::mem::take(&mut self.files)
            .into_iter()
            .map(Some)
            .collect();
        let mut order: Vec<(u32, usize)> = new_place
            .iter()
            .enumerate()
            .filter_map(|(f, &p)| Some((p?, f)))
            .collect();
        order.sort_unstable();
        self.files = order
            .into_iter()
            .filter_map(|(_, f)| files[f].take())
            .collect();
    }
}
