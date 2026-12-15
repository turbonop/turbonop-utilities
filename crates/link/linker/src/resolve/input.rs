//! Finding the inputs and reading them.

use super::{Linker, Step};
use crate::diagnostic::{Code, Diagnostic};
use crate::object::Object;
use crate::paths::{InputKind, identify};
use std::path::{Path, PathBuf};
use turbonop_coff_object::import_object::ImportObject;
use turbonop_hash::Set;

/// `path`'s bytes, for the rest of the process (inputs are never let go:
/// what refers to them lives as long; see [`crate::inputs`]).
pub(super) fn map(path: &Path) -> std::io::Result<&'static [u8]> {
    crate::inputs::read(path)
}

/// LNK1181: the input `path` (as named) can't be read.
pub(super) fn cannot_open_input(path: &str) -> Diagnostic {
    Diagnostic::error(
        Code::CANNOT_OPEN_INPUT,
        format!("cannot open input file '{path}'"),
    )
}

/// The file the command line's input `path` is: as named, or else where
/// libraries are looked for (`kernel32.lib`), in each `/LIBPATH` and then in
/// `LIB`'s directories. As named if there is none.
pub fn find_input(path: &str, lib_paths: &[PathBuf], lib_directories: &[PathBuf]) -> PathBuf {
    let named = PathBuf::from(path);
    if named.is_file() || named.is_absolute() {
        return named;
    }
    (lib_paths.iter().chain(lib_directories))
        .map(|directory| directory.join(path))
        .find(|p| p.is_file())
        .unwrap_or(named)
}

/// A command-line input, read.
// (Nearly every input is an object: the others' room is nothing, and a box
// for each object would be an allocation.)
#[allow(clippy::large_enum_variant)]
pub(super) enum Input {
    /// An object or import object, and its full path as shown (for
    /// LNK4042).
    Loaded(LoadedKind, String),
    /// A library (searched later), found here.
    Library(PathBuf),
    /// A compiled resource file.
    Resources(&'static [u8]),
}

/// What a loaded input is.
#[derive(Debug)]
pub enum LoadedKind {
    /// A COFF object.
    Object(Object),
    /// An import object.
    Import(ImportObject<'static>),
    /// A `/GL` object (the file it's in, if it is a command-line input).
    Il {
        /// Its bytes.
        data: &'static [u8],
        /// Its file, as found (a member's is its library's).
        path: Option<PathBuf>,
    },
}

/// Reads an object or import object.
pub(super) fn load(data: &'static [u8], name: &str) -> Result<LoadedKind, Diagnostic> {
    let corrupt = |m: String| Diagnostic::error(Code::UNKNOWN_FILE_KIND, m).about(name);
    match identify(data) {
        InputKind::Import => ImportObject::parse(data)
            .map(LoadedKind::Import)
            .map_err(|e| corrupt(format!("invalid import object: {e}"))),
        InputKind::Object => Object::parse(data)
            .map(LoadedKind::Object)
            .map_err(|e| Diagnostic::error(e.code, e.message).about(name)),
        InputKind::Ltcg => Ok(LoadedKind::Il { data, path: None }),
        _ => Err(corrupt(
            "not a file of a known kind, or a damaged one".to_owned(),
        )),
    }
}

/// An input of the command line, as read: its name there, and the path it
/// was found at with what is there.
pub(super) type ReadInput = (String, Result<(PathBuf, Input), Diagnostic>);

impl Linker {
    /// Reads the command line's inputs, on every processor: its objects are
    /// parsed, its libraries only told from them.
    pub fn read_inputs(&self) -> Vec<ReadInput> {
        let inputs = self.config.inputs.clone();
        let (lib_paths, lib_directories) = (&self.config.lib_paths, &self.lib_directories);
        let read = turbonop_par::map_balanced(&inputs, 1, |path| {
            let p = find_input(path, lib_paths, lib_directories);
            let data = map(&p).map_err(|_| cannot_open_input(path))?;
            let opened = p.clone();
            let input = match identify(data) {
                InputKind::Library => Input::Library(p),
                InputKind::Resources => Input::Resources(data),
                _ => {
                    // (Its full path here, on every core: a call to the
                    // file system each.)
                    let full = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                    let shown = full.display().to_string();
                    let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown).to_owned();
                    Input::Loaded(
                        match load(data, path)? {
                            LoadedKind::Il { data, .. } => LoadedKind::Il {
                                data,
                                path: Some(p),
                            },
                            kind => kind,
                        },
                        shown,
                    )
                }
            };
            Ok((opened, input))
        });
        inputs.into_iter().zip(read).collect()
    }

    /// Makes room for the objects' names at once, rather than growing to it:
    /// a bound, from their external symbols, that touches no memory.
    pub fn reserve_names(&mut self, read: &[ReadInput]) {
        let externals: usize = read
            .iter()
            .map(|(_, r)| match r {
                Ok((_, Input::Loaded(LoadedKind::Object(o), _))) => o.hashes.len(),
                _ => 0,
            })
            .sum();
        self.globals.reserve(externals);
        self.hashes.reserve(externals);
        self.names.reserve(externals);
        self.pending.reserve(externals);
    }

    /// The target machine, if `/MACHINE` doesn't give it: the first object's
    /// (or import's), which decides how the linker's own names are decorated
    /// (x86's `___ImageBase`). Ends the link if an option can't be used with
    /// it.
    pub fn settle_machine(&mut self, read: &[ReadInput]) -> Step {
        if self.config.machine.is_none() {
            self.config.machine = read
                .iter()
                .find_map(|(_, r)| match r {
                    Ok((_, Input::Loaded(LoadedKind::Object(o), _))) => Some(o.machine),
                    Ok((_, Input::Loaded(LoadedKind::Import(i), _))) => Some(i.machine),
                    _ => None,
                })
                // (ARM64EC's alone is an error, said when it's added.)
                .filter(|&m| {
                    m != turbonop_coff::Machine::UNKNOWN && m != turbonop_coff::Machine::ARM64EC
                })
                .and_then(crate::config::Machine::of_coff);
        }
        // `/SUBSYSTEM`'s version too low for that machine: LNK4010, the default
        // assumed, whatever else is wrong.
        if let Some(m) = self.config.settle_subsystem_version() {
            self.errors
                .push(Diagnostic::warning(Code::BAD_SUBSYSTEM_VERSION, m));
        }
        // (Where link.exe refuses an option the machine rules out: once the
        // first object says the machine, before the inputs after it.)
        let first_object = read
            .iter()
            .find(|(_, r)| !matches!(r, Ok((_, Input::Library(_) | Input::Resources(_)))));
        if matches!(first_object, Some((_, Ok(_)))) {
            self.stop_at(crate::loading::refused_option(&self.config))?;
        }
        Ok(())
    }

    /// Adds the inputs read to the link, in order: the objects' symbols
    /// (an object named twice is taken once: link.exe's LNK4042), and the
    /// libraries, to be searched, or all of each that `/WHOLEARCHIVE` takes.
    pub fn add_inputs(&mut self, read: Vec<ReadInput>) {
        let mut objects_seen: Set<String> = Set::default();
        for (path, r) in read {
            // (Noted for a repro case, in the command line's order, as found.)
            let r = r.map(|(opened, input)| {
                let found = opened.display().to_string();
                if let Some(reads) = &self.config.found.reads {
                    reads.note(crate::reads::Read::Input { path: opened });
                }
                (found, input)
            });
            match r {
                Ok((found, Input::Loaded(kind, shown))) => {
                    if !objects_seen.insert(shown.to_ascii_lowercase()) {
                        self.errors.push(
                            Diagnostic::warning(
                                Code::OBJECT_TWICE,
                                "given more than once; taken once",
                            )
                            .about_as_given(&found),
                        );
                        continue;
                    }
                    self.add(path, kind);
                }
                Ok((_, Input::Library(p))) => {
                    if let Some(lib) = self.add_library(p)
                        && self.whole(&path, lib)
                    {
                        self.load_whole(lib);
                    }
                }
                Ok((_, Input::Resources(data))) => self.resources.push((path, data)),
                Err(e) => self.errors.push(e),
            }
        }
    }
}
