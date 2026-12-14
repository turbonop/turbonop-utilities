//! Finding the inputs and reading them.

use crate::diagnostic::{Code, Diagnostic};
use crate::object::Object;
use crate::paths::{InputKind, identify};
use std::path::{Path, PathBuf};
use turbonop_coff_object::import_object::ImportObject;

/// `path`'s bytes, for the rest of the process (inputs are never let go:
/// what refers to them lives as long; see [`crate::inputs`]).
pub(super) fn map(path: &Path) -> std::io::Result<&'static [u8]> {
    crate::inputs::read(path)
}

/// The file the command line's input `path` is: as named, or else where
/// libraries are looked for (`kernel32.lib`), in each `/LIBPATH` and then in
/// `LIB`'s directories. As named if there is none.
pub fn find_input(path: &str, lib_paths: &[PathBuf], lib_env: &[PathBuf]) -> PathBuf {
    let named = PathBuf::from(path);
    if named.is_file() || named.is_absolute() {
        return named;
    }
    (lib_paths.iter().chain(lib_env))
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
