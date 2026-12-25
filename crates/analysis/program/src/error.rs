//! Why a program couldn't be opened or analyzed.

use std::fmt;
use std::path::PathBuf;

use turbonop_program_model::model::Unsupported;

/// Why a program couldn't be opened or analyzed. Each names the file it is
/// about; as text, it reads `path: what` (as the command line prints it).
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A file couldn't be read.
    Io {
        /// The file.
        path: PathBuf,
        /// Why.
        error: std::io::Error,
    },
    /// A file isn't what it should be (or its debug information couldn't
    /// be read).
    Format {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        error: turbonop_core::Error,
    },
    /// The image can't be analyzed (managed code; a `/DEBUG:FASTLINK`
    /// PDB; debug information of another image).
    Unsupported {
        /// The image.
        path: PathBuf,
        /// Why.
        why: Unsupported,
    },
    /// No debug information that matches the image was found.
    NoDebug {
        /// The image.
        path: PathBuf,
        /// What it would be: `PDB` for a PE image.
        what: &'static str,
        /// What was tried, and why each didn't do (empty: the image names
        /// none).
        tried: Vec<String>,
    },
    /// A file given as a linker's map or a source map isn't one.
    NotAMap {
        /// The file.
        path: PathBuf,
        /// Why.
        why: String,
    },
    /// What refers to what couldn't be found.
    References {
        /// The image.
        path: PathBuf,
        /// Why.
        why: turbonop_references::xref::Error,
    },
    /// No datum (or no one datum) has the name asked for.
    NoDatum {
        /// The image.
        path: PathBuf,
        /// That, as text.
        why: String,
    },
    /// The name asked for is code's, not data's.
    IsCode {
        /// The image.
        path: PathBuf,
        /// The name.
        name: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { path, error } => write!(f, "{}: {error}", path.display()),
            Error::Format { path, error } => {
                write!(f, "{}: ", path.display())?;
                match error.what {
                    turbonop_image::STATIC_LIBRARY => f.write_str(
                        "a static library with no object in it that is read (an import library, a thin one, or one of a compiler's intermediate language)",
                    ),
                    turbonop_image::PDB => {
                        f.write_str("a PDB, not an image: give the image it was written with")
                    }
                    turbonop_pe_image::PE_IMAGE => f.write_str(
                        "not a PE image: an MS-DOS, NE, LE, or LX executable (which `hexcavator info` and `dump` read), or a damaged one",
                    ),
                    turbonop_image::UNKNOWN_FORMAT => f.write_str(
                        "not an image or object of a format that is read (PE, ELF, Mach-O, WebAssembly, COFF)",
                    ),
                    _ => error.fmt(f),
                }
            }
            Error::Unsupported { path, why } => write!(f, "{}: {why}", path.display()),
            Error::References { path, why } => write!(f, "{}: {why}", path.display()),
            Error::NotAMap { path, why } => write!(f, "{}: {why}", path.display()),
            Error::NoDebug { path, what, tried } if tried.is_empty() => write!(
                f,
                "{}: the image has no debug information and names no {}; give one with --debug",
                path.display(),
                if *what == "PDB" { what } else { "file of it" },
            ),
            Error::NoDebug { path, what, tried } => write!(
                f,
                "{}: no matching {what} found; tried {}; give one with --debug",
                path.display(),
                tried.join(", ")
            ),
            Error::NoDatum { path, why } => write!(f, "{}: {why}", path.display()),
            Error::IsCode { path, name } => write!(
                f,
                "{}: '{name}' is code, not data: disassemble it instead",
                path.display()
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { error, .. } => Some(error),
            Error::Format { error, .. } => Some(error),
            Error::References { why, .. } => Some(why),
            _ => None,
        }
    }
}

/// For callers that report errors as text.
impl From<Error> for String {
    fn from(e: Error) -> String {
        e.to_string()
    }
}

impl Error {
    /// Of [`Error::NoDebug`]: what was found that didn't do (another
    /// build's, a damaged one), and the servers that didn't answer, each
    /// with why; not the places that have nothing.
    pub fn refused(&self) -> Option<String> {
        let Error::NoDebug { tried, .. } = self else {
            return None;
        };
        let has_none = |t: &str| t.ends_with("(not found)") || t.ends_with("(not there)");
        let refused: Vec<&str> = tried
            .iter()
            .map(String::as_str)
            .filter(|t| !has_none(t))
            .collect();
        (!refused.is_empty()).then(|| refused.join(", "))
    }

    pub(crate) fn not_a_map(path: &std::path::Path, why: impl Into<String>) -> Error {
        Error::NotAMap {
            path: path.to_path_buf(),
            why: why.into(),
        }
    }

    /// The file at `path` couldn't be read, for `map_err`.
    pub fn io(path: &std::path::Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
        move |error| Error::Io {
            path: path.to_path_buf(),
            error,
        }
    }

    /// The file at `path` isn't what it should be, for `map_err`.
    pub fn format(path: &std::path::Path) -> impl FnOnce(turbonop_core::Error) -> Error + '_ {
        move |error| Error::Format {
            path: path.to_path_buf(),
            error,
        }
    }
}
