//! Why a file couldn't be dumped.

use std::fmt;
use std::path::Path;

/// Why a file couldn't be dumped. Each names the file it is about, as it
/// was given (a library's member as `library(member)`).
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// It couldn't be read, or its debug information found.
    Program(turbonop_program::Error),
    /// It is damaged.
    Damaged {
        /// The file.
        file: String,
        /// What is wrong.
        error: turbonop_core::Error,
    },
    /// It is of no kind that is dumped.
    Unrecognized {
        /// The file.
        file: String,
    },
    /// The debug information found is a PDB, not DWARF.
    IsPdb {
        /// The PDB.
        file: String,
    },
    /// It is neither a PDB, nor an image that could have one.
    NotAPdb {
        /// The file.
        file: String,
        /// Why it is no image.
        error: turbonop_core::Error,
    },
    /// It, or the image's debug information, is a portable PDB, which has
    /// none of a PDB's parts.
    PortablePdb {
        /// The portable PDB.
        file: String,
    },
    /// The image's debug information isn't a PDB.
    DebugNotAPdb {
        /// The image.
        file: String,
        /// Where its debug information is.
        debug: String,
    },
    /// An address is in none of the image's sections.
    NoSection {
        /// The file.
        file: String,
        /// The address, relative to the image's base.
        address: u32,
    },
    /// It is neither an LTCG object nor a library.
    NotLtcg {
        /// The file.
        file: String,
    },
    /// It is neither a .NET assembly nor a portable PDB.
    NotManaged {
        /// The file.
        file: String,
    },
    /// It is a program compiled ahead of time without its IL, and what was
    /// asked for is what only an assembly has.
    NativeAot {
        /// The file.
        file: String,
    },
    /// The library has no LTCG objects.
    NoLtcgMembers {
        /// The library.
        file: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Program(error) => error.fmt(f),
            Error::Damaged { file, error }
                if error.what == turbonop_debuginfo::dwarf_backend::NO_DWARF =>
            {
                write!(f, "{file}: it has no DWARF")
            }
            // (In the same words as the other commands: a PDB, say.)
            Error::Damaged { file, error } => {
                turbonop_program::Error::format(Path::new(file))(*error).fmt(f)
            }
            Error::Unrecognized { file } => write!(f, "{file}: unrecognized file format"),
            Error::IsPdb { file } => write!(f, "{file}: a PDB (see hexcavator dump pdb)"),
            Error::NotAPdb { file, error } => {
                write!(f, "{file}: not a PDB, nor an image: {error}")
            }
            Error::PortablePdb { file } => {
                write!(f, "{file}: a portable PDB (see hexcavator dump dotnet)")
            }
            Error::DebugNotAPdb { file, debug } => write!(
                f,
                "{file}: its debug information ({debug}) isn't a PDB (hexcavator dump dwarf reads DWARF)"
            ),
            Error::NoSection { file, address } => {
                write!(f, "{file}: {address:#x} is in none of the image's sections")
            }
            Error::NotLtcg { file } => write!(
                f,
                "{file}: not an LTCG object (one compiled with /GL) or a library of them"
            ),
            Error::NativeAot { file } => {
                write!(
                    f,
                    "{file} is compiled ahead of time (Native AOT): it has no IL, no tables of metadata, and no portable PDB; --tables shows its types, --native its functions"
                )
            }
            Error::NotManaged { file } => {
                write!(
                    f,
                    "{file}: not a .NET assembly or module, nor a portable PDB"
                )
            }
            Error::NoLtcgMembers { file } => {
                write!(f, "{file}: the library has no LTCG (/GL) objects")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Program(error) => Some(error),
            Error::Damaged { error, .. } | Error::NotAPdb { error, .. } => Some(error),
            _ => None,
        }
    }
}

impl From<turbonop_program::Error> for Error {
    fn from(error: turbonop_program::Error) -> Self {
        Error::Program(error)
    }
}

impl Error {
    /// `file` is damaged, for `map_err`.
    pub(crate) fn damaged(file: &str) -> impl FnOnce(turbonop_core::Error) -> Error + '_ {
        move |error| Error::Damaged {
            file: file.to_string(),
            error,
        }
    }

    /// `file` couldn't be read, for `map_err`.
    pub(crate) fn io(file: &str) -> impl FnOnce(std::io::Error) -> Error + '_ {
        move |error| turbonop_program::Error::io(std::path::Path::new(file))(error).into()
    }
}
