//! Why two files couldn't be compared.

use std::fmt;

use turbonop_image::Format;

/// Why two files couldn't be compared.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// One of them (or its debug information, or its map) couldn't be read.
    Program(turbonop_program::Error),
    /// One is a PDB, and the other isn't.
    PdbAndNot,
    /// They are images of different formats.
    Formats(Format, Format),
    /// One is a linked image, and the other an object, or a dump.
    Kinds,
    /// A linker's map was given for an image that isn't PE.
    MapNotOfPe,
    /// [`Options::only`](crate::Options::only) names a part that the
    /// comparison doesn't have.
    NoPart {
        /// That name.
        part: String,
        /// The parts it has.
        known: Vec<String>,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Program(error) => error.fmt(f),
            Error::PdbAndNot => {
                f.write_str("one is a PDB and the other isn't: compare like with like")
            }
            Error::Formats(a, b) => write!(
                f,
                "one is {} and the other {}: compare images of one format",
                a.name(),
                b.name()
            ),
            Error::Kinds => f.write_str(
                "one is an object, or a dump, and the other isn't: compare like with like",
            ),
            Error::MapNotOfPe => f.write_str(
                "--map and --base-map are for PE images: other formats have their own symbols",
            ),
            Error::NoPart { part, known } => write!(
                f,
                "--only: no part '{part}' (the parts are {})",
                known.join(", ")
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Program(error) => Some(error),
            _ => None,
        }
    }
}

impl From<turbonop_program::Error> for Error {
    fn from(error: turbonop_program::Error) -> Self {
        Error::Program(error)
    }
}

/// For callers that report errors as text.
impl From<Error> for String {
    fn from(error: Error) -> String {
        error.to_string()
    }
}
