//! Why an image's references couldn't be found.

use std::fmt;

/// Why an image's references couldn't be found.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The image is of a format whose references aren't read.
    Format,
    /// Its code is for a machine whose references aren't read: which.
    Machine(String),
    /// Its debug information couldn't be read.
    Debug(turbonop_core::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Format => f.write_str(
                "cross-references are of PE, ELF, Mach-O, and WebAssembly images, so far",
            ),
            Error::Machine(name) => write!(f, "no cross-references for {name}"),
            Error::Debug(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Debug(error) => Some(error),
            _ => None,
        }
    }
}
