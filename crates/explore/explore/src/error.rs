//! Why a question has no answer.

use std::fmt;

/// Why a question has no answer.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The request can't be answered of any program (a query that isn't
    /// one, say): what is wrong with it.
    Request(String),
    /// The program couldn't be read, or lacks what the answer needs.
    Program(turbonop_program::Error),
    /// The program's dependencies couldn't be looked for.
    Dependencies(turbonop_deps::Error),
    /// A saved graph of dependencies couldn't be read: which, and why.
    Saved(String),
    /// The program has nothing the request asks for: that, as text.
    NotFound(String),
    /// What was asked for couldn't be written.
    Write(std::io::Error),
    /// The session was cancelled.
    Cancelled,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Request(why) | Error::NotFound(why) | Error::Saved(why) => f.write_str(why),
            Error::Program(e) => e.fmt(f),
            Error::Dependencies(e) => e.fmt(f),
            Error::Write(e) => e.fmt(f),
            Error::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Program(e) => Some(e),
            Error::Dependencies(e) => Some(e),
            Error::Write(e) => Some(e),
            _ => None,
        }
    }
}

impl From<turbonop_program::Error> for Error {
    fn from(e: turbonop_program::Error) -> Self {
        Error::Program(e)
    }
}

impl From<turbonop_deps::Error> for Error {
    fn from(e: turbonop_deps::Error) -> Self {
        match e {
            turbonop_deps::Error::Order(why) => Error::Request(why),
            e => Error::Dependencies(e),
        }
    }
}

impl Error {
    /// It as text, for an answer that names `path` beside it: without that
    /// at its start.
    #[must_use]
    pub fn of(&self, path: &std::path::Path) -> String {
        let text = self.to_string();
        match text.strip_prefix(&format!("{}: ", path.display())) {
            Some(why) => why.to_string(),
            None => text,
        }
    }

    /// `error`, in the debug information of the program `opened` read.
    pub(crate) fn unread(
        opened: &turbonop_program::Opened,
    ) -> impl Fn(turbonop_core::Error) -> Error + '_ {
        |error| {
            Error::Program(turbonop_program::Error::Format {
                path: opened.debug_path().to_path_buf(),
                error,
            })
        }
    }
}
