//! Why the back end couldn't be used.

use std::fmt;
use std::path::PathBuf;

/// Why the back end couldn't be used, or failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// This isn't Windows x64.
    Unavailable,
    /// The DLL can't be loaded (Windows's error).
    NotLoaded { path: PathBuf, error: u32 },
    /// The DLL isn't the back end: it lacks its entry point.
    NotTheBackEnd { path: PathBuf },
    /// The method (or function) `what` failed, with `result`, or gave
    /// nothing.
    Failed { what: &'static str, result: i32 },
    /// `cause`, after the back end said `messages` things.
    Said { cause: Box<Error>, messages: usize },
    /// `cause`, of the object `path`.
    InObject { path: PathBuf, cause: Box<Error> },
    /// What the back end gave doesn't add up.
    Unexpected(String),
    /// The generated object is past what a COFF file can hold.
    TooLarge(&'static str),
    /// No object was opened.
    NoObjects,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unavailable => {
                f.write_str("link-time code generation needs Windows x64 (the compiler's back end)")
            }
            Error::NotLoaded { path, error } => {
                write!(f, "{}: can't load (error {error})", path.display())
            }
            Error::NotTheBackEnd { path } => {
                write!(f, "{}: no DllGetObjHandler", path.display())
            }
            Error::Failed { what, result } => write!(f, "the back end's {what}: {result:#x}"),
            Error::Said { cause, messages: 0 } => cause.fmt(f),
            Error::Said { cause, messages: 1 } => write!(f, "{cause} (its message above)"),
            Error::Said { cause, messages } => write!(f, "{cause} (its {messages} messages above)"),
            Error::InObject { path, cause } => write!(f, "{}: {cause}", path.display()),
            Error::Unexpected(what) => write!(f, "the generated code: {what}"),
            Error::TooLarge(what) => f.write_str(what),
            Error::NoObjects => f.write_str("no /GL objects"),
        }
    }
}

impl std::error::Error for Error {}
