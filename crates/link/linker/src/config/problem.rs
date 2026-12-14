//! What can be wrong with an option.

use super::PAGE;
use crate::diagnostic::{Code, Diagnostic};

/// Something the command line's reading says, to report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OptionProblem {
    /// An option `link.exe` doesn't know (LNK4044: ignored).
    Unknown(String),
    /// An option `link.exe` knows that turbonop-link doesn't do yet.
    NotYet(String),
    /// An option turbonop-link accepts and has no use for (it means nothing
    /// for a native user-mode image, or only to `link.exe`'s internals).
    Ignored(String),
    /// A bad value (`link.exe` stops: LNK1117 and others).
    Bad(String),
    /// An option (as given) that needs a value and has none (`link.exe`
    /// stops: LNK1146).
    Missing(String),
    /// What says all of itself: an error the reading stops at, or a warning
    /// (the option is then ignored, or its value).
    Said(Diagnostic),
}

impl OptionProblem {
    /// An error that the reading stops at.
    pub fn error(code: Code, message: impl Into<String>) -> OptionProblem {
        OptionProblem::Said(Diagnostic::error(code, message))
    }

    /// A warning.
    pub fn warning(code: Code, message: impl Into<String>) -> OptionProblem {
        OptionProblem::Said(Diagnostic::warning(code, message))
    }

    /// What the linker says of it, if anything.
    pub fn message(&self) -> Option<Diagnostic> {
        Some(match self {
            OptionProblem::Unknown(o) => Diagnostic::warning(
                Code::UNKNOWN_OPTION,
                format!("unknown option '{o}', skipped"),
            ),
            OptionProblem::NotYet(o) => {
                Diagnostic::error(None, format!("'{o}' is not supported yet"))
            }
            OptionProblem::Ignored(_) => return None,
            OptionProblem::Bad(m) => Diagnostic::error(Code::OPTION_SYNTAX, m.clone()),
            OptionProblem::Missing(o) => Diagnostic::error(
                Code::MISSING_VALUE,
                format!("a value is missing for option '{o}'"),
            ),
            OptionProblem::Said(d) => d.clone(),
        })
    }

    /// Whether nothing after it is read (as link.exe stops at it); another
    /// error ends the link when the whole command line is read.
    pub fn stops(&self) -> bool {
        match self {
            OptionProblem::Bad(_) | OptionProblem::Missing(_) => true,
            OptionProblem::Said(d) => d.is_error(),
            OptionProblem::Unknown(_) | OptionProblem::NotYet(_) | OptionProblem::Ignored(_) => {
                false
            }
        }
    }
}

/// LNK4226's message: `align`, `/ALIGN`'s or `/SECTION`'s, is more than
/// Windows maps sections by.
pub fn alignment_past_a_page(align: u32) -> String {
    format!(
        "an alignment of {align} is more than a page ({PAGE}): Windows may refuse to load the image"
    )
}
