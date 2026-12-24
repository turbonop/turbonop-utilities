//! The same question asked of several files.

use std::path::PathBuf;

use serde::Serialize;

/// The answers of several files (or of one). It serializes as `files`:
/// each file's answer, or its `path` and `error`.
#[derive(Clone, Debug, Serialize)]
pub struct Answers<T> {
    /// Each file's, in the order they were asked of.
    pub files: Vec<Answered<T>>,
}

/// What was asked of one file, or why it can't be answered.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Answered<T> {
    /// The answer (which has the file's path).
    Answer(T),
    /// There is none.
    Failed {
        /// The file, as it was given.
        path: PathBuf,
        /// Why.
        error: String,
    },
}
