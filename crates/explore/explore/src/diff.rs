//! What differs between two images, or two PDBs, and why (the comparison is
//! `turbonop_binary_diff`'s).

use std::path::{Path, PathBuf};

use serde::{Serialize, Serializer};
use turbonop_binary_diff::{Options, Report, compare};
use turbonop_mmap::Mmap;

use crate::{Error, Session};

/// One of the two files.
#[derive(Clone, Copy, Debug)]
pub struct Side<'a> {
    /// The image, or the PDB.
    pub file: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// The linker's map, for names when there is no debug information.
    pub map: Option<&'a Path>,
}

impl<'a> Side<'a> {
    /// `file`, with the debug information found for it.
    pub fn of(file: &'a Path) -> Self {
        Self {
            file,
            debug: None,
            map: None,
        }
    }
}

/// What to compare.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    /// The file before.
    pub old: Side<'a>,
    /// The file after.
    pub new: Side<'a>,
    /// Only these parts (their names in lower case), if not all.
    pub only: Option<Vec<String>>,
    /// The most differences to list in each part.
    pub limit: usize,
}

/// What differs.
pub struct Response {
    /// The file before.
    pub old: PathBuf,
    /// The file after.
    pub new: PathBuf,
    /// Each part of them, and how it differs.
    pub report: Report,
}

/// [`Response`], as it serializes.
#[derive(Serialize)]
struct Form<'a> {
    old: &'a Path,
    new: &'a Path,
    kind: &'static str,
    identical: bool,
    parts: Vec<PartForm<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PartForm<'a> {
    part: &'static str,
    title: &'a str,
    difference_count: usize,
    differences: &'a [String],
    summary_lines: &'a [String],
    not_compared: Option<&'a str>,
}

impl Serialize for Response {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let parts = self.report.parts.iter().map(|p| PartForm {
            part: p.key,
            title: &p.title,
            difference_count: p.differences,
            differences: &p.lines,
            summary_lines: &p.summary,
            not_compared: p.not_compared.as_deref(),
        });
        Form {
            old: &self.old,
            new: &self.new,
            kind: self.report.kind,
            identical: self.report.identical(),
            parts: parts.collect(),
        }
        .serialize(serializer)
    }
}

/// Compares `request`'s files.
///
/// # Errors
///
/// A file that can't be read, two of different kinds, or a part they don't
/// have.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    session.check()?;
    let (old, new) = (request.old, request.new);
    let owned = |path: Option<&Path>| path.map(Path::to_path_buf);
    let options = Options {
        a: old.file.to_path_buf(),
        b: new.file.to_path_buf(),
        debug: [owned(old.debug), owned(new.debug)],
        map: [owned(old.map), owned(new.map)],
        rows: request.limit,
        only: request.only.clone(),
        equivalent: false,
    };
    let report = compare(&options, session.slice()).map_err(|e| match e {
        turbonop_binary_diff::Error::Program(e) => e.into(),
        // (`--only` names a part that isn't one.)
        turbonop_binary_diff::Error::NoPart { .. } => Error::Request(e.to_string()),
        e => Error::NotFound(e.to_string()),
    })?;
    Ok(Response {
        old: options.a,
        new: options.b,
        report,
    })
}

/// Whether two files are the same, byte for byte.
///
/// # Errors
///
/// One that can't be read.
pub fn same_bytes(old: &Path, new: &Path) -> Result<bool, Error> {
    let read = |path: &Path| Mmap::open(path).map_err(turbonop_program::Error::io(path));
    Ok(*read(old)? == *read(new)?)
}
