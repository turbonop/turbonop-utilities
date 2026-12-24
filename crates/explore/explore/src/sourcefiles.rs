//! An image's code by the source files, and lines, it came from.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::Serialize;
use turbonop_debuginfo::SourceLines;

use crate::session::unrecorded;
use crate::{Error, Session, pick};

/// Which image, and how much to list.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// How many to list, at most.
    pub limit: usize,
}

/// The source files code came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// How many there are.
    pub file_count: usize,
    /// The bytes of code from them all.
    pub size: u64,
    /// The files, the most bytes first, to the limit.
    pub files: Vec<File>,
    /// Why it lists none, if that is for want of a record of them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A source file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct File {
    /// Its path.
    pub source: String,
    /// The bytes of code from it.
    pub size: u64,
    /// How many of its lines have code.
    pub line_count: usize,
}

/// One source file's code, by line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Lines {
    /// Its path.
    pub source: String,
    /// The bytes of code from it.
    pub size: u64,
    /// How many of its lines have code.
    pub line_count: usize,
    /// Those lines, the most bytes first, to the limit.
    pub lines: Vec<Line>,
}

/// A line of a source file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Line {
    /// Its number.
    pub line: u32,
    /// The bytes of code from it.
    pub size: u64,
}

/// The source files an image's code came from.
///
/// # Errors
///
/// An image that can't be read, or has no debug information.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open(request.image, request.debug)?;
    let program = opened.program()?;
    let lines = program.source_lines()?;
    session.check()?;
    let mut per: HashMap<u32, (u64, HashSet<u32>)> = HashMap::new();
    for (_, size, file, line) in distinct_spans(&lines) {
        let e = per.entry(file).or_default();
        e.0 += size;
        e.1.insert(line);
    }
    let mut list: Vec<File> = per
        .into_iter()
        .map(|(file, (bytes, of))| File {
            source: lines.files.get(file as usize).cloned().unwrap_or_default(),
            size: bytes,
            line_count: of.len(),
        })
        .collect();
    list.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.source.cmp(&b.source)));
    let (files, bytes) = (list.len(), list.iter().map(|f| f.size).sum());
    list.truncate(request.limit);
    let notes = if files == 0 {
        // (A Windows PDB of .NET code may have them: it isn't read.)
        match opened.unread() {
            Some(why) => vec![why],
            None => unrecorded(&opened, program.debug.recorded().lines, "source lines"),
        }
    } else {
        Vec::new()
    };
    Ok(Response {
        file_count: files,
        size: bytes,
        files: list,
        notes,
    })
}

/// The code from the source file `name` names (its path, or a regular
/// expression that matches just one), by line.
///
/// # Errors
///
/// As [`compute`]'s; [`Error::NotFound`], if `name` names none, or several.
pub fn lines(session: &Session, request: &Request<'_>, name: &str) -> Result<Lines, Error> {
    let opened = session.open(request.image, request.debug)?;
    let program = opened.program()?;
    let lines = program.source_lines()?;
    session.check()?;
    let path = pick(lines.files.iter().map(String::as_str), name, "source file")?;
    let index = lines.files.iter().position(|f| f == path);
    let mut per: HashMap<u32, u64> = HashMap::new();
    for (_, size, file, line) in distinct_spans(&lines) {
        if Some(file as usize) == index {
            *per.entry(line).or_default() += size;
        }
    }
    let mut list: Vec<Line> = per
        .into_iter()
        .map(|(line, bytes)| Line { line, size: bytes })
        .collect();
    list.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.line.cmp(&b.line)));
    let (line_count, bytes) = (list.len(), list.iter().map(|l| l.size).sum());
    list.truncate(request.limit);
    Ok(Lines {
        source: path.to_string(),
        size: bytes,
        line_count,
        lines: list,
    })
}

/// The spans with code folded into one address counted once: the first
/// span over each byte.
fn distinct_spans(lines: &SourceLines) -> Vec<(u64, u64, u32, u32)> {
    let mut out = Vec::with_capacity(lines.spans.len());
    let mut end = 0u64;
    for s in &lines.spans {
        let start = s.addr.max(end);
        let stop = s.addr.saturating_add(s.size);
        if stop > start {
            out.push((start, stop - start, s.file, s.line));
            end = stop;
        }
    }
    out
}
