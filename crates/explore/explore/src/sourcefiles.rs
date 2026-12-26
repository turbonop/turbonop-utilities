//! An image's code by the source files, and lines, it came from.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::Serialize;
use turbonop_debuginfo::SourceLines;
use turbonop_program::Program;

use crate::session::unrecorded;
use crate::source_link::SourceLink;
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
    /// Whether the debug information has its text too.
    pub is_embedded: bool,
    /// Where it is on the Web, if the debug information says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// A source file's text, or where it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Text {
    /// Its path.
    pub source: String,
    /// Its text, if the debug information has it.
    pub text: Option<String>,
    /// Where it is on the Web, if the debug information says.
    pub url: Option<String>,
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
    let lines = program.innermost_source_lines()?;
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
            is_embedded: false,
            url: None,
        })
        .collect();
    list.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.source.cmp(&b.source)));
    let (files, bytes) = (list.len(), list.iter().map(|f| f.size).sum());
    list.truncate(request.limit);
    let embedded: HashSet<String> = program.debug.embedded_sources().into_iter().collect();
    let links = links(&program);
    for file in &mut list {
        file.is_embedded = embedded.contains(&file.source);
        file.url = url(&links, &file.source);
    }
    let notes = if files == 0 {
        // (A C++/CLI image's native code may have them: it isn't read.)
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
    let lines = program.innermost_source_lines()?;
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

/// What the debug information has of the text of the source file `name` names
/// (as [`lines`]'s does): a portable PDB may have it itself, and it or any
/// PDB may say where it is on the Web. Nothing is fetched.
///
/// # Errors
///
/// As [`compute`]'s; [`Error::NotFound`], if `name` names none, or several.
pub fn text(session: &Session, request: &Request<'_>, name: &str) -> Result<Text, Error> {
    let opened = session.open(request.image, request.debug)?;
    let program = opened.program()?;
    let lines = program.innermost_source_lines()?;
    // (One with no code may be embedded.)
    let embedded = program.debug.embedded_sources();
    let mut paths: Vec<&str> = lines.files.iter().map(String::as_str).collect();
    paths.extend(embedded.iter().map(String::as_str));
    let path = pick(paths.iter().copied(), name, "source file")?;
    Ok(Text {
        text: program.debug.embedded_source(path).map(|t| decoded(&t)),
        url: url(&links(&program), path),
        source: path.to_owned(),
    })
}

/// The program's source links.
fn links(program: &Program<'_>) -> Vec<SourceLink> {
    let links = program.debug.source_links();
    links.iter().map(|json| SourceLink::parse(json)).collect()
}

fn url(links: &[SourceLink], path: &str) -> Option<String> {
    links.iter().find_map(|link| link.url(path))
}

/// A source file's text: UTF-16, if it says so, else UTF-8.
fn decoded(text: &[u8]) -> String {
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units = rest.as_chunks::<2>().0.iter().map(|&two| unit(two));
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    };
    match text {
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        _ => String::from_utf8_lossy(text).into_owned(),
    }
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

#[cfg(test)]
mod tests {
    use super::decoded;

    #[test]
    fn a_source_file_s_encoding() {
        assert_eq!(decoded(b"a\xC3\xA9"), "a\u{e9}");
        assert_eq!(decoded(b"\xEF\xBB\xBFa"), "a");
        assert_eq!(decoded(b"\xFF\xFEa\0\x00\xD8"), "a\u{fffd}");
        assert_eq!(decoded(b"\xFE\xFF\0a\0"), "a");
    }
}
