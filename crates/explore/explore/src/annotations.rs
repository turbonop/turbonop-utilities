//! The annotations in a PE image's PDB: strings its code attached to an
//! address (MSVC's `__annotation` intrinsic).

use std::path::Path;

use serde::Serialize;

use crate::session::unrecorded;
use crate::{Address, Error, Session, managed};

/// Which image.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
}

/// Its annotations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Response {
    /// Each, by address.
    pub annotations: Vec<Annotation>,
    /// Why it lists none, if that is for want of a record of them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// An annotation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Annotation {
    /// Its address, relative to the image's start.
    pub rva: Address,
    /// Its strings.
    pub strings: Vec<String>,
    /// The source file there; empty if it isn't known.
    pub source: String,
    /// The line of it.
    pub line: u32,
    /// Whether it is in an inlined copy of a function.
    pub inlined: bool,
}

/// An image's annotations.
///
/// # Errors
///
/// An image that can't be read, or has no debug information.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open(request.image, request.debug)?;
    let program = opened.program()?;
    let list = program
        .debug
        .annotations()
        .map_err(Error::unread(&opened))?;
    let recorded = list.is_some() && program.debug.recorded().functions;
    let list = list.unwrap_or_default();
    let notes = if let Some(note) = managed::note(&program, managed::ANNOTATIONS) {
        vec![note]
    } else if list.is_empty() {
        unrecorded(&opened, recorded, "annotations")
    } else {
        Vec::new()
    };
    if list.is_empty() {
        return Ok(Response {
            annotations: Vec::new(),
            notes,
        });
    }
    let lines = program.source_lines()?;
    // The source line at an address: the span holding it.
    let line_at = |addr: u64| {
        let i = lines.spans.partition_point(|s| s.addr <= addr);
        let s = lines.spans[..i]
            .iter()
            .rev()
            .find(|s| addr < s.addr.saturating_add(s.size.max(1)))?;
        Some((lines.files.get(s.file as usize).cloned()?, s.line))
    };
    let annotations = list
        .into_iter()
        .map(|a| {
            let (file, line) = line_at(a.addr).unwrap_or_default();
            Annotation {
                rva: Address(a.addr),
                strings: a.strings,
                source: file,
                line,
                inlined: a.inlined,
            }
        })
        .collect();
    Ok(Response { annotations, notes })
}
