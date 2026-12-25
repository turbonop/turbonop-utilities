//! An image's sizes, and their growth from a base's, held to a budget's
//! limits (see [`turbonop_advice::budget`]).

use std::path::{Path, PathBuf};

use serde::Serialize;
use turbonop_advice::budget::{Budget, Totals, Violation};
use turbonop_program::maps::{Counting, Files, maps_of, source_map_for};
use turbonop_size::sources::Source;

use crate::{Error, Session};

/// What is held to what.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The budget: a file of JSON.
    pub budget: &'a Path,
    /// The image, and what is given for it.
    pub image: Files<'a>,
    /// The base image growth is from, and what is given for it.
    pub base: Option<Files<'a>>,
    /// WebAssembly modules' source maps, each by its module's ID (see
    /// [`source_map_for`]).
    pub source_maps: &'a [(String, PathBuf)],
    /// Whether the images' sizes are to be what they would be stripped.
    pub stripped: bool,
}

/// How an image keeps to a budget.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// Whether it does: nothing exceeds a limit.
    pub met: bool,
    /// How many rules the budget has.
    pub rule_count: usize,
    /// The limits exceeded.
    pub violations: Vec<Violation>,
    /// Of each image no debug information was found for, that, and what its
    /// sizes rest on instead.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Holds `request`'s image to its budget.
///
/// # Errors
///
/// [`Error::Request`], for a budget that isn't one, or whose limits on
/// growth have no base; or a file that can't be read.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    session.check()?;
    let path = request.budget;
    let wrong = |why: &dyn std::fmt::Display| Error::Request(format!("{}: {why}", path.display()));
    let text = std::fs::read_to_string(path).map_err(turbonop_program::Error::io(path))?;
    let budget = Budget::parse(&text).map_err(|why| wrong(&why))?;
    let names = budget.sources();
    let sources = names
        .iter()
        .map(|name| {
            Source::parse(name).ok_or_else(|| {
                wrong(&format!(
                    "unknown data source '{name}' (hexcavator size --list-sources lists them)"
                ))
            })
        })
        .collect::<Result<Vec<Source>, Error>>()?;
    if budget.needs_base() && request.base.is_none() {
        return Err(wrong(&"its growth limits need a base image (-- <base>)"));
    }
    let mut notes = Vec::new();
    let mut totals = |files: &Files<'_>| -> Result<Totals, Error> {
        session.check()?;
        let source_map = match files.debug_file {
            Some(_) => None,
            None => source_map_for(files.image, request.source_maps),
        };
        let files = Files {
            debug_file: files.debug_file.or(source_map.as_deref()),
            archives: session.archives(),
            ..*files
        };
        // (One source at least, for the total.)
        let sources = match &sources[..] {
            [] => &[Source::Sections],
            sources => sources,
        };
        let counting = Counting {
            stripped: request.stripped,
            ..Counting::default()
        };
        let maps = maps_of(&files, sources, counting, session.slice())?;
        if maps.inferred {
            notes.push(turbonop_program::inferred_note(
                files.image,
                maps.refused.as_deref(),
            ));
        }
        Ok(Totals::of(&maps, &names))
    };
    let current = totals(&request.image)?;
    let base = request.base.as_ref().map(&mut totals).transpose()?;
    let violations = budget
        .check(&current, base.as_ref())
        .map_err(|why| wrong(&why))?;
    Ok(Response {
        met: violations.is_empty(),
        rule_count: budget.rules.len(),
        violations,
        notes,
    })
}
