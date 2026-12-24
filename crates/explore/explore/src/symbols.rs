//! An image's symbols, filtered, grouped, and sorted (see [`turbonop_query`]
//! for the language).

use std::path::Path;

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use turbonop_image::ImageView as _;
use turbonop_program_model::table::{COLUMNS, SymbolTable};
use turbonop_query::Value;

use crate::{Address, Error, Session};

/// How many rows there are at most, if nothing says.
const DEFAULT_ROWS: usize = 20;

/// Which symbols, and what of them.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// The query; without one, every symbol, largest first.
    pub query: Option<&'a str>,
    /// How many rows to give, at most; none: as many as the query asks for
    /// (20, if it doesn't say).
    pub limit: Option<usize>,
}

impl<'a> Request<'a> {
    /// Every symbol of `image`, largest first.
    pub fn of(image: &'a Path) -> Self {
        Self {
            image,
            debug: None,
            query: None,
            limit: Some(usize::MAX),
        }
    }
}

/// The rows a query gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The rows its filter kept, before grouping and its limit.
    pub match_count: usize,
    /// The rows there are without a limit.
    pub row_count: usize,
    /// The columns' names.
    pub columns: Vec<String>,
    /// The rows: a value for each column.
    pub rows: Vec<Vec<Value<'static>>>,
    /// That no debug information was found, and what the answer rests on
    /// instead, if so.
    pub notes: Vec<String>,
}

/// (Each row by its columns' names.)
impl Serialize for Response {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct Rows<'a>(&'a Response);
        struct Row<'a>(&'a [String], &'a [Value<'static>]);
        impl Serialize for Rows<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut rows = serializer.serialize_seq(Some(self.0.rows.len()))?;
                for r in &self.0.rows {
                    rows.serialize_element(&Row(&self.0.columns, r))?;
                }
                rows.end()
            }
        }
        impl Serialize for Row<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut row = serializer.serialize_map(Some(self.0.len()))?;
                for (column, value) in self.0.iter().zip(self.1) {
                    match value {
                        Value::Int(n) => row.serialize_entry(column, n)?,
                        Value::Address(a) => row.serialize_entry(column, &Address(*a))?,
                        Value::Str(s) => row.serialize_entry(column, s)?,
                        Value::Bool(b) => row.serialize_entry(column, b)?,
                        Value::Null => row.serialize_entry(column, &())?,
                    }
                }
                row.end()
            }
        }
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("matchCount", &self.match_count)?;
        map.serialize_entry("rowCount", &self.row_count)?;
        map.serialize_entry("rows", &Rows(self))?;
        if !self.notes.is_empty() {
            map.serialize_entry("notes", &self.notes)?;
        }
        map.end()
    }
}

/// Asks a query of an image's symbols.
///
/// # Errors
///
/// [`Error::Request`], for a query that isn't one (known before the image
/// is read); an image that can't be read.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let query = request.query.unwrap_or("sort by file desc");
    let mut parsed = turbonop_query::parse(query, &COLUMNS).map_err(|e| {
        let at = " ".repeat(e.at);
        // (A name alone, most likely.)
        let is_word = |c: char| c.is_alphanumeric() || "_:".contains(c);
        let named = if query.chars().all(is_word) {
            format!("\n(the symbols whose names have it: \"name~'{query}'\")")
        } else {
            String::new()
        };
        Error::Request(format!("{e}\n  {query}\n  {at}^{named}"))
    })?;
    parsed.limit = match (request.limit, parsed.limit) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (None, None) => Some(DEFAULT_ROWS),
        (a, b) => a.or(b),
    };
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    // (The compilands and lines are read while the symbols are built.)
    let files = program.files();
    let (modules, lines, built) = std::thread::scope(|scope| {
        let modules = scope.spawn(|| program.debug.compilands());
        let lines =
            scope.spawn(|| turbonop_program::source_lines(&program.debug, &files, session.slice()));
        let built = program.symbols().map(|_| ());
        (
            modules.join().expect("compilands"),
            lines.join().expect("source lines"),
            built,
        )
    });
    built?;
    let unread = |error| turbonop_program::Error::Format {
        path: opened.debug_path().to_path_buf(),
        error,
    };
    let modules = modules.map_err(unread)?;
    let lines = lines.map_err(unread)?;
    session.check()?;
    let shown: Vec<u64> = program
        .symbols()?
        .iter()
        .map(|s| program.image.shown_address(s.addr))
        .collect();
    let (model, symbols) = program.into_built()?;
    let table = SymbolTable::new(&model, &symbols, &modules)
        .with_addresses(&shown)
        .with_lines(&lines);
    let out = turbonop_query::run(&parsed, &table).map_err(|e| Error::Request(e.message))?;
    turbonop_program::dispose(table);
    let notes = crate::session::notes(&opened);
    turbonop_program::dispose((model, symbols, modules, lines, opened));
    Ok(Response {
        match_count: out.matched,
        row_count: out.row_count,
        columns: out.columns,
        rows: out.rows,
        notes,
    })
}
