//! An image's symbols, filtered, grouped, and sorted (see [`turbonop_query`]
//! for the language).

use std::path::{Path, PathBuf};

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use turbonop_image::ImageView as _;
use turbonop_program::cache;
use turbonop_program_model::table::{COLUMNS, SymbolTable};
use turbonop_query::{Found, Kind, Query, Value};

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
    /// Only the rows with this text in a column, in any case.
    pub filter: Option<&'a str>,
    /// The column to order the rows by, rather than as the query says:
    /// numbers the largest first; addresses from the lowest; text by its
    /// letters and the numbers in it, from A.
    pub sort: Option<&'a str>,
    /// Whether that is reversed.
    pub reverse: bool,
    /// The first row to give, of those the query and the filter leave.
    pub from: usize,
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
            filter: None,
            sort: None,
            reverse: false,
            from: 0,
            limit: Some(usize::MAX),
        }
    }
}

/// The rows a query gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The rows its filter kept, before grouping and its limit.
    pub match_count: usize,
    /// How many rows the query gives (that have the filter's text): these
    /// are of them.
    pub row_count: usize,
    /// The first of these, of those.
    pub from: usize,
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
        map.serialize_entry("from", &self.from)?;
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
    let parsed = turbonop_query::parse(query, &COLUMNS).map_err(|e| {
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
    let files: Vec<PathBuf> = files.iter().map(|f| f.to_path_buf()).collect();
    let files: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
    let (model, symbols) = program.into_built()?;
    let modules = turbonop_program_model::libraries::with_libraries(modules, &model);
    let table = SymbolTable::new(&model, &symbols, &modules)
        .with_addresses(&shown)
        .with_lines(&lines);
    // (Kept between the pages of one list, which are asked for in turn.)
    let what = format!(
        "symbols {query}\0{:?} {:?} {}",
        request.filter, request.sort, request.reverse
    );
    let found = cache::remember(&files, session.slice(), &what, || {
        find(&parsed, &table, request)
    })?;
    session.check()?;
    let limit = request.limit.unwrap_or(match parsed.limit {
        Some(_) => usize::MAX,
        None => DEFAULT_ROWS,
    });
    let from = request.from.min(found.len());
    let response = Response {
        match_count: found.matched,
        row_count: found.len(),
        from,
        columns: found.columns.clone(),
        rows: found.rows(&table, from..from.saturating_add(limit)),
        notes: crate::session::notes_of_sizes(&opened),
    };
    turbonop_program::dispose(table);
    turbonop_program::dispose((model, symbols, modules, lines, opened));
    Ok(response)
}

/// All the rows that `request` is for, in its order.
fn find(query: &Query, table: &SymbolTable<'_>, request: &Request<'_>) -> Result<Found, Error> {
    let mut found = turbonop_query::find(query, table).map_err(|e| Error::Request(e.message))?;
    if let Some(text) = request.filter {
        found.keep_with(table, text);
    }
    if let Some(name) = request.sort {
        let column = found.column(name).ok_or_else(|| {
            let columns = found.columns.join(", ");
            Error::Request(format!(
                "no column '{name}' to sort by: there are {columns}"
            ))
        })?;
        // (What isn't a column of the table's own is a count.)
        let mut own = COLUMNS.iter();
        let own = own.find(|c| c.name.eq_ignore_ascii_case(name));
        let descending = own.is_none_or(|c| c.kind == Kind::Int);
        found.order_by(table, column, descending != request.reverse);
    }
    Ok(found)
}
