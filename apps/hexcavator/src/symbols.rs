//! `hexcavator symbols`: an image's symbols, filtered, grouped, and sorted (see
//! `turbonop_query` for the language).

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::symbols::{self, Request, Response};
use turbonop_program_model::table::COLUMNS;
use turbonop_query::Value;

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::num;

pub(crate) const ABOUT: &str = "\
An image's symbols (from its PDB or DWARF), as a table to filter, group,
and sort (without a query: the largest):

  hexcavator symbols app.exe \"kind=function file>4k sort by file desc\"
  hexcavator symbols app.exe \"group by library\"
  hexcavator symbols app.exe \"name~'^std::' group by compiland limit 10\"
  hexcavator symbols app.exe \"static group by name sort by count desc\"

The query is a filter (column op value, joined by and, or, not, and
parentheses; ops = != < <= > >= ~ !~, ~ a regular expression; numbers
take k, M, G), then any of: group by <columns> (with count and summed
sizes), sort by <column> [desc], select <columns>, limit <n> (as --limit).";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::ARCHIVE,
    options::value(
        &["limit", "n"],
        "<n>",
        "how many rows to give (default: the query's limit, or 20; 0: all)",
    ),
    options::value(
        &["from"],
        "<n>",
        "how many rows to pass over before the first",
    ),
    options::value(
        &["filter"],
        "<text>",
        "of the query's rows, only those with it in a column, in any case",
    ),
    options::value(
        &["sort"],
        "<column>",
        "the query's rows by a column: numbers the largest first, addresses from the lowest, \
         text from A (the numbers in it by their value)",
    ),
    options::flag(&["reverse"], "--sort the other way round"),
    options::JSON,
    options::flag(&["csv"], "as CSV"),
    options::flag(&["tsv"], "as tab-separated values"),
    options::flag(&["columns"], "list the columns, and what they hold"),
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    if args.has("columns") {
        let mut out = String::new();
        for c in COLUMNS {
            let _ = writeln!(out, "  {:<10} {}", c.name, c.doc);
        }
        return Ok(crate::out::print(out.as_bytes()));
    }
    let (image, query) = args.image_and("a query")?;
    let request = Request {
        image: &image,
        debug: args.debug(),
        query,
        filter: args.value("filter"),
        sort: args.value("sort"),
        reverse: args.has("reverse"),
        from: args.number("from")?.unwrap_or(0),
        limit: match args.has("limit") {
            true => Some(args.limit()?),
            false => None,
        },
    };
    let found = symbols::compute(session, &request)?;
    crate::out::notes(&found.notes);
    if let Some(separator) = match (args.has("csv"), args.has("tsv")) {
        (true, _) => Some(','),
        (_, true) => Some('\t'),
        _ => None,
    } {
        return Ok(crate::out::print(separated(&found, separator).as_bytes()));
    }
    crate::out::answer(args, found, table_text)
}

/// As an aligned table: numbers right, the rest left, then how many rows
/// matched.
fn table_text(out: &Response) -> String {
    // (A line's number isn't how many of anything.)
    let cell = |(value, column): (&Value, &String)| match value {
        Value::Int(n) if column != "line" => num(n),
        value => value.text().into_owned(),
    };
    let cells: Vec<Vec<String>> = out
        .rows
        .iter()
        .map(|r| r.iter().zip(&out.columns).map(cell).collect())
        .collect();
    let width = |i: usize| {
        cells
            .iter()
            .map(|r| r[i].chars().count())
            .chain([out.columns[i].len()])
            .max()
            .unwrap_or(0)
    };
    let widths: Vec<usize> = (0..out.columns.len()).map(width).collect();
    let numeric: Vec<bool> = (0..out.columns.len())
        .map(|i| {
            out.rows
                .first()
                .is_some_and(|r| matches!(r[i], Value::Int(_) | Value::Address(_)))
        })
        .collect();
    let mut text = String::new();
    let line = |text: &mut String, row: &[String]| {
        let last = row.len() - 1;
        for (i, cell) in row.iter().enumerate() {
            let pad = widths[i];
            if numeric[i] {
                let _ = write!(text, "{cell:>pad$}");
            } else if i == last {
                text.push_str(cell);
            } else {
                let _ = write!(text, "{cell:<pad$}");
            }
            text.push_str(if i == last { "\n" } else { "  " });
        }
    };
    line(&mut text, &out.columns);
    for r in &cells {
        line(&mut text, r);
    }
    crate::out::more(&mut text, out.rows.len(), out.row_count - out.from);
    let _ = writeln!(
        text,
        "({} symbol{} match{})",
        num(out.match_count),
        if out.match_count == 1 { "" } else { "s" },
        if out.match_count == 1 { "es" } else { "" },
    );
    text
}

fn separated(out: &Response, separator: char) -> String {
    let field = |s: &str| {
        if s.contains([separator, '"', '\n']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    };
    let mut text = out.columns.join(&separator.to_string());
    text.push('\n');
    for r in &out.rows {
        let row: Vec<String> = r
            .iter()
            .map(|v| match v {
                Value::Null => String::new(),
                v => field(&v.text()),
            })
            .collect();
        text.push_str(&row.join(&separator.to_string()));
        text.push('\n');
    }
    text
}
