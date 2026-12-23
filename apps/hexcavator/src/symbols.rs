//! `hexcavator symbols`: an image's symbols, filtered, grouped, and sorted (see
//! `turbonop_query` for the language).

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::symbols::{self, Request, Response};
use turbonop_query::Value;
use turbonop_size::table::COLUMNS;

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
An image's symbols (from its PDB or DWARF), as a table to filter, group,
and sort (without a query: them all, largest first):

  hexcavator symbols app.exe \"kind=function file>4k sort by file desc limit 20\"
  hexcavator symbols app.exe \"group by library\"
  hexcavator symbols app.exe \"name~'^std::' group by compiland limit 10\"
  hexcavator symbols app.exe \"static group by name sort by count desc\"

The query is a filter (column op value, joined by and, or, not, and
parentheses; ops = != < <= > >= ~ !~, ~ a regular expression; numbers
take k, M, G), then any of: group by <columns> (with count and summed
sizes), sort by <column> [desc], select <columns>, limit <n>.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::flag(&["csv"], "as CSV"),
    options::JSON,
    options::flag(&["columns"], "list the columns, and what they hold"),
];

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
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
    };
    let found = symbols::compute(&Session::new(slice), &request)?;
    crate::out::note(found.note.as_deref());
    if args.has("csv") {
        return Ok(crate::out::print(csv(&found).as_bytes()));
    }
    crate::out::answer(args, found, table_text)
}

/// As an aligned table: numbers right, the rest left, then how many rows
/// matched.
fn table_text(out: &Response) -> String {
    let cells: Vec<Vec<String>> = out
        .rows
        .iter()
        .map(|r| r.iter().map(|v| v.text().into_owned()).collect())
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
                .is_some_and(|r| matches!(r[i], Value::Int(_)))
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
    let _ = writeln!(
        text,
        "({} of {} matching rows)",
        out.rows.len(),
        out.matched
    );
    text
}

fn csv(out: &Response) -> String {
    let field = |s: &str| {
        if s.contains([',', '"', '\n']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    };
    let mut text = out.columns.join(",");
    text.push('\n');
    for r in &out.rows {
        let row: Vec<String> = r
            .iter()
            .map(|v| match v {
                Value::Null => String::new(),
                v => field(&v.text()),
            })
            .collect();
        text.push_str(&row.join(","));
        text.push('\n');
    }
    text
}
