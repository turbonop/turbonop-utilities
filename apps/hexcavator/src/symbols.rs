//! `hexcavator symbols`: an image's symbols, filtered, grouped, and sorted (see
//! `turbonop_query` for the language).

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::fmt::Write as _;
use std::path::Path;

use serde_json::json;
use turbonop_query::{Output, Value};
use turbonop_size::table::{COLUMNS, SymbolTable};
use turbonop_size::{Model, symbols};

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
    // (No query: every symbol, largest first.)
    let query = query.unwrap_or("sort by file desc");
    let parsed = turbonop_query::parse(query, &COLUMNS).map_err(|e| {
        let at = " ".repeat(e.at);
        // (A name alone, most likely.)
        let is_word = |c: char| c.is_alphanumeric() || "_:".contains(c);
        let named = if query.chars().all(is_word) {
            format!("\n(the symbols whose names have it: \"name~'{query}'\")")
        } else {
            String::new()
        };
        options::misused(format!("{e}\n  {query}\n  {at}^{named}"))
    })?;
    let (model, syms, modules, lines) = load(&image, args.path("debug").as_deref(), slice)?;
    let table = SymbolTable::new(&model, &syms, &modules).with_lines(&lines);
    let out = turbonop_query::run(&parsed, &table).map_err(|e| options::misused(e.message))?;
    let text = if args.has("csv") {
        csv(&out)
    } else if args.has("json") {
        json_text(&out)
    } else {
        table_text(&out)
    };
    let code = crate::out::print(text.as_bytes());
    crate::out::dispose((out, table));
    crate::out::dispose((model, syms, modules, lines));
    Ok(code)
}

/// What [`load`] reads: the model, symbols, compilands, and source lines.
type Loaded = (
    std::sync::Arc<Model>,
    std::sync::Arc<Vec<symbols::Symbol>>,
    Vec<turbonop_debuginfo::Compiland>,
    turbonop_debuginfo::SourceLines,
);

/// The model and symbols of the image at `path`.
pub(crate) fn load(
    path: &Path,
    pdb: Option<&Path>,
    slice: turbonop_macho::SliceChoice,
) -> Result<Loaded, String> {
    let opened = turbonop_program::Opened::open_with(path, pdb, slice)?;
    let program = opened.program()?;
    let show = opened.debug_path().display();
    // (The compilands and lines are read while the symbols are built.)
    let (modules, lines, built) = std::thread::scope(|scope| {
        let modules = scope.spawn(|| program.debug.compilands());
        let lines = scope.spawn(|| program.debug.source_lines());
        let built = program.symbols().map(|_| ());
        (
            modules.join().expect("compilands"),
            lines.join().expect("source lines"),
            built,
        )
    });
    built?;
    let modules = modules.map_err(|e| format!("{show}: {e}"))?;
    let lines = lines.map_err(|e| format!("{show}: {e}"))?;
    let (model, syms) = program.into_built()?;
    crate::out::dispose(opened);
    Ok((model, syms, modules, lines))
}

/// As an aligned table: numbers right, the rest left, then how many rows
/// matched.
pub(crate) fn table_text(out: &Output) -> String {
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

fn csv(out: &Output) -> String {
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

fn json_text(out: &Output) -> String {
    let rows: Vec<serde_json::Value> = out
        .rows
        .iter()
        .map(|r| {
            let mut o = serde_json::Map::new();
            for (c, v) in out.columns.iter().zip(r) {
                o.insert(c.clone(), value_json(v));
            }
            serde_json::Value::Object(o)
        })
        .collect();
    let mut s = serde_json::to_string_pretty(&json!({"matched": out.matched, "rows": rows}))
        .unwrap_or_default();
    s.push('\n');
    s
}

/// A value as JSON.
pub(crate) fn value_json(v: &Value<'_>) -> serde_json::Value {
    match v {
        Value::Int(n) => json!(n),
        Value::Str(s) => json!(s),
        Value::Bool(b) => json!(b),
        Value::Null => serde_json::Value::Null,
    }
}
