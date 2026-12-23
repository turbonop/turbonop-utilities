//! Any answer as an Excel workbook, made from its JSON: what it says once
//! on a sheet of its own (`Summary`), and each of its lists on another, a
//! row for each thing listed.
//!
//! What a thing has in it is flattened (`size.file`); a list of plain
//! values is one cell, `; ` between them. A list of things that a listed
//! thing has is a sheet too, whose first column (`of row`) says which row
//! of which sheet has each: a tree's branches are all on one sheet.

use std::collections::HashMap;
use std::fmt;
use std::io::{Seek, Write};

use serde::Deserialize;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use turbonop_xlsx::{Cell, Workbook, Written};

/// The sheet of what an answer says once.
const SUMMARY: &str = "Summary";
/// The column that says what a row belongs to.
const OF_ROW: &str = "of row";

/// JSON, its members in the order they have (which the columns take).
#[derive(Debug, PartialEq)]
enum Json {
    Null,
    Flag(bool),
    Whole(u64),
    Number(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: de::Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct Any;
        impl<'de> Visitor<'de> for Any {
            type Value = Json;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_unit<E>(self) -> Result<Json, E> {
                Ok(Json::Null)
            }
            fn visit_bool<E>(self, v: bool) -> Result<Json, E> {
                Ok(Json::Flag(v))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Json, E> {
                Ok(Json::Whole(v))
            }
            // (Differences: a cell has them exactly, short of 2^53.)
            #[allow(clippy::cast_precision_loss)]
            fn visit_i64<E>(self, v: i64) -> Result<Json, E> {
                Ok(u64::try_from(v).map_or(Json::Number(v as f64), Json::Whole))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Json, E> {
                Ok(Json::Number(v))
            }
            fn visit_str<E>(self, v: &str) -> Result<Json, E> {
                Ok(Json::Text(v.to_string()))
            }
            fn visit_string<E>(self, v: String) -> Result<Json, E> {
                Ok(Json::Text(v))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut from: A) -> Result<Json, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = from.next_element()? {
                    out.push(v);
                }
                Ok(Json::List(out))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut from: A) -> Result<Json, A::Error> {
                let mut out = Vec::new();
                while let Some(member) = from.next_entry()? {
                    out.push(member);
                }
                Ok(Json::Object(out))
            }
        }
        from.deserialize_any(Any)
    }
}

/// A sheet: what of a row is in which column.
struct Sheet {
    name: String,
    columns: Vec<String>,
    /// Where each column is.
    at: HashMap<String, usize>,
    rows: Vec<Vec<(usize, Cell<'static>)>>,
}

impl Sheet {
    fn new(name: &str) -> Self {
        Sheet {
            name: name.to_string(),
            columns: Vec::new(),
            at: HashMap::new(),
            rows: Vec::new(),
        }
    }

    fn put(&mut self, row: usize, column: &str, cell: Cell<'static>) {
        let at = if let Some(&at) = self.at.get(column) {
            at
        } else {
            self.at.insert(column.to_string(), self.columns.len());
            self.columns.push(column.to_string());
            self.columns.len() - 1
        };
        self.rows[row].push((at, cell));
    }
}

/// The sheets of an answer.
struct Sheets {
    all: Vec<Sheet>,
    by_name: HashMap<String, usize>,
}

impl Sheets {
    fn sheet(&mut self, name: &str) -> usize {
        *self.by_name.entry(name.to_string()).or_insert_with(|| {
            self.all.push(Sheet::new(name));
            self.all.len() - 1
        })
    }

    /// What is said once: `members`, their names after `before`.
    fn summary(&mut self, before: &str, members: Vec<(String, Json)>) {
        for (name, value) in members {
            // (Of the JSON, not of the answer.)
            if name == "schemaVersion" {
                continue;
            }
            let name = format!("{before}{name}");
            match value {
                Json::Object(members) => self.summary(&format!("{name}."), members),
                Json::List(list) if !list.is_empty() => self.list(&name, None, list),
                value => {
                    let cell = match value {
                        Json::List(_) => Cell::from("(none)"),
                        value => cell(value),
                    };
                    let sheet = self.sheet(SUMMARY);
                    let sheet = &mut self.all[sheet];
                    sheet.rows.push(Vec::new());
                    let row = sheet.rows.len() - 1;
                    sheet.put(row, "name", Cell::from(name));
                    sheet.put(row, "value", cell);
                }
            }
        }
    }

    /// `list`, on the sheet `name`; `of`: the row it is of.
    fn list(&mut self, name: &str, of: Option<&str>, list: Vec<Json>) {
        let at = self.sheet(name);
        for thing in list {
            let sheet = &mut self.all[at];
            sheet.rows.push(Vec::new());
            let row = sheet.rows.len() - 1;
            if let Some(of) = of {
                sheet.put(row, OF_ROW, Cell::from(of.to_string()));
            }
            match thing {
                Json::Object(members) => self.row(at, row, "", members),
                plain => sheet.put(row, "value", cell(plain)),
            }
        }
    }

    /// What a listed thing has: `members`, their names after `before`, in
    /// `row` of the sheet `at`.
    fn row(&mut self, at: usize, row: usize, before: &str, members: Vec<(String, Json)>) {
        for (name, value) in members {
            let column = format!("{before}{name}");
            match value {
                Json::Object(members) => self.row(at, row, &format!("{column}."), members),
                Json::List(list) if list.iter().any(|v| matches!(v, Json::Object(_))) => {
                    let this = &self.all[at].name;
                    // (A tree's branches have branches: one sheet has them.)
                    let last = this.rsplit(' ').next();
                    let name = if last == Some(column.as_str()) {
                        this.clone()
                    } else {
                        format!("{this} {column}")
                    };
                    // (Its number in Excel: the headings are the first.)
                    let of = format!("{this} {}", row + 2);
                    self.list(&name, Some(&of), list);
                }
                value => self.all[at].put(row, &column, cell(value)),
            }
        }
    }
}

fn cell(value: Json) -> Cell<'static> {
    match value {
        Json::Null => Cell::Empty,
        Json::Flag(v) => Cell::Flag(v),
        Json::Whole(v) => Cell::Whole(v),
        Json::Number(v) => Cell::Number(v),
        Json::Text(v) => Cell::from(v),
        Json::List(list) if list.is_empty() => Cell::Empty,
        value => {
            let mut out = String::new();
            words(&mut out, &value);
            Cell::from(out)
        }
    }
}

/// A list's or object's values, in one line.
fn words(out: &mut String, value: &Json) {
    use fmt::Write as _;
    let _ = match value {
        Json::Null => Ok(()),
        Json::Flag(v) => write!(out, "{v}"),
        Json::Whole(v) => write!(out, "{v}"),
        Json::Number(v) => write!(out, "{v}"),
        Json::Text(v) => out.write_str(v),
        Json::List(all) => {
            for (i, v) in all.iter().enumerate() {
                if i > 0 {
                    out.push_str("; ");
                }
                words(out, v);
            }
            Ok(())
        }
        Json::Object(all) => {
            for (i, (name, v)) in all.iter().enumerate() {
                let _ = write!(out, "{}{name}: ", if i > 0 { ", " } else { "" });
                words(out, v);
            }
            Ok(())
        }
    };
}

/// What a workbook was made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Contents {
    /// How many sheets it has. (One that Excel has no room for is several;
    /// it counts once.)
    pub sheets: usize,
    /// How many rows they have, but their headings.
    pub rows: usize,
    /// How many cells' text was cut to what a cell holds.
    pub cut: usize,
}

/// Writes an answer (`json`: one, or several one after another) to `out`
/// as a workbook.
///
/// # Errors
///
/// If `json` isn't JSON, or `out` can't be written.
pub fn write<W: Write + Seek>(json: &[u8], out: W) -> std::io::Result<(W, Contents)> {
    let answers = serde_json::Deserializer::from_slice(json)
        .into_iter::<Json>()
        .collect::<Result<Vec<Json>, _>>()?;
    let mut sheets = Sheets {
        all: Vec::new(),
        by_name: HashMap::new(),
    };
    let mut answers = answers;
    match (answers.pop(), answers.is_empty()) {
        (None, _) => {}
        (Some(Json::Object(members)), true) => {
            sheets.sheet(SUMMARY);
            sheets.summary("", members);
        }
        (Some(Json::List(list)), true) => sheets.list("Answers", None, list),
        (Some(last), _) => {
            answers.push(last);
            sheets.list("Answers", None, answers);
        }
    }
    sheets.all.retain(|s| !s.rows.is_empty());
    let mut book = Workbook::new(out);
    for sheet in &sheets.all {
        let columns: Vec<&str> = sheet.columns.iter().map(String::as_str).collect();
        book.table(&sheet.name, &columns, sheet.rows.len(), |row, cells| {
            cells.resize(columns.len(), Cell::Empty);
            for (at, cell) in &sheet.rows[row] {
                cells[*at] = cell.clone();
            }
        })?;
    }
    let Written { out, cut } = book.finish()?;
    let contents = Contents {
        sheets: sheets.all.len(),
        rows: sheets.all.iter().map(|s| s.rows.len()).sum(),
        cut,
    };
    Ok((out, contents))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sheets(json: &str) -> Vec<Sheet> {
        let Json::Object(members) = serde_json::from_str(json).unwrap() else {
            panic!("an object")
        };
        let mut sheets = Sheets {
            all: Vec::new(),
            by_name: HashMap::new(),
        };
        sheets.summary("", members);
        sheets.all
    }

    fn shown(sheet: &Sheet) -> Vec<String> {
        let row = |r: &Vec<(usize, Cell<'_>)>| {
            let cells = r.iter().map(|(at, c)| {
                let c = match c {
                    Cell::Empty => String::new(),
                    Cell::Text(t) => t.to_string(),
                    Cell::Whole(n) => n.to_string(),
                    Cell::Number(n) => n.to_string(),
                    Cell::Flag(f) => f.to_string(),
                };
                format!("{}={c}", sheet.columns[*at])
            });
            cells.collect::<Vec<_>>().join(",")
        };
        sheet.rows.iter().map(row).collect()
    }

    #[test]
    fn an_answer_is_a_summary_and_a_sheet_for_each_list() {
        let all = sheets(
            r#"{"schemaVersion":1,"z":"x","size":{"file":3,"vm":-4},"none":[],
                "list":[{"name":"a","size":{"file":1},"tags":["p","q"]},{"other":true}],
                "plain":[1,null]}"#,
        );
        let names: Vec<&str> = all.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Summary", "list", "plain"]);
        assert_eq!(
            shown(&all[0]),
            [
                "name=z,value=x",
                "name=size.file,value=3",
                "name=size.vm,value=-4",
                "name=none,value=(none)"
            ]
        );
        assert_eq!(
            shown(&all[1]),
            ["name=a,size.file=1,tags=p; q", "other=true"]
        );
        assert_eq!(shown(&all[2]), ["value=1", "value="]);
    }

    #[test]
    fn a_tree_is_one_sheet_whose_rows_say_what_they_are_of() {
        let all = sheets(
            r#"{"roots":[{"n":1,"children":[{"n":2,"children":[{"n":3}]},{"n":4}]},{"n":5}]}"#,
        );
        assert_eq!(all.len(), 2);
        assert_eq!(shown(&all[0]), ["n=1", "n=5"]);
        assert_eq!(all[1].name, "roots children");
        assert_eq!(
            shown(&all[1]),
            [
                "of row=roots 2,n=2",
                "of row=roots children 2,n=3",
                "of row=roots 2,n=4"
            ]
        );
    }

    #[test]
    fn what_is_not_json_is_an_error() {
        let out = || std::io::Cursor::new(Vec::new());
        assert!(write(b"{\"a\":", out()).is_err());
        let deep = "[".repeat(100_000);
        assert!(write(deep.as_bytes(), out()).is_err());
        let (_, two) = write(b"{\"a\":1}\n{\"a\":2}\n", out()).unwrap();
        assert_eq!((two.sheets, two.rows, two.cut), (1, 2, 0));
        assert_eq!(write(b"", out()).unwrap().1.sheets, 0);
    }
}
