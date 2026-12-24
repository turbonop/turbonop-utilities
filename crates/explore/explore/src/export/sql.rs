//! Tables as the text of a SQL program, in SQLite's SQL: `sqlite3 x.db
//! ".read x.sql"` makes a database of it.
//!
//! It is one transaction, committed by its last line: text cut short
//! changes nothing.

use std::fmt::Write as _;
use std::io::{Result, Write};

use turbonop_query::Kind;
use turbonop_xlsx::Cell;

use super::Column;

/// How many rows one statement adds.
const ROWS: usize = 500;

/// The text, being written.
pub(super) struct Sql<W> {
    out: W,
}

impl<W: Write> Sql<W> {
    pub(super) fn new(mut out: W) -> Result<Self> {
        out.write_all(b"-- Written by `hexcavator export`, for SQLite.\nBEGIN;\n")?;
        Ok(Sql { out })
    }

    /// Writes a table, its names plain words.
    pub(super) fn table<'a>(
        &mut self,
        name: &str,
        columns: &[Column],
        rows: usize,
        row: impl Fn(usize, &mut Vec<Cell<'a>>) + Sync,
    ) -> Result<()> {
        let mut head = format!("DROP TABLE IF EXISTS \"{name}\";\nCREATE TABLE \"{name}\" (");
        for (i, (column, kind)) in columns.iter().enumerate() {
            let kind = match kind {
                Kind::Str => "TEXT",
                Kind::Int | Kind::Address | Kind::Bool => "INTEGER",
            };
            let _ = write!(head, "{}\"{column}\" {kind}", if i > 0 { ", " } else { "" });
        }
        head.push_str(");\n");
        self.out.write_all(head.as_bytes())?;
        // (So many at a time that their text stays small.)
        let step = ROWS * turbonop_par::threads().max(1) * 16;
        let mut from = 0;
        while from < rows {
            let to = rows.min(from + step);
            let pieces = turbonop_par::map_range((to - from).div_ceil(ROWS), 1, |i| {
                let start = from + i * ROWS;
                let mut out = format!("INSERT INTO \"{name}\" VALUES\n");
                let mut cells = Vec::with_capacity(columns.len());
                for r in start..to.min(start + ROWS) {
                    cells.clear();
                    row(r, &mut cells);
                    out.push_str(if r == start { "(" } else { ",\n(" });
                    for (i, c) in cells.iter().enumerate() {
                        if i > 0 {
                            out.push(',');
                        }
                        value(&mut out, c);
                    }
                    out.push(')');
                }
                out.push_str(";\n");
                out
            });
            for p in pieces {
                self.out.write_all(p.as_bytes())?;
            }
            from = to;
        }
        Ok(())
    }

    /// Writes the end of it.
    pub(super) fn finish(mut self) -> Result<W> {
        self.out.write_all(b"COMMIT;\n")?;
        Ok(self.out)
    }
}

/// A value, as SQL has it.
fn value(out: &mut String, cell: &Cell<'_>) {
    let _ = match cell {
        Cell::Empty => out.write_str("NULL"),
        // (Past 64 bits' signed numbers SQLite would round it.)
        Cell::Whole(n) if i64::try_from(*n).is_err() => write!(out, "'{n}'"),
        Cell::Whole(n) => write!(out, "{n}"),
        Cell::Number(n) if n.is_finite() => write!(out, "{n:?}"),
        Cell::Number(_) => out.write_str("NULL"),
        Cell::Flag(b) => out.write_str(if *b { "1" } else { "0" }),
        // (A name is anything: a line's end in one, or a terminal's codes,
        // are not to be read as the program's, nor shown.)
        Cell::Text(t) if t.chars().any(char::is_control) => {
            out.push_str("CAST(x'");
            for b in t.bytes() {
                let _ = write!(out, "{b:02x}");
            }
            out.write_str("' AS TEXT)")
        }
        Cell::Text(t) => {
            out.push('\'');
            for (i, part) in t.split('\'').enumerate() {
                if i > 0 {
                    out.push_str("''");
                }
                out.push_str(part);
            }
            out.write_char('\'')
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(cells: &[Cell<'_>], rows: usize) -> String {
        let columns = [("a", Kind::Str), ("b", Kind::Int)];
        let mut sql = Sql::new(Vec::new()).unwrap();
        sql.table("t", &columns[..cells.len()], rows, |_, out| {
            out.extend(cells.iter().cloned());
        })
        .unwrap();
        String::from_utf8(sql.finish().unwrap()).unwrap()
    }

    #[test]
    fn a_table_is_a_transaction_that_makes_it() {
        assert_eq!(
            text(&["it's".into(), Cell::Whole(7)], 2),
            "-- Written by `hexcavator export`, for SQLite.\nBEGIN;\n\
             DROP TABLE IF EXISTS \"t\";\n\
             CREATE TABLE \"t\" (\"a\" TEXT, \"b\" INTEGER);\n\
             INSERT INTO \"t\" VALUES\n('it''s',7),\n('it''s',7);\nCOMMIT;\n"
        );
        assert!(!text(&[Cell::Empty], 0).contains("INSERT"));
        // Every row, once, in several statements.
        let many = text(&[Cell::Whole(1)], 1201);
        assert_eq!(many.matches("INSERT").count(), 3);
        assert_eq!(many.matches("(1)").count(), 1201);
    }

    #[test]
    fn values_are_exact_and_end_nothing() {
        let one = |c: Cell<'_>| {
            let mut out = String::new();
            value(&mut out, &c);
            out
        };
        assert_eq!(one("');\nDROP".into()), "CAST(x'27293b0a44524f50' AS TEXT)");
        assert_eq!(one("a\0b".into()), "CAST(x'610062' AS TEXT)");
        assert_eq!(one("'".into()), "''''");
        assert_eq!(one(Cell::Whole(u64::MAX)), "'18446744073709551615'");
        assert_eq!(one(Cell::Whole(1 << 62)), "4611686018427387904");
        assert_eq!(one(Cell::Flag(true)), "1");
        assert_eq!(one(Cell::Number(-1.0)), "-1.0");
        assert_eq!(one(Cell::Number(f64::NAN)), "NULL");
    }
}
