//! A small query language over tables of facts about an image (its
//! symbols, say), shared by the command line, the MCP server, and editors.
//!
//! ```text
//! kind=function file>1k name~'^std::' group by library sort by file desc limit 10
//! ```
//!
//! A query is a filter, then clauses in any order:
//!
//! - The filter: comparisons `column op value`, joined by `and` (or just a
//!   space), `or`, and `not`, grouped with parentheses. The operators are
//!   `=`, `!=`, `<`, `<=`, `>`, `>=`, and `~` / `!~` (a regular
//!   expression, matched anywhere: `name~'^std::'`). A boolean column
//!   alone is a test (`folded`, `not folded`). Values are numbers (with
//!   `k`, `M`, or `G` for 1024s: `4k`), strings in quotes (`'a b'` or
//!   `"a b"`), or bare words (`function`), and `true` or `false`.
//! - `group by a, b`: one row per distinct `a, b`, with `count` and the
//!   sum of each summable column (sizes).
//! - `sort by a [asc|desc], ...`: by the output's columns (`count`, and
//!   the sums, when grouping).
//! - `select a, b`: the columns to show (without grouping).
//! - `limit n`: at most `n` rows (0: all of them).
//!
//! Column names are a table's ([`Table::columns`]); keywords and names are
//! case-insensitive, string comparisons case-sensitive (regular
//! expressions take `(?i)`).

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

use std::borrow::Cow;
use std::cmp::Ordering;

mod found;
mod parse;

pub use found::Found;
pub use parse::parse;

/// What a column holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Unsigned integers (sizes, counts).
    Int,
    /// Addresses: integers, shown in hexadecimal.
    Address,
    /// Text.
    Str,
    /// True or false.
    Bool,
}

/// A column of a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Column {
    /// Its name, as queries spell it.
    pub name: &'static str,
    /// What it holds.
    pub kind: Kind,
    /// Whether grouping sums it (a size).
    pub summable: bool,
    /// What it is, for help.
    pub doc: &'static str,
}

/// A value of a cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value<'a> {
    /// An integer.
    Int(u64),
    /// An address.
    Address(u64),
    /// Text.
    Str(Cow<'a, str>),
    /// True or false.
    Bool(bool),
    /// Unknown (a compiland a symbol has none of, say).
    Null,
}

impl Value<'_> {
    /// The value, owning its string.
    pub fn into_owned(self) -> Value<'static> {
        match self {
            Value::Int(n) => Value::Int(n),
            Value::Address(a) => Value::Address(a),
            Value::Str(s) => Value::Str(Cow::Owned(s.into_owned())),
            Value::Bool(b) => Value::Bool(b),
            Value::Null => Value::Null,
        }
    }

    /// The value as text, as a table shows it (`-` for unknown).
    pub fn text(&self) -> Cow<'_, str> {
        match self {
            Value::Int(n) => Cow::Owned(n.to_string()),
            Value::Address(a) => Cow::Owned(format!("{a:#x}")),
            Value::Str(s) => Cow::Borrowed(s),
            Value::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
            Value::Null => Cow::Borrowed("-"),
        }
    }

    /// An order: unknown first, then by value (strings bytewise).
    fn order(&self, other: &Value<'_>) -> Ordering {
        let rank = |v: &Value<'_>| match v {
            Value::Null => 0,
            Value::Bool(_) => 1,
            Value::Int(_) | Value::Address(_) => 2,
            Value::Str(_) => 3,
        };
        match (self, other) {
            (Value::Int(a), Value::Int(b)) | (Value::Address(a), Value::Address(b)) => a.cmp(b),
            (Value::Str(a), Value::Str(b)) => a.cmp(b),
            (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
            _ => rank(self).cmp(&rank(other)),
        }
    }
}

/// A table to query: rows of cells, by column index. (Read on every core.)
pub trait Table: Sync {
    /// Its columns.
    fn columns(&self) -> &[Column];
    /// How many rows it has.
    fn rows(&self) -> usize;
    /// The cell at `row` of `column` (both indexes).
    fn cell(&self, row: usize, column: usize) -> Value<'_>;
}

/// A comparison's operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// `=`.
    Eq,
    /// `!=`.
    Ne,
    /// `<`.
    Lt,
    /// `<=`.
    Le,
    /// `>`.
    Gt,
    /// `>=`.
    Ge,
    /// `~`: matches a regular expression.
    Match,
    /// `!~`: doesn't.
    NotMatch,
}

/// A filter.
#[derive(Clone, Debug)]
pub enum Expr {
    /// All of them (two or more: a list, so that a long chain is shallow).
    And(Vec<Expr>),
    /// Any of them.
    Or(Vec<Expr>),
    /// Not this.
    Not(Box<Expr>),
    /// A column compared with a value.
    Cmp {
        /// The column's index.
        column: usize,
        /// How it is compared.
        op: Op,
        /// With what.
        value: Literal,
    },
    /// A boolean column, true.
    Is(usize),
}

/// A value in a query.
#[derive(Clone, Debug)]
pub enum Literal {
    /// An integer.
    Int(u64),
    /// Text.
    Str(String),
    /// True or false.
    Bool(bool),
    /// A regular expression (for `~` and `!~`).
    Regex(regex::Regex),
}

/// A sort key: an output column, and whether descending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SortKey {
    /// The output column's name.
    pub column: String,
    /// Largest first.
    pub descending: bool,
}

/// A parsed query.
#[derive(Clone, Debug, Default)]
pub struct Query {
    /// Which rows to keep (all, if none).
    pub filter: Option<Expr>,
    /// Columns to group by (indexes into the table's columns).
    pub group: Vec<usize>,
    /// How to order the output.
    pub sort: Vec<SortKey>,
    /// Columns to show, when not grouping (all, if empty).
    pub select: Vec<usize>,
    /// Rows to show at most.
    pub limit: Option<usize>,
}

/// A query's result: its columns' names, and rows of values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    /// The columns' names.
    pub columns: Vec<String>,
    /// The rows.
    pub rows: Vec<Vec<Value<'static>>>,
    /// The rows the filter kept (before grouping and the limit).
    pub matched: usize,
}

/// An error in a query: what, and where (a byte offset into it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// Where in the query (a byte offset).
    pub at: usize,
    /// What's wrong.
    pub message: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (at offset {})", self.message, self.at)
    }
}

impl std::error::Error for Error {}

fn eval(expr: &Expr, table: &dyn Table, row: usize) -> bool {
    match expr {
        Expr::And(all) => all.iter().all(|e| eval(e, table, row)),
        Expr::Or(any) => any.iter().any(|e| eval(e, table, row)),
        Expr::Not(a) => !eval(a, table, row),
        Expr::Is(c) => table.cell(row, *c) == Value::Bool(true),
        Expr::Cmp { column, op, value } => {
            let cell = table.cell(row, *column);
            match (value, &cell) {
                (Literal::Regex(re), Value::Str(s)) => re.is_match(s) == (*op == Op::Match),
                (Literal::Regex(_), _) => *op == Op::NotMatch,
                (_, Value::Null) => *op == Op::Ne,
                (Literal::Int(n), Value::Int(v) | Value::Address(v)) => compare(v.cmp(n), *op),
                (Literal::Str(s), Value::Str(v)) => compare(v.as_ref().cmp(s.as_str()), *op),
                (Literal::Bool(b), Value::Bool(v)) => compare(v.cmp(b), *op),
                _ => *op == Op::Ne,
            }
        }
    }
}

fn compare(o: Ordering, op: Op) -> bool {
    match op {
        Op::Eq => o == Ordering::Equal,
        Op::Ne => o != Ordering::Equal,
        Op::Lt => o == Ordering::Less,
        Op::Le => o != Ordering::Greater,
        Op::Gt => o == Ordering::Greater,
        Op::Ge => o != Ordering::Less,
        Op::Match | Op::NotMatch => false,
    }
}

/// Runs `query` over `table`.
///
/// # Errors
///
/// As [`find`]'s.
pub fn run(query: &Query, table: &dyn Table) -> Result<Output, Error> {
    let found = find(query, table)?;
    Ok(Output {
        rows: found.rows(table, 0..found.len()),
        columns: found.columns,
        matched: found.matched,
    })
}

/// What `query` finds in `table`, to be read a part at a time.
///
/// # Errors
///
/// If it sorts by a column that its output doesn't have.
pub fn find(query: &Query, table: &dyn Table) -> Result<Found, Error> {
    let mut found = Found::new(query, table);
    // Sorting: by the keys given, or, when grouping, the first sum (else
    // the count), largest first.
    let mut keys: Vec<(usize, bool)> = Vec::new();
    for k in &query.sort {
        let i = found.column(&k.column).ok_or_else(|| Error {
            at: 0,
            message: format!(
                "can't sort by '{}': the output's columns are {}",
                k.column,
                found.columns.join(", ")
            ),
        })?;
        keys.push((i, k.descending));
    }
    if keys.is_empty() && !query.group.is_empty() {
        let g = query.group.len();
        let sums = found.columns.len() > g + 1;
        keys.push((if sums { g + 1 } else { g }, true));
    }
    if !keys.is_empty() {
        found.sort(table, |a, b| {
            keys.iter()
                .map(|&(i, desc)| {
                    let o = a(i).order(&b(i));
                    if desc { o.reverse() } else { o }
                })
                .find(|o| o.is_ne())
                .unwrap_or(Ordering::Equal)
        });
    }
    if let Some(n) = query.limit {
        found.truncate(n);
    }
    Ok(found)
}

#[cfg(test)]
mod tests;
