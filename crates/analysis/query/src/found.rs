//! What a query finds: rows by their places in the table, or (grouped) made.

use std::cmp::Ordering;
use std::ops::Range;

use crate::{Kind, Query, Table, Value, eval};

/// How many rows are worth a thread of their own.
const MIN_ROWS: usize = 4096;

/// What a query finds in a table: its columns, and its rows in order, whose
/// cells are read from the table as they are asked for.
#[derive(Clone, Debug)]
pub struct Found {
    /// The columns' names.
    pub columns: Vec<String>,
    /// The rows the filter kept (before grouping and the limit).
    pub matched: usize,
    rows: Rows,
}

#[derive(Clone, Debug)]
enum Rows {
    /// The table's, by index, and its columns shown.
    Of { rows: Vec<u32>, shown: Vec<usize> },
    /// Made by grouping.
    Made(Vec<Vec<Value<'static>>>),
}

impl Found {
    /// What `query`'s filter keeps, grouped or its columns selected: in the
    /// table's order, or the groups'.
    pub(crate) fn new(query: &Query, table: &dyn Table) -> Self {
        let all: Vec<u32> = (0..u32::try_from(table.rows()).unwrap_or(u32::MAX)).collect();
        let rows = match &query.filter {
            None => all,
            Some(f) => turbonop_par::map_chunks(&all, MIN_ROWS, |part| {
                let kept = part.iter().copied().filter(|&r| eval(f, table, r as usize));
                kept.collect()
            }),
        };
        let matched = rows.len();
        let names = |columns: &[usize]| -> Vec<String> {
            let all = table.columns();
            columns.iter().map(|&c| all[c].name.to_string()).collect()
        };
        if !query.group.is_empty() {
            let (columns, rows) = grouped(&query.group, rows, table);
            let mut columns = names(&columns);
            columns.insert(query.group.len(), "count".to_string());
            return Self {
                columns,
                matched,
                rows: Rows::Made(rows),
            };
        }
        let shown: Vec<usize> = match query.select.is_empty() {
            true => (0..table.columns().len()).collect(),
            false => query.select.clone(),
        };
        Self {
            columns: names(&shown),
            matched,
            rows: Rows::Of { rows, shown },
        }
    }

    /// How many rows there are.
    pub fn len(&self) -> usize {
        match &self.rows {
            Rows::Of { rows, .. } => rows.len(),
            Rows::Made(rows) => rows.len(),
        }
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The place of the column `name`, in any case.
    pub fn column(&self, name: &str) -> Option<usize> {
        let mut columns = self.columns.iter();
        columns.position(|c| c.eq_ignore_ascii_case(name))
    }

    /// The rows of `range` (those there are), whole. `table` is the one the
    /// query was asked of.
    pub fn rows(&self, table: &dyn Table, range: Range<usize>) -> Vec<Vec<Value<'static>>> {
        let end = range.end.min(self.len());
        let range = range.start.min(end)..end;
        match &self.rows {
            Rows::Of { rows, shown } => turbonop_par::map(&rows[range], MIN_ROWS, |&r| {
                let cells = shown
                    .iter()
                    .map(|&c| table.cell(r as usize, c).into_owned());
                cells.collect()
            }),
            Rows::Made(rows) => rows[range].to_vec(),
        }
    }

    /// Orders the rows (stably) by `compare`, which is given how to read two
    /// rows' cells.
    pub(crate) fn sort<'t>(
        &mut self,
        table: &'t dyn Table,
        compare: impl Fn(&dyn Fn(usize) -> Value<'t>, &dyn Fn(usize) -> Value<'t>) -> Ordering + Sync,
    ) {
        match &mut self.rows {
            Rows::Of { rows, shown } => {
                let shown = &*shown;
                turbonop_par::sort_by(rows, |&a, &b| {
                    let cell = |r: u32| move |c: usize| table.cell(r as usize, shown[c]);
                    compare(&cell(a), &cell(b))
                });
            }
            Rows::Made(rows) => {
                turbonop_par::sort_by(rows, |a, b| compare(&|c| a[c].clone(), &|c| b[c].clone()));
            }
        }
    }

    pub(crate) fn truncate(&mut self, n: usize) {
        match &mut self.rows {
            Rows::Of { rows, .. } => rows.truncate(n),
            Rows::Made(rows) => rows.truncate(n),
        }
    }

    /// Orders the rows by the column at `column` as a person looks for them:
    /// text by its letters in either case, and the numbers in it by their
    /// value (`item9` before `item10`); what is unknown last, even if
    /// `descending`. Those alike stay as they were.
    pub fn order_by(&mut self, table: &dyn Table, column: usize, descending: bool) {
        self.sort(table, |a, b| {
            let (a, b) = (a(column), b(column));
            let order = match (&a, &b) {
                (Value::Null, Value::Null) => return Ordering::Equal,
                (Value::Null, _) => return Ordering::Greater,
                (_, Value::Null) => return Ordering::Less,
                (Value::Str(a), Value::Str(b)) => natural(a, b),
                _ => a.order(&b),
            };
            if descending { order.reverse() } else { order }
        });
    }

    /// Keeps the rows that have `text`, in either case, in a cell.
    pub fn keep_with(&mut self, table: &dyn Table, text: &str) {
        let text = text.to_lowercase();
        let has = |cell: Value<'_>| match cell {
            Value::Null => false,
            Value::Str(s) => has_caseless(&s, &text),
            other => other.text().contains(&text),
        };
        match &mut self.rows {
            Rows::Of { rows, shown } => {
                *rows = turbonop_par::map_chunks(rows, MIN_ROWS, |part| {
                    let with = |&r: &u32| shown.iter().any(|&c| has(table.cell(r as usize, c)));
                    part.iter().copied().filter(with).collect()
                });
            }
            Rows::Made(rows) => rows.retain(|r| r.iter().any(|v| has(v.clone()))),
        }
    }
}

/// A row for each distinct combination of the columns `by`'s values in
/// `rows`: those, how many there are, and the sum of each column that has
/// one. And the columns that are in them, but for the count.
fn grouped(
    by: &[usize],
    rows: Vec<u32>,
    table: &dyn Table,
) -> (Vec<usize>, Vec<Vec<Value<'static>>>) {
    let is_summed = |c: &usize| {
        let c = table.columns()[*c];
        c.summable && c.kind == Kind::Int
    };
    let sums: Vec<usize> = (0..table.columns().len()).filter(is_summed).collect();
    // The rows sorted by the keys' values, then the runs of them folded.
    let key = |r: u32| by.iter().map(move |&c| table.cell(r as usize, c));
    let mut order = rows;
    turbonop_par::sort_by(&mut order, |&a, &b| {
        key(a)
            .zip(key(b))
            .map(|(x, y)| x.order(&y))
            .find(|o| o.is_ne())
            .unwrap_or(Ordering::Equal)
    });
    let mut out: Vec<Vec<Value<'static>>> = Vec::new();
    for group in order.chunk_by(|&a, &b| key(a).eq(key(b))) {
        let Some(&first) = group.first() else {
            continue;
        };
        let mut row: Vec<Value<'static>> = key(first).map(Value::into_owned).collect();
        row.push(Value::Int(group.len() as u64));
        row.extend(sums.iter().map(|&c| {
            let sizes = group.iter().map(|&r| match table.cell(r as usize, c) {
                Value::Int(n) => n,
                _ => 0,
            });
            Value::Int(sizes.fold(0, u64::saturating_add))
        }));
        out.push(row);
    }
    let columns = by.iter().copied().chain(sums).collect();
    (columns, out)
}

/// Whether `text` has `lower` (lowercase) in it, in either case.
fn has_caseless(text: &str, lower: &str) -> bool {
    if !text.is_ascii() || !lower.is_ascii() {
        return text.to_lowercase().contains(lower);
    }
    let (text, lower) = (text.as_bytes(), lower.as_bytes());
    let Some(first) = lower.first() else {
        return true;
    };
    text.windows(lower.len()).any(|w| {
        w.first().is_some_and(|c| c.to_ascii_lowercase() == *first) && w.eq_ignore_ascii_case(lower)
    })
}

/// How `a` and `b` compare by their letters in either case and by the value
/// of the numbers in them.
fn natural(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a, b);
    loop {
        let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
        let (x, y) = (digits(a), digits(b));
        if x > 0 && y > 0 {
            let ((m, rest_a), (n, rest_b)) = (a.split_at(x), b.split_at(y));
            let (m, n) = (m.trim_start_matches('0'), n.trim_start_matches('0'));
            let order = m.len().cmp(&n.len()).then_with(|| m.cmp(n));
            if order.is_ne() {
                return order;
            }
            (a, b) = (rest_a, rest_b);
            continue;
        }
        let (mut of_a, mut of_b) = (a.chars(), b.chars());
        match (of_a.next(), of_b.next()) {
            (None, None) => return Ordering::Equal,
            (None, _) => return Ordering::Less,
            (_, None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let order = match x.is_ascii() && y.is_ascii() {
                    true => x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase()),
                    false => x.to_lowercase().cmp(y.to_lowercase()),
                };
                if order.is_ne() {
                    return order;
                }
            }
        }
        (a, b) = (of_a.as_str(), of_b.as_str());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_ordered_naturally() {
        let mut all = [
            "item10", "Item9", "item9b", "item", "Élan", "éclair", "item009", "Zoo", "a",
        ];
        all.sort_by(|a, b| natural(a, b));
        assert_eq!(
            all,
            [
                "a", "item", "Item9", "item009", "item9b", "item10", "Zoo", "éclair", "Élan"
            ]
        );
        // (A number of any length.)
        let long = "9".repeat(100);
        assert_eq!(natural(&long, "10"), Ordering::Greater);
    }

    #[test]
    fn text_is_found_in_either_case() {
        for (text, lower, found) in [
            ("Std::Vector", "d::v", true),
            ("std", "std::", false),
            ("", "", true),
            ("ÉCLAIR", "éc", true),
            ("abc", "é", false),
        ] {
            assert_eq!(has_caseless(text, lower), found, "{text} {lower}");
        }
    }
}
