//! A report's rows, as they are serialized.

use serde::{Serialize, Serializer};
use turbonop_size::describe;
use turbonop_size::rollup::{Report, Row};

/// A report, to be serialized: its sources, whether it is of what changed,
/// its rows from the `TOTAL` down, and what a filter left out.
#[derive(Clone, Debug)]
pub struct Rows(pub Report);

#[derive(Serialize)]
struct Form<'r> {
    sources: &'r [String],
    diff: bool,
    total: RowForm<'r>,
    #[serde(skip_serializing_if = "Option::is_none")]
    filtered: Option<Filtered>,
}

#[derive(Serialize)]
struct Filtered {
    file: i64,
    vm: i64,
}

/// A row: its sizes (of what changed, the change and the old sizes), for
/// `[N Others]` the N, and its children.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RowForm<'r> {
    name: &'r str,
    /// What a section, segment, or COFF group holds.
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'static str>,
    file: i64,
    vm: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_file: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_vm: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    other_count: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    children: Vec<RowForm<'r>>,
}

/// `row`, `depth` levels below the `TOTAL`.
fn row<'r>(report: &Report, row: &'r Row, depth: usize) -> RowForm<'r> {
    let source = depth.checked_sub(1).and_then(|d| report.sources.get(d));
    let description = match (source.map(String::as_str), report.format) {
        (Some("sections" | "segments"), Some(f)) => describe::section(f, &row.name),
        (Some("groups"), _) => describe::group(&row.name),
        _ => None,
    };
    RowForm {
        name: &row.name,
        description,
        file: row.file,
        vm: row.vm,
        old_file: report.diff.then_some(row.old_file),
        old_vm: report.diff.then_some(row.old_vm),
        other_count: (row.other_count > 0).then_some(row.other_count),
        children: (row.children.iter())
            .map(|c| self::row(report, c, depth + 1))
            .collect(),
    }
}

impl Serialize for Rows {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let report = &self.0;
        let (file, vm) = report.filtered;
        Form {
            sources: &report.sources,
            diff: report.diff,
            total: row(report, &report.total, 0),
            filtered: ((file, vm) != (0, 0)).then_some(Filtered { file, vm }),
        }
        .serialize(serializer)
    }
}
