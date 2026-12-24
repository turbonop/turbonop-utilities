//! A type's layout in two builds, as text: a line for each part, with
//! where it was and is, and what became of it.

use std::fmt::Write as _;

use turbonop_explore::types::{Change, LayoutDiff, Outline, Part, PartDiff, VariantDiff};

use super::{at, extent, label, variant_title};

/// A part's line.
struct Row {
    /// `+`, `-`, `~` (changed), or a space.
    mark: char,
    before: String,
    after: String,
    size: String,
    label: String,
    type_name: String,
    changes: String,
}

pub(super) fn text(d: &LayoutDiff) -> String {
    let mut out = heading(d);
    // Those always there (a discriminant is), then each variant's.
    let mut fixed: Vec<&PartDiff> = d.parts.iter().collect();
    for tag in d
        .variant_parts
        .iter()
        .filter_map(|v| v.discriminant.as_ref())
    {
        let after = fixed.iter().rposition(|p| offset(p) <= offset(tag));
        fixed.insert(after.map_or(0, |i| i + 1), tag);
    }
    let mut sections = vec![(None, fixed.into_iter().map(row).collect::<Vec<_>>())];
    for v in d.variant_parts.iter().flat_map(|part| &part.variants) {
        sections.push((Some(title(v)), v.parts.iter().map(row).collect()));
    }
    let width = |least: usize, of: &dyn Fn(&Row) -> usize| {
        let rows = sections.iter().flat_map(|s| &s.1);
        rows.map(of).max().unwrap_or(0).max(least)
    };
    let w0 = width(6, &|r| r.before.len());
    let w1 = width(6, &|r| r.after.len());
    let w2 = width(4, &|r| r.size.len());
    let w3 = width(0, &|r| r.label.chars().count());
    let w4 = width(0, &|r| r.type_name.chars().count());
    let _ = writeln!(
        out,
        "    {:>w0$}  {:>w1$}  {:>w2$}  part",
        "before", "after", "size"
    );
    for (title, rows) in &sections {
        if let Some(title) = title {
            let _ = writeln!(out, "{title}");
        }
        for r in rows {
            let line = format!(
                "  {} {:>w0$}  {:>w1$}  {:>w2$}  {:<w3$}  {:<w4$}  {}",
                r.mark, r.before, r.after, r.size, r.label, r.type_name, r.changes
            );
            let _ = writeln!(out, "{}", line.trim_end());
        }
    }
    out
}

/// Its name, and its size and what it wastes in each build.
fn heading(d: &LayoutDiff) -> String {
    let union = |o: &Outline| if o.is_union { "union " } else { "" };
    let wasted = |o: &Outline| {
        if o.incomplete {
            "unknown".to_string()
        } else {
            o.waste.to_string()
        }
    };
    match (&d.before, &d.after) {
        (Some(a), Some(b)) => {
            let size = match (a.size, b.size) {
                (Some(a), Some(b)) if a != b => {
                    let change = i128::from(b) - i128::from(a);
                    format!("{a} -> {b} bytes, {change:+}")
                }
                (a, b) if a == b => bytes(b),
                (a, b) => format!("{} -> {}", bytes(a), bytes(b)),
            };
            let (old, new) = (wasted(a), wasted(b));
            let waste = if old == new {
                format!("{new} wasted")
            } else {
                format!("wasted {old} -> {new}")
            };
            let was = match (a.is_union, b.is_union) {
                (true, false) => ", which was a union",
                (false, true) => ", which wasn't a union",
                _ => "",
            };
            let same = if d.differs { "" } else { ": not changed" };
            format!("{}{}{was} ({size}; {waste}){same}\n", union(b), d.name)
        }
        (Some(o), None) | (None, Some(o)) => {
            let which = if d.after.is_some() {
                "added"
            } else {
                "removed"
            };
            let (name, size, waste) = (&d.name, bytes(o.size), wasted(o));
            format!("{}{name} ({size}; {waste} wasted): {which}\n", union(o))
        }
        (None, None) => String::new(),
    }
}

/// A size, if it is recorded.
fn bytes(size: Option<u64>) -> String {
    size.map_or_else(|| "size unknown".into(), |n| format!("{n} bytes"))
}

/// Where a part is, or was.
fn offset(p: &PartDiff) -> u64 {
    p.after
        .as_ref()
        .or(p.before.as_ref())
        .and_then(|p| p.offset)
        .unwrap_or(0)
}

fn mark(changes: &[Change]) -> char {
    match changes {
        [] => ' ',
        [Change::Added] => '+',
        [Change::Removed] => '-',
        _ => '~',
    }
}

fn words(changes: &[Change]) -> String {
    let word = |c: &Change| match c {
        Change::Added => "added",
        Change::Removed => "removed",
        Change::Moved => "moved",
        Change::Resized => "resized",
        Change::Retyped => "another type",
        Change::TypeChanged => "its type's layout changed",
        Change::WhenChanged => "another discriminant",
    };
    changes.iter().map(word).collect::<Vec<_>>().join(", ")
}

/// What `of` says of a part in each build: once, if that is the same.
fn both(p: &PartDiff, of: impl Fn(&Part) -> String) -> String {
    match (p.before.as_ref().map(&of), p.after.as_ref().map(&of)) {
        (Some(a), Some(b)) if a != b => format!("{a} -> {b}"),
        (a, b) => b.or(a).unwrap_or_default(),
    }
}

fn row(p: &PartDiff) -> Row {
    Row {
        mark: mark(&p.changes),
        before: p.before.as_ref().map(at).unwrap_or_default(),
        after: p.after.as_ref().map(at).unwrap_or_default(),
        size: both(p, extent),
        label: both(p, label),
        type_name: both(p, |p| p.type_name.clone()),
        changes: words(&p.changes),
    }
}

/// A variant's line, and what became of it.
fn title(v: &VariantDiff) -> String {
    let of = |s: &turbonop_explore::types::VariantState| {
        variant_title(&v.name, s.when.as_ref(), s.uninhabited)
    };
    let (old, new) = (v.before.as_ref().map(of), v.after.as_ref().map(of));
    let changes = words(&v.changes);
    let line = match (old, new) {
        (Some(old), Some(new)) if old != new => {
            let was = old.split_once(": ").map_or(old.as_str(), |o| o.1);
            format!("{new}  (was {was})")
        }
        (_, Some(new)) if changes.is_empty() => new,
        (old, new) => format!("{}  {changes}", new.or(old).unwrap_or_default()),
    };
    format!("  {} {line}", mark(&v.changes))
}
