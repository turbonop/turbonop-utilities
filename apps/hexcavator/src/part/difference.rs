//! `hexcavator part <image> <name> -- <base>`: a part before and after.

use std::fmt::Write as _;
use std::path::Path;

use turbonop_explore::Session;
use turbonop_explore::part::compare::{self, BuildChange, Changes, Comparison, Side, State, Total};
use turbonop_explore::part::{Kind, Request};
use turbonop_explore::types::Base;

use super::{a_kind, build};
use crate::options::{Arguments, Outcome};
use crate::out::{answer, more};

pub(super) fn run(
    args: &Arguments,
    request: &Request<'_>,
    base: &Path,
    session: &Session,
) -> Outcome {
    let base = Base {
        image: base,
        debug: args.value("base-debug").map(Path::new),
    };
    let found = compare::compute(session, request, &base)?;
    for (which, side) in [("old", &found.before), ("new", &found.after)] {
        for note in side.iter().flat_map(|s| &s.notes) {
            crate::out::notes(&[format!("in the {which} build: {note}")]);
        }
    }
    answer(args, found, text)
}

fn text(c: &Comparison) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", c.name);
    let either = c.after.as_ref().or(c.before.as_ref());
    let of = either
        .and_then(|s| s.within.as_ref())
        .map(|w| format!(", as far as it is in {} ({})", w.name, a_kind(w.kind)))
        .unwrap_or_default();
    let what = a_kind(c.kind);
    let _ = match c.state {
        State::Added => writeln!(out, "Added: {what}{of}; the old build doesn't have it."),
        State::Removed => writeln!(out, "Removed: {what}{of}; the new build doesn't have it."),
        State::Changed => writeln!(out, "Changed: {what}{of}."),
        State::SameSizes => writeln!(out, "The same sizes in both: {what}{of}."),
    };
    if let Some(why) = &c.absence {
        let which = match c.state {
            State::Added => "old",
            _ => "new",
        };
        let _ = writeln!(out, "In the {which} build: {why}.");
    }
    if let (Some(before), Some(after)) = (&c.before, &c.after)
        && before.name != after.name
    {
        let _ = writeln!(out, "In the old build: {}", before.name);
    }
    let _ = writeln!(out, "\n  {:>10} {:>10} {:>10}", "before", "after", "change");
    let size = |s: &Option<Side>| s.as_ref().map(|s| s.size).unwrap_or_default();
    let (b, a) = (size(&c.before), size(&c.after));
    for (before, after, what) in [
        (b.file, a.file, "bytes in the file"),
        (b.vm, a.vm, "bytes in memory"),
    ] {
        let change = signed(before, after);
        let _ = writeln!(out, "  {before:>10} {after:>10} {change:>10}  {what}");
    }
    changes(&mut out, "Sections it is in", &c.section_changes);
    changes(&mut out, "COFF groups", &c.group_changes);
    let libraries = match c.kind {
        Kind::Object => "Its library",
        _ => "Libraries",
    };
    changes(&mut out, libraries, &c.library_changes);
    changes(&mut out, "Objects", &c.object_changes);
    changes(&mut out, "Symbols", &c.symbol_changes);
    builds(&mut out, &c.build_changes, c);
    out
}

/// `after - before`, with its sign.
fn signed(before: u64, after: u64) -> String {
    match after.cmp(&before) {
        std::cmp::Ordering::Equal => "0".into(),
        std::cmp::Ordering::Greater => format!("+{}", after - before),
        std::cmp::Ordering::Less => format!("-{}", before - after),
    }
}

/// How a mark says what became of something.
fn mark(state: State) -> char {
    match state {
        State::Added => '+',
        State::Removed => '-',
        State::Changed => '~',
        State::SameSizes => ' ',
    }
}

fn changes(out: &mut String, title: &str, all: &Changes) {
    if all.changed_count == 0 {
        return;
    }
    let _ = writeln!(
        out,
        "\n{title} that differ, {} ({} have the same size):",
        all.changed_count, all.same_count
    );
    let _ = writeln!(
        out,
        "  {:>10} {:>10} {:>10} {:>10}  name",
        "file", "change", "memory", "change"
    );
    for c in &all.changed {
        let of = |t: Option<Total>| t.unwrap_or_default();
        let (b, a) = (of(c.before), of(c.after));
        let copies = match (b.copy_count, a.copy_count) {
            (b, a) if b == a || b == 0 || a == 0 => String::new(),
            (b, a) => format!("  ({b} of that name before, {a} after)"),
        };
        let was = (c.old_name.as_ref())
            .map(|w| format!("  (was {w})"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "{} {:>10} {:>10} {:>10} {:>10}  {}{was}{copies}",
            mark(c.state),
            a.size.file,
            signed(b.size.file, a.size.file),
            a.size.vm,
            signed(b.size.vm, a.size.vm),
            c.name
        );
    }
    more(out, all.changed.len(), all.changed_count);
}

fn builds(out: &mut String, all: &[BuildChange], c: &Comparison) {
    for (state, title) in [
        (State::Removed, "Built before with"),
        (State::Added, "Built now with"),
    ] {
        let mut of = all.iter().filter(|b| b.state == state).peekable();
        if of.peek().is_some() {
            let _ = writeln!(out, "\n{title}:");
            of.for_each(|b| build(out, &b.build, c.kind));
        }
    }
    more(out, all.len(), c.build_change_count);
}
