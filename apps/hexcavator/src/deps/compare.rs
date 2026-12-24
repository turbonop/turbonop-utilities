//! What differs between two graphs of dependencies, as text.

use std::fmt::Write as _;

use turbonop_explore::deps::compare::{Comparison, Lone, ProcessChange, Side, Symbol};

/// All of it: no list is cut.
pub(super) fn text(found: &Comparison) -> String {
    let mut out = String::new();
    let mut side = |title: &str, s: &Side| {
        let _ = write!(out, "{title}: {}", s.given);
        if s.saved {
            out.push_str("  (a saved graph)");
        }
        if let Some(system) = &s.system {
            let _ = write!(out, "  on {system}");
        }
        let _ = writeln!(out, "\n  {}", s.conclusion);
    };
    side("Before", &found.before);
    side("After", &found.after);
    lone(&mut out, "Only before:", &found.only_before);
    lone(&mut out, "Only after:", &found.only_after);
    if !found.changed.is_empty() {
        out.push_str("\nNot the same:\n");
    }
    for c in &found.changed {
        let _ = writeln!(out, "  {}", c.name);
        for d in &c.differences {
            let _ = writeln!(out, "      {}: {} -> {}", d.what, d.before, d.after);
        }
    }
    symbols(&mut out, "Imports newly missing:", &found.newly_missing);
    symbols(
        &mut out,
        "Imports missing before, and no longer:",
        &found.no_longer_missing,
    );
    process(&mut out, "Protections changed:", &found.protections);
    process(&mut out, "What it needs changed:", &found.requirements);
    if !found.differs {
        out.push_str("\nNothing differs.\n");
    }
    for n in &found.notes {
        let _ = writeln!(out, "note: {n}");
    }
    out
}

fn lone(out: &mut String, title: &str, list: &[Lone]) {
    if !list.is_empty() {
        let _ = writeln!(out, "\n{title}");
    }
    for m in list {
        let version = m.version.as_ref().map(|v| format!("  {v}"));
        let by = if m.loaded_by.is_empty() {
            String::new()
        } else {
            format!("  (by {})", m.loaded_by.join(", "))
        };
        let _ = writeln!(
            out,
            "  {}  {}{}  {}{by}",
            m.name,
            m.place,
            version.unwrap_or_default(),
            m.need
        );
    }
}

fn symbols(out: &mut String, title: &str, list: &[Symbol]) {
    if !list.is_empty() {
        let _ = writeln!(out, "\n{title}");
    }
    for s in list {
        let from = s.library.as_ref().map(|l| format!(" from {l}"));
        let weak = if s.weak { "  (weak: no failure)" } else { "" };
        // (One from any library may only have been found there.)
        let new = if s.library.is_none() {
            ""
        } else if s.before.is_none() {
            "  (not imported before)"
        } else if s.after.is_none() {
            "  (not imported after)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  {} imports {}{}{weak}{new}",
            s.importer,
            s.name,
            from.unwrap_or_default()
        );
    }
}

fn process(out: &mut String, title: &str, list: &[ProcessChange]) {
    if !list.is_empty() {
        let _ = writeln!(out, "\n{title}");
    }
    for c in list {
        let says = |what: &Option<String>| what.clone().unwrap_or_else(|| "nothing said".into());
        let _ = writeln!(
            out,
            "  {}: {} -> {}",
            c.name,
            says(&c.before),
            says(&c.after)
        );
        if let Some(why) = &c.why_after {
            let _ = writeln!(out, "      {why}");
        }
    }
}
