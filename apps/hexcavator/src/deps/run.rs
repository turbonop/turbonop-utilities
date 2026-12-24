//! What the program loaded when it was run (`--run`), beside what its files
//! say.

use std::fmt::Write as _;

use turbonop_deps::{Graph, Need};
use turbonop_explore::deps::run::{By, Failed, How, Library, Run};

use super::{is_pe, shown};

/// All of it.
pub(super) fn text(g: &Graph, run: &Run, out: &mut String) {
    let _ = writeln!(out, "\n{}", run.conclusion());
    let list = |title: &str, of: Vec<&Library>, out: &mut String| {
        if !of.is_empty() {
            let _ = writeln!(out, "{title}");
        }
        for l in of {
            let _ = writeln!(out, "  {}", library(g, l));
        }
    };
    let libraries = || run.libraries.iter();
    let as_found = libraries().filter(|l| l.module.is_some() && !l.elsewhere);
    list("Loaded, as was found:", as_found.collect(), out);
    let elsewhere = libraries().filter(|l| l.elsewhere);
    list(
        "Loaded, but from another place than was found:",
        elsewhere.collect(),
        out,
    );
    let own = libraries().filter(|l| l.module.is_none() && !l.system);
    list("Found only by running it:", own.collect(), out);
    let system = libraries().filter(|l| l.module.is_none() && l.system);
    list(
        "Found only by running it, of the system (what its libraries load is read with --system):",
        system.collect(),
        out,
    );
    if !run.not_seen.is_empty() {
        let _ = writeln!(out, "Not loaded in this run:");
        let needs = g.needs();
        for &m in &run.not_seen {
            let by_name = g.modules.iter().flat_map(|m| &m.deps);
            let by_name = by_name
                .filter(|d| d.module == m)
                .all(|d| d.kind == turbonop_deps::DepKind::RunTime);
            let how = match needs[m] {
                _ if by_name => "only by name",
                Need::Root | Need::Required => "needed to load",
                Need::Optional => "not needed",
                Need::Later => "loaded when first used",
            };
            let missing = if g.modules[m].status.is_problem() {
                ", and not found"
            } else {
                ""
            };
            let _ = writeln!(out, "  {}  ({how}{missing})", g.modules[m].name);
        }
    }
    if !run.failures.is_empty() {
        let _ = writeln!(out, "Failed:");
    }
    for f in &run.failures {
        let mut line = match f.what {
            Failed::Load => format!("{} wasn't loaded", f.name),
            Failed::Lookup => match &f.library {
                // (glibc's log doesn't say which of the two it is.)
                Some(l) if !is_pe(g) => format!("no symbol {} for {l}, or in it", f.name),
                Some(l) => format!("no symbol {} in {l}", f.name),
                None => format!("no symbol {}", f.name),
            },
            Failed::Initializer => format!("{}'s initializer said that it failed", f.name),
        };
        if let Some(why) = &f.why {
            let _ = write!(line, ": {why}");
        }
        if let Some(by) = &f.by {
            let _ = write!(line, "; {}", asker(by));
        }
        let _ = writeln!(out, "  {line}");
    }
    if run.more {
        let _ = writeln!(
            out,
            "note: more happened than is kept: these are the first {} of it",
            crate::out::num(turbonop_explore::deps::run::MAX_EVENTS)
        );
    }
    for n in &run.notes {
        let _ = writeln!(out, "note: {n}");
    }
}

/// A library loaded, in a line: where it is, how it came to be, and who asked.
fn library(g: &Graph, l: &Library) -> String {
    let mut out = format!("{}  {}", l.name, shown(&l.path, is_pe(g)));
    let how = match (l.how, &l.by) {
        (How::Name, Some(by)) => format!("by name, {}", asker(by)),
        (How::Name, None) => "by name".into(),
        (How::Linked, Some(by)) => format!("linked with {}", by.name),
        (How::Start, _) | (How::Linked, None) => "as it started".into(),
        (How::Unknown, _) => match &l.during {
            Some(name) => format!("while {name} was being loaded"),
            None => String::new(),
        },
    };
    if !how.is_empty() {
        let _ = write!(out, "  ({how})");
    }
    if l.elsewhere
        && let Some(found) = l.module.and_then(|m| g.modules[m].status.path())
    {
        let _ = write!(out, "  [found: {}]", shown(found, is_pe(g)));
    }
    if l.unloaded {
        out.push_str("  [unloaded]");
    }
    out
}

/// Who asked, and where: the call returns to the address given.
fn asker(by: &By) -> String {
    let mut out = String::from(if by.certain {
        "asked for by "
    } else {
        "likely asked for by "
    });
    out.push_str(&by.name);
    if let Some(rva) = by.rva {
        let _ = write!(out, ", just before {rva:#x}");
    }
    if let Some(function) = &by.function {
        let _ = write!(out, ", in {function}");
    }
    out
}
