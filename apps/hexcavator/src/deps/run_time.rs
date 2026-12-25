//! What the modules load by name as they run, call by call.

use std::fmt::Write as _;

use turbonop_deps::run_time::{Call, Does, Known, Of};
use turbonop_deps::{Graph, ImportStatus, Module, Status};

/// Each module's calls, if they were looked for.
pub(super) fn calls(g: &Graph, out: &mut String) {
    for m in &g.modules {
        let Some(found) = &m.run_time else { continue };
        if let Some(why) = &found.unread {
            let _ = writeln!(
                out,
                "\nWhat {} loads by name as it runs isn't known: {why}",
                m.name
            );
            continue;
        }
        if !found.calls.is_empty() {
            let _ = writeln!(out, "\n{} by name, as it runs:", m.name);
        }
        for c in &found.calls {
            let _ = writeln!(out, "  {}", call(g, m, c));
        }
        if !found.uncalled.is_empty() {
            let _ = writeln!(
                out,
                "\n{} has {}, and no call of it was found",
                m.name,
                found.uncalled.join(", ")
            );
        }
    }
}

/// A call, in a line: what it is given, how that is known, what it comes
/// to, and where it is.
fn call(g: &Graph, m: &Module, c: &Call) -> String {
    let mut out = String::new();
    let name = match (&c.name, c.ordinal) {
        (Some(n), _) => n.clone(),
        (None, Some(o)) => format!("#{o}"),
        (None, None) => "?".into(),
    };
    match &c.routine {
        Some(routine) => {
            let _ = write!(out, "{routine}({name}");
            match c.flags {
                Some(flags) => {
                    let _ = write!(out, ", {flags:#x}");
                }
                None if c.unknown_flags => out.push_str(", flags not known"),
                None => {}
            }
            out.push(')');
        }
        None => out.push_str(&name),
    }
    match c.of {
        None => {}
        Some(Of::Program) => out.push_str(" of the program"),
        Some(Of::All) => out.push_str(" of all that is loaded"),
        Some(Of::Unknown) => out.push_str(" of a library that isn't known"),
        Some(Of::Call(at)) => {
            let calls = m.run_time.iter().flat_map(|r| &r.calls);
            let of = calls
                .filter(|o| o.does != Does::LooksUp && o.address == at)
                .find_map(|o| o.name.as_deref());
            match of {
                Some(name) => {
                    let _ = write!(out, " of {name}");
                }
                None => {
                    let _ = write!(out, " of what the call at {at:#x} gives");
                }
            }
        }
    }
    let says = match c.known {
        Known::Certain => "",
        Known::Likely => "likely",
        Known::Possible if c.routine.is_some() => "possible: one of those it may be given",
        Known::Possible => "possible: a name near a call whose own isn't known",
        Known::Unknown => "the name isn't known: it is computed, or read from what changes",
    };
    let comes_to = c.dep.and_then(|d| m.deps.get(d)).map(|d| {
        if c.does == Does::LooksUp {
            // (A symbol's, as it was looked for.)
            let import = d.imports.iter().find(|i| match &c.name {
                Some(n) => i
                    .name
                    .as_ref()
                    .is_some_and(|i| i == n || i.strip_prefix('_') == Some(n) && is_macho(g)),
                None => i.ordinal == c.ordinal,
            });
            return match import.map(|i| &i.status) {
                Some(ImportStatus::Found | ImportStatus::Forwarded(_)) => "found",
                Some(s) if s.is_missing() => "not there",
                _ => "not checked",
            };
        }
        match &g.modules[d.module].status {
            Status::Found { .. } | Status::SharedCache => "found",
            Status::Missing { .. } | Status::ApiSetHostMissing { .. } => "not found",
            Status::ApiSet { known: true, .. } => "not found",
            Status::WrongArch { .. } => "only for another architecture",
            Status::WrongVersion { .. } => "only in another version",
            Status::Unreadable { .. } => "unreadable",
            Status::Unknown { .. }
            | Status::Unsearched
            | Status::ApiSet { .. }
            | Status::Assembly { .. }
            | Status::Framework { .. }
            | Status::Host => "not looked for",
        }
    });
    let not_loaded = c.dep.is_none() && c.name.is_some() && c.does == Does::Finds;
    let comes_to = comes_to
        .or(not_loaded.then_some("nothing read here loads it"))
        .unwrap_or("");
    for text in [says, comes_to] {
        if !text.is_empty() {
            let _ = write!(out, "; {text}");
        }
    }
    let _ = write!(out, "  ({:#x}", c.address);
    if let Some(function) = &c.function {
        let _ = write!(out, ", {function}");
    }
    if let Some(through) = &c.through {
        let _ = write!(out, ", through {through}");
    }
    out.push(')');
    out
}

fn is_macho(g: &Graph) -> bool {
    g.modules.first().and_then(|m| m.format) == Some(turbonop_image::Format::MachO)
}
