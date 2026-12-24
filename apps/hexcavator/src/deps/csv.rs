//! A graph's modules, its imports, and what differs between two, as CSV:
//! rows for a spreadsheet, or another program.

use turbonop_deps::{Built, Graph, ImportStatus, Status};
use turbonop_explore::deps::compare::{Comparison, Lone, ProcessChange, Symbol};

/// A row's cells, quoted where they must be.
fn row(out: &mut String, cells: &[&str]) {
    for (i, cell) in cells.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if cell.contains([',', '"', '\n', '\r']) {
            out.push('"');
            out.push_str(&cell.replace('"', "\"\""));
            out.push('"');
        } else {
            out.push_str(cell);
        }
    }
    out.push('\n');
}

/// A module's status, in a word or two.
fn status(status: &Status) -> &'static str {
    match status {
        Status::Found { .. } => "found",
        Status::Missing { .. } => "not found",
        Status::WrongArch { .. } => "wrong architecture",
        Status::WrongVersion { .. } => "another version",
        Status::Unreadable { .. } => "unreadable",
        Status::ApiSet { known: true, .. } => "API set without a host",
        Status::ApiSet { .. } => "API set not looked up",
        Status::ApiSetHostMissing { .. } => "API set's host not found",
        Status::SharedCache => "in the dyld shared cache",
        Status::Unsearched => "not searched for",
        Status::Assembly { .. } => "assembly",
        Status::Framework { .. } => "framework",
        Status::Unknown { .. } => "not known",
        Status::Host => "the host's",
    }
}

/// Each module once, with what its file says of it.
pub(super) fn modules(g: &Graph) -> String {
    let mut out = String::new();
    row(
        &mut out,
        &[
            "Module",
            "Need",
            "Status",
            "Found by",
            "Path",
            "Format",
            "Machine",
            "Version",
            "Linked (UTC)",
            "Checksum",
            "Contents' checksum",
            "Subsystem",
            "Preferred base",
            "File size",
            "Size in memory",
            "Exports",
            "Own name",
            "Symbols",
            "SHA-256",
            "Loaded by",
        ],
    );
    let mut loaded_by: Vec<Vec<&str>> = vec![Vec::new(); g.modules.len()];
    let mut last = vec![None; g.modules.len()];
    for (i, m) in g.modules.iter().enumerate() {
        for d in &m.deps {
            // (Once, though by several names.)
            if last[d.module].replace(i) != Some(i) {
                loaded_by[d.module].push(&m.name);
            }
        }
    }
    let number = |n: Option<u64>| n.map(|n| n.to_string()).unwrap_or_default();
    let hex = |n: Option<u64>| n.map(|n| format!("{n:#x}")).unwrap_or_default();
    for ((m, need), by) in g.modules.iter().zip(g.needs()).zip(loaded_by) {
        let f = m.facts.as_ref();
        let (path, how) = match &m.status {
            Status::Found { path, how } => (path.display().to_string(), how.describe()),
            Status::WrongArch { path, .. }
            | Status::WrongVersion { path, .. }
            | Status::Unreadable { path, .. }
            | Status::Framework { dir: path }
            | Status::Assembly { dir: path } => (path.display().to_string(), ""),
            _ => (String::new(), ""),
        };
        row(
            &mut out,
            &[
                &m.name,
                need.name(),
                status(&m.status),
                how,
                &path,
                m.format.map_or("", turbonop_image::Format::name),
                m.arch.as_deref().unwrap_or(""),
                f.and_then(|f| f.version.as_deref()).unwrap_or(""),
                &match f.and_then(|f| f.built) {
                    Some(Built::At(t)) => turbonop_core::text::date_time(u64::from(t)),
                    Some(Built::Reproducible(_)) => "reproducibly".into(),
                    None => String::new(),
                },
                &hex(f.and_then(|f| f.checksum).map(|c| c.recorded.into())),
                &hex(f.and_then(|f| f.checksum).map(|c| c.real.into())),
                f.and_then(|f| f.subsystem.as_deref()).unwrap_or(""),
                &hex(f.and_then(|f| f.preferred_base)),
                &number(f.map(|f| f.file_size)),
                &number(f.and_then(|f| f.image_size)),
                &m.exports.to_string(),
                f.and_then(|f| f.own_name.as_deref()).unwrap_or(""),
                &f.map(|f| f.symbols.join("; ")).unwrap_or_default(),
                &f.and_then(|f| f.sha256)
                    .map(|h| h.iter().map(|b| format!("{b:02x}")).collect::<String>())
                    .unwrap_or_default(),
                &by.join("; "),
            ],
        );
    }
    out
}

/// Each import: who imports what from which library, and what became of it.
pub(super) fn imports(g: &Graph) -> String {
    let mut out = String::new();
    row(
        &mut out,
        &[
            "Importer",
            "Library",
            "Kind",
            "Symbol",
            "Status",
            "Forwarded to",
            "Weak",
        ],
    );
    for m in &g.modules {
        let named = m.deps.iter().flat_map(|d| {
            d.imports
                .iter()
                .map(move |i| (d.name.as_str(), d.kind.name(), i))
        });
        for (library, kind, i) in named.chain(m.unresolved.iter().map(|i| ("", "", i))) {
            let (says, to) = match &i.status {
                ImportStatus::Unchecked => ("not checked", ""),
                ImportStatus::Found => ("found", ""),
                ImportStatus::Forwarded(to) => ("forwarded", to.as_str()),
                ImportStatus::Missing => ("missing", ""),
                ImportStatus::Broken(to) => ("missing: forwarded to nothing", to.as_str()),
                ImportStatus::Circular(to) => ("missing: forwarded in a circle", to.as_str()),
                ImportStatus::Unfollowed(to) => ("forwarded, not checked", to.as_str()),
            };
            let weak = if i.weak { "weak" } else { "" };
            row(
                &mut out,
                &[&m.name, library, kind, &i.symbol(), says, to, weak],
            );
        }
    }
    out
}

/// Each thing that differs between two graphs.
pub(super) fn comparison(found: &Comparison) -> String {
    let mut out = String::new();
    row(&mut out, &["Of", "Name", "What", "Before", "After"]);
    if found.before.outcome != found.after.outcome {
        row(
            &mut out,
            &[
                "image",
                &found.after.name,
                "whether it loads",
                found.before.outcome,
                found.after.outcome,
            ],
        );
    }
    let mut lone = |list: &[Lone], before: bool| {
        for m in list {
            let (b, a) = if before {
                (m.place.as_str(), "")
            } else {
                ("", m.place.as_str())
            };
            row(&mut out, &["module", &m.name, "is there", b, a]);
        }
    };
    lone(&found.removed, true);
    lone(&found.added, false);
    for c in &found.changed {
        for d in &c.differences {
            row(&mut out, &["module", &c.name, d.what, &d.old, &d.new]);
        }
    }
    let mut symbols = |list: &[Symbol]| {
        for s in list {
            let from = s.library.as_deref().map(|l| format!(" of {l}"));
            row(
                &mut out,
                &[
                    "import",
                    &format!("{}{}", s.name, from.unwrap_or_default()),
                    &format!("imported by {}", s.importer),
                    s.old_status.unwrap_or(""),
                    s.new_status.unwrap_or(""),
                ],
            );
        }
    };
    symbols(&found.newly_missing);
    symbols(&found.no_longer_missing);
    let mut process = |of: &str, list: &[ProcessChange]| {
        for c in list {
            let text = |t: &Option<String>| t.clone().unwrap_or_default();
            row(
                &mut out,
                &[of, &c.name, &c.key, &text(&c.old), &text(&c.new)],
            );
        }
    };
    process("protection", &found.protections);
    process("requirement", &found.requirements);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn cells_are_quoted() {
        let mut out = String::new();
        super::row(&mut out, &["a", "b,c", "d\"e", "f\ng", ""]);
        assert_eq!(out, "a,\"b,c\",\"d\"\"e\",\"f\ng\",\n");
    }
}
