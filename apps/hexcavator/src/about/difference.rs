//! `hexcavator about <image> <name> -- <base>`: a function or datum before
//! and after.

use std::fmt::Write as _;
use std::path::Path;

use turbonop_explore::Session;
use turbonop_explore::symbol_diff::{
    self, CodeDiff, DataDiff, Difference, LineDiff, Request, Response, Side, State,
};
use turbonop_explore::types::Base;

use crate::options::{Arguments, Outcome};

pub(super) fn run(
    args: &Arguments,
    image: &Path,
    name: &str,
    base: &Path,
    session: &Session,
) -> Outcome {
    let request = Request {
        image,
        debug: args.debug(),
        name,
        base: Base {
            image: base,
            debug: args.value("base-debug").map(Path::new),
        },
    };
    let response = symbol_diff::compute(session, &request)?;
    crate::out::notes(&response.notes);
    crate::out::answer(args, response, text)
}

fn text(r: &Response) -> String {
    let mut out = format!("{}\n", r.name);
    let _ = match (r.state, r.differences.as_slice()) {
        (State::Added, _) => writeln!(out, "Added: the old build doesn't have it."),
        (State::Removed, _) => writeln!(out, "Removed: the new build doesn't have it."),
        (State::Same, []) => writeln!(out, "The same in both."),
        (State::Same, all) => writeln!(out, "The same, but for its {}.", words(all)),
        (State::Changed, all) => writeln!(out, "Changed: its {}.", words(all)),
    };
    if let Some(why) = &r.absence {
        // (Of the build without it: the reason is of that one.)
        let which = match r.state {
            State::Added => "old",
            _ => "new",
        };
        let _ = writeln!(out, "In the {which} build: {why}.");
    }
    out.push('\n');
    fields(&mut out, r);
    if let Some(code) = &r.code {
        code_text(&mut out, code);
    }
    if let Some(data) = &r.data {
        let grown = r.differences.contains(&Difference::Size);
        data_text(&mut out, data, grown);
    }
    out
}

fn words(all: &[Difference]) -> String {
    let word = |d: &Difference| match d {
        Difference::Name => "name",
        Difference::Kind => "kind",
        Difference::Address => "address",
        Difference::Size => "size",
        Difference::Section => "section",
        Difference::Group => "COFF group",
        Difference::Compiland => "compiland",
        Difference::Library => "library",
        Difference::Source => "source line",
        Difference::Folding => "folding",
        Difference::Code => "code",
        Difference::References => "references",
        Difference::Data => "data",
    };
    all.iter().map(word).collect::<Vec<_>>().join(", ")
}

/// A line for each thing known of it: `~`, where that differs.
fn fields(out: &mut String, r: &Response) {
    type Of = fn(&Side) -> Option<String>;
    let all: [(&str, Of); 10] = [
        ("name", |s| Some(s.name.clone())),
        ("kind", |s| Some(s.kind.to_string())),
        ("address", |s| Some(s.address.to_string())),
        ("size", |s| {
            Some(if s.file == s.vm {
                format!("{} bytes", s.vm)
            } else {
                format!("{} bytes in the file, {} in memory", s.file, s.vm)
            })
        }),
        ("section", |s| s.placement.section.clone()),
        ("group", |s| s.placement.group.clone()),
        ("compiland", |s| s.placement.compiland.clone()),
        ("library", |s| s.placement.library.clone()),
        ("source", |s| {
            s.source
                .as_ref()
                .map(|l| format!("{}:{}", l.source, l.line))
        }),
        ("folded into", |s| s.folded_into.clone()),
    ];
    for (label, of) in all {
        let (before, after) = (r.before.as_ref(), r.after.as_ref());
        let (was, is) = (before.and_then(of), after.and_then(of));
        let both = before.is_some() && after.is_some();
        let (mark, value) = match (was, is) {
            (None, None) => continue,
            (was, is) if both && was != is => {
                let shown = |v: Option<String>| v.unwrap_or_else(|| "(none)".into());
                let grown = match (label, before, after) {
                    ("size", Some(b), Some(a)) if a.vm.max(a.file) != b.vm.max(b.file) => {
                        let by = i128::from(a.vm.max(a.file)) - i128::from(b.vm.max(b.file));
                        format!(" ({by:+})")
                    }
                    _ => String::new(),
                };
                ('~', format!("{} -> {}{grown}", shown(was), shown(is)))
            }
            (was, is) => (' ', is.or(was).unwrap_or_default()),
        };
        // (Above already, if there is one.)
        if label != "name" || mark == '~' {
            let _ = writeln!(out, "{mark} {label:<11} {value}");
        }
    }
    for (side, which) in [(&r.before, "old"), (&r.after, "new")] {
        if let Some(n) = side.as_ref().map(|s| s.copy_count).filter(|&n| n > 1) {
            let _ = writeln!(
                out,
                "  (One of {n} of its name in the {which} build, compared alone.)"
            );
        }
    }
}

/// How many lines are shown around those that differ.
const AROUND: usize = 3;

fn code_text(out: &mut String, code: &CodeDiff) {
    out.push('\n');
    if code.same_instructions {
        let _ = writeln!(
            out,
            "Its instructions are the same{}.",
            if code.references.is_empty() {
                ", and refer to the same names"
            } else {
                ", but refer to other names"
            }
        );
        for r in &code.references {
            let _ = writeln!(out, "~ {} -> {}", r.old, r.new);
        }
    }
    if let Some(l) = &code.listing {
        let _ = writeln!(
            out,
            "Its code, addresses left out: {} -> {} lines, {}% alike:",
            l.old_line_count,
            l.new_line_count,
            l.similarity / 10
        );
        changed_lines(out, &l.lines);
    }
    if let Some(why) = &code.unlisted {
        let _ = writeln!(out, "Its instructions differ (no listing: {why}).");
    }
    if code.unnamed_count > 0 {
        let _ = writeln!(
            out,
            "(It refers to {} no symbol names (a jump table, say), whose contents aren't compared.)",
            if code.unnamed_count == 1 {
                "a place that".to_string()
            } else {
                format!("{} places that", code.unnamed_count)
            }
        );
    }
}

/// The lines that differ, those around them, and how many are between.
fn changed_lines(out: &mut String, lines: &[LineDiff]) {
    let mut shown = vec![false; lines.len()];
    for (i, _) in lines.iter().enumerate().filter(|(_, l)| l.mark != ' ') {
        let end = (i + AROUND + 1).min(lines.len());
        shown[i.saturating_sub(AROUND)..end].fill(true);
    }
    let mut i = 0;
    while i < lines.len() {
        if shown[i] {
            let _ = writeln!(out, "{} {}", lines[i].mark, lines[i].text);
            i += 1;
            continue;
        }
        let same = shown[i..].iter().take_while(|s| !**s).count();
        let _ = writeln!(out, "  ... ({same} the same)");
        i += same;
    }
}

/// How many bytes of a run are shown.
const SHOWN: usize = 16;

fn data_text(out: &mut String, d: &DataDiff, grown: bool) {
    out.push('\n');
    if d.is_same() {
        let _ = if grown {
            writeln!(out, "The {} bytes that both have are the same.", d.compared)
        } else {
            writeln!(out, "Its {} bytes are the same.", d.compared)
        };
        return;
    }
    if !d.bytes.is_empty() {
        let _ = writeln!(
            out,
            "Of its first {} bytes, {} differ, by offset:",
            d.compared, d.differing
        );
    }
    for run in &d.bytes {
        let hex = |digits: &str| {
            let end = digits.len().min(SHOWN * 2);
            digits.get(..end).unwrap_or(digits).to_string()
        };
        let rest = run.size.saturating_sub(SHOWN as u64);
        let rest = if rest > 0 {
            format!(" (and {rest} more bytes)")
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "~ {:#06x}  {} -> {}{rest}",
            run.offset,
            hex(&run.old),
            hex(&run.new)
        );
    }
    if !d.pointers.is_empty() {
        let _ = writeln!(out, "Pointers that point elsewhere, by offset:");
    }
    for p in &d.pointers {
        let shown = |v: &Option<String>| v.clone().unwrap_or_else(|| "(no pointer)".into());
        let _ = writeln!(
            out,
            "~ {:#06x}  {} -> {}",
            p.offset,
            shown(&p.old),
            shown(&p.new)
        );
    }
}
