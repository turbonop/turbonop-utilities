//! `hexcavator refs` and `hexcavator why`: what refers to what in an image,
//! and why each function and datum is in it; and the functions of two builds
//! compared, for `hexcavator diff`.

use std::fmt::Write as _;
use std::path::Path;

use turbonop_explore::Session;
use turbonop_explore::references::{
    self, Comparison, ComparisonRequest, Found, FunctionPair, Identical, Question, Reference,
    References, Request, Response, SizedFunction, Summary, Vtables, Why,
};
use turbonop_explore::types::Base;
use turbonop_references::xref::Linker;

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::{change, num};

pub(crate) const ABOUT: &str = "\
What refers to a function or datum of an image (PE, ELF, Mach-O,
WebAssembly), and what it refers to: calls, branches, addresses its code
uses, pointers in data, exception data; from its code, relocations, and
debug information (a PDB, or DWARF).

Without a name, a summary: how much there is, and what no root reaches (a
root: the entry point, an export, a loader directory, a static
initializer).

A name is as the debug information gives it (`Square::area() const`), or
shorter if just one answers to it: without its parameters, its scope, or its
template arguments. An address (0x1400010a0, or relative to the image's start)
is what is there.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::flag(&["unreachable"], "what no root reaches, largest first"),
    options::flag(
        &["vtables"],
        "the vtables no code refers to (no constructor or destructor stores \
         them), largest first, with what does",
    ),
    options::flag(
        &["identical"],
        "functions the linker could have folded (/OPT:ICF, --icf) but \
         didn't: with the same code, that refers to the same things, by saving",
    ),
    options::LIMIT,
    options::JSON,
];

pub(crate) const WHY_ABOUT: &str = "\
Why a function or datum is in an image (PE, ELF, Mach-O, WebAssembly): the
chain of references to it from a root (the entry point, an export, a loader
directory, a static initializer); or, if none reaches it, why the linker
kept it.

A name is as the debug information gives it, or shorter if just one answers
to it (see `hexcavator help refs`), or an address.";

pub(crate) const WHY_OPTIONS: &[OptionSpec] = &[options::DEBUG, options::JSON];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let (image, name) = args.image_and("a name")?;
    let limit = args.limit()?;
    let question = if args.has("identical") {
        Question::Identical { limit }
    } else if args.has("vtables") {
        Question::Vtables { limit }
    } else if let Some(name) = name {
        Question::Of(name)
    } else {
        Question::Summary { limit }
    };
    let only = args.has("unreachable");
    answer(args, &image, question, session, |found| text(found, only))
}

pub(crate) fn run_why(args: &Arguments, session: &Session) -> Outcome {
    let (image, name) = args.image_with("name")?;
    answer(args, &image, Question::Why(name), session, |found| {
        text(found, false)
    })
}

fn answer(
    args: &Arguments,
    image: &Path,
    question: Question<'_>,
    session: &Session,
    text: impl FnOnce(&Response) -> String,
) -> Outcome {
    let request = Request {
        image,
        debug: args.debug(),
        question,
    };
    let found = references::compute(session, &request)?;
    crate::out::notes(&found.notes);
    crate::out::answer(args, found, text)
}

/// The functions of two builds compared (`hexcavator diff --only functions`).
pub(crate) fn run_comparison(
    args: &Arguments,
    old: &Path,
    new: &Path,
    session: &Session,
) -> Outcome {
    let base_debug = args.path("base-debug");
    let request = ComparisonRequest {
        image: new,
        debug: args.debug(),
        base: Base {
            image: old,
            debug: base_debug.as_deref(),
        },
        limit: args.limit()?,
    };
    let found = references::compare(session, &request)?;
    crate::out::notes(&found.notes);
    crate::out::answer(args, found, comparison)
}

/// `response` as text; of a summary, `only` what is unreachable.
fn text(response: &Response, only: bool) -> String {
    let inferred = !response.notes.is_empty();
    match &response.found {
        Found::Summary(s) => summary(s, inferred, only),
        Found::Of(r) => references_text(r),
        Found::Why(w) => why(w),
        Found::Vtables(v) => vtables(v),
        Found::Identical(i) => identical(i),
    }
}

fn summary(s: &Summary, inferred: bool, only: bool) -> String {
    let mut out = String::new();
    let empty = Vec::new();
    let list = s.unreachable.as_ref().unwrap_or(&empty);
    // (With --unreachable, still why there is no list.)
    if !only || s.unreachable_unknown.is_some() {
        totals(&mut out, s, inferred);
        if !list.is_empty() {
            out.push('\n');
        }
    }
    if list.is_empty() {
        return out;
    }
    let _ = writeln!(
        out,
        "Unreachable, largest first{}:",
        if inferred {
            " (by the references seen: a jump table's, say, may not be)"
        } else {
            " (and why the linker kept it)"
        }
    );
    for u in list {
        let _ = write!(out, "  {:>11}  {}", num(u.node.size), u.node.name);
        let _ = match &u.kept {
            None => writeln!(out),
            Some(kept) => writeln!(out, "  [{kept}]"),
        };
    }
    crate::out::more(&mut out, list.len(), s.unreachable_count.unwrap_or(0));
    out
}

fn totals(out: &mut String, s: &Summary, inferred: bool) {
    let _ = writeln!(
        out,
        "{} functions and data, {}, {}",
        num(s.node_count),
        crate::out::counted(s.reference_count, "reference", "references"),
        crate::out::counted(s.root_count, "root", "roots")
    );
    if s.undefined_count > 0 {
        let _ = writeln!(
            out,
            "It refers to {} more that it doesn't define",
            num(s.undefined_count)
        );
    }
    if let Some(why) = &s.unreachable_unknown {
        let _ = writeln!(out, "What is unreachable can't be known: {why}");
        return;
    }
    let _ = writeln!(
        out,
        "{} unreachable ({} of {} bytes)",
        num(s.unreachable_count.unwrap_or(0)),
        num(s.unreachable_size.unwrap_or(0)),
        num(s.size)
    );
    let Some(kept) = s.kept_sizes.filter(|_| !inferred) else {
        return;
    };
    let (code, data, comdat, unknown) = match s.linker {
        Linker::MachO => (
            "code kept with other code",
            "data kept with other data",
            "maybe unreferenced atoms (no -dead_strip, exports, or references not seen)",
            "in no compile unit",
        ),
        Linker::Elf => (
            "code in sections with other code (compile with -ffunction-sections)",
            "data in sections with other data (compile with -fdata-sections)",
            "maybe in sections of their own (no --gc-sections, KEEP, or references not seen)",
            "in no compile unit",
        ),
        _ => (
            "code in sections that are not COMDATs (compile with /Gy)",
            "data in sections that are not COMDATs (compile with /Gw)",
            "in COMDATs (/OPT:NOREF, /INCLUDE, or references not seen)",
            "with no section contribution",
        ),
    };
    for (bytes, what) in [
        (kept.code_not_comdat, code),
        (kept.data_not_comdat, data),
        (kept.referenced_by_those, "that those refer to"),
        (kept.in_comdats, comdat),
        (kept.not_known, unknown),
    ] {
        if bytes > 0 {
            let _ = writeln!(out, "  {:>11} bytes {what}", num(bytes));
        }
    }
}

/// A line for each thing that refers to something.
fn referrers(out: &mut String, pad: &str, list: &[Reference]) {
    for r in list {
        let _ = writeln!(out, "{pad}{} {} it", r.name, r.edge);
    }
}

fn references_text(r: &References) -> String {
    let mut out = String::new();
    let size = num(r.node.size);
    let _ = match r.reached {
        _ if r.node.undefined => writeln!(out, "{} (not defined in this object)", r.node.name),
        Some(false) => writeln!(out, "{} ({size} bytes, unreachable)", r.node.name),
        _ => writeln!(out, "{} ({size} bytes)", r.node.name),
    };
    let _ = writeln!(out, "  referred to by:");
    referrers(&mut out, "    ", &r.referrers);
    if r.node.undefined {
        return out;
    }
    if r.references.is_empty() {
        let _ = writeln!(out, "  refers to nothing");
        return out;
    }
    let _ = writeln!(out, "  refers to:");
    for t in &r.references {
        let undefined = if t.undefined { "  (undefined)" } else { "" };
        let _ = writeln!(out, "    {} {}{undefined}", t.edge, t.name);
    }
    out
}

fn why(w: &Why) -> String {
    let mut out = String::new();
    let name = &w.node.name;
    if let Some(root) = &w.kept_by {
        let _ = writeln!(out, "{name}:");
        let _ = writeln!(out, "  {}  ({})", root.name, root.reason);
        for step in w.chain.iter().flatten() {
            let _ = writeln!(out, "    {} {}", step.edge, step.name);
        }
        return out;
    }
    if let Some(why) = &w.unknown {
        let _ = writeln!(out, "{name}: what reaches it can't be known: {why}");
    } else {
        let _ = writeln!(out, "{name}: no root reaches it");
    }
    if let Some(kept) = &w.kept {
        let _ = writeln!(out, "  {kept}");
    }
    match w.referrers.as_deref() {
        None | Some([]) => {
            let _ = writeln!(out, "  and nothing refers to it");
        }
        Some(list) => {
            let reached = if w.unknown.is_some() {
                ""
            } else {
                " (none reached)"
            };
            let _ = writeln!(out, "  what refers to it{reached}:");
            referrers(&mut out, "    ", list);
        }
    }
    out
}

fn vtables(v: &Vtables) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}; {} that no code refers to ({} bytes), largest first:",
        crate::out::counted(v.vtable_count, "vtable", "vtables"),
        num(v.without_code_count),
        num(v.without_code_size)
    );
    for t in &v.without_code {
        let _ = writeln!(
            out,
            "  {:>11}  {}{}",
            num(t.node.size),
            t.node.name,
            if t.reached == Some(false) {
                "  (unreachable)"
            } else {
                ""
            }
        );
        referrers(&mut out, "                 ", &t.referrers);
    }
    crate::out::more(&mut out, v.without_code.len(), v.without_code_count);
    out
}

/// Groups of identical functions the linker didn't fold.
fn identical(found: &Identical) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} of identical functions that weren't folded into one ({} bytes would be saved), largest saving first:",
        crate::out::counted(found.group_count, "group", "groups"),
        num(found.saving)
    );
    for g in &found.groups {
        let _ = writeln!(
            out,
            "  {:>11}  {} x {} bytes:",
            num(g.saving),
            num(g.functions.len()),
            num(g.size)
        );
        for name in &g.functions {
            let _ = writeln!(out, "                 {name}");
        }
    }
    crate::out::more(&mut out, found.groups.len(), found.group_count);
    out
}

fn comparison(c: &Comparison) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Functions: {} unchanged, {} changed, {} renamed, {} added, {} removed",
        num(c.unchanged_count),
        num(c.changed_count),
        num(c.renamed_count),
        num(c.added_count),
        num(c.removed_count)
    );
    if !c.renamed.is_empty() {
        let _ = writeln!(
            out,
            "\nRenamed (the same code, another name), largest first:"
        );
        for FunctionPair {
            old, new, new_size, ..
        } in &c.renamed
        {
            let _ = writeln!(
                out,
                "  {:>11}  {new}\n               was {old}",
                num(new_size)
            );
        }
        crate::out::more(&mut out, c.renamed.len(), c.renamed_count);
    }
    if !c.changed.is_empty() {
        let _ = writeln!(
            out,
            "\nChanged (the same name, other code), by change in size:"
        );
        for f in &c.changed {
            let delta = i128::from(f.new_size) - i128::from(f.old_size);
            let _ = writeln!(out, "  {:>11}  {}", change(delta), f.new);
        }
        crate::out::more(&mut out, c.changed.len(), c.changed_count);
    }
    for (title, list, all) in [
        ("Added", &c.added, c.added_count),
        ("Removed", &c.removed, c.removed_count),
    ] {
        if list.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n{title}, largest first:");
        for SizedFunction { name, size } in list {
            let _ = writeln!(out, "  {:>11}  {name}", num(size));
        }
        crate::out::more(&mut out, list.len(), all);
    }
    out
}
