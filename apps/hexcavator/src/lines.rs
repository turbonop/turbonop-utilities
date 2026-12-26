//! `hexcavator inlines`, `hexcavator sourcefiles`, and `hexcavator
//! annotations`: an image's code by the functions inlined into it, and by
//! the source files (and lines) it came from; and the strings annotated in
//! it.

use std::fmt::Write as _;
use std::path::Path;

use turbonop_explore::{Session, annotations, inlines, sourcefiles};

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::{answer, counted, more, notes, num};

pub(crate) const INLINES_ABOUT: &str = "\
The functions inlined into an image's code (from its PDB or DWARF), by the
bytes their inlined copies take: each with how many copies there are and how
many functions they are in. A copy's bytes are its own code, not that of
functions inlined into it, and a function folded with others (identical
code folding) counts once. A .NET image compiled ahead of time (ReadyToRun)
says which methods were inlined into which, not where or how often: those
in the most methods come first.";

pub(crate) const INLINES_OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::value(
        &["of"],
        "<name>",
        "one inlined function's copies: the functions they are in, and each copy, where it is and its bytes (its name, or a regular expression that matches just one)",
    ),
    options::LIMIT,
    options::JSON,
];

pub(crate) const SOURCEFILES_ABOUT: &str = "\
An image's code by the source files it was written in (from its debug
information's line tables: a PDB's, or DWARF's): headers too, whose
functions' inlined copies count as theirs, not their callers'. A portable
PDB may have the files' own text, and any PDB may say where they are on the
Web (nothing is fetched).";

pub(crate) const SOURCEFILES_OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::value(
        &["of"],
        "<name>",
        "one file's code, by line (its path, or a regular expression that matches just one)",
    ),
    options::value(
        &["text"],
        "<name>",
        "one file's text, if the debug information has it (named as --of's)",
    ),
    options::LIMIT,
    options::JSON,
];

pub(crate) const ANNOTATIONS_ABOUT: &str = "\
The annotations in a PE image's PDB: strings its code attached to an
address (MSVC's __annotation intrinsic), with the source file and line
there, and whether they are in an inlined copy of a function (or annotate
a call to one). They take no space in the image.";

pub(crate) const ANNOTATIONS_OPTIONS: &[OptionSpec] = &[options::DEBUG, options::JSON];

pub(crate) fn run_inlines(args: &Arguments, session: &Session) -> Outcome {
    let request = inlines::Request {
        image: Path::new(args.one("image")?),
        debug: args.debug(),
        limit: args.limit()?,
    };
    match args.value("of") {
        Some(name) => answer(args, inlines::copies(session, &request, name)?, copies_text),
        None => {
            let found = inlines::compute(session, &request)?;
            notes(&found.notes);
            answer(args, found, inlines_text)
        }
    }
}

/// What an inlined function is in, of a list that doesn't say where.
fn unplaced_copies(found: &inlines::Copies) -> String {
    let mut out = String::new();
    let count = counted(found.function_count, "function", "functions");
    let _ = writeln!(
        out,
        "{}: inlined into {count} (how often, and how many bytes, isn't recorded):",
        found.inlinee
    );
    for f in &found.functions {
        let _ = writeln!(out, "  {}{}", f.function, of_instances(f.instance_count));
    }
    more(&mut out, found.functions.len(), found.function_count);
    out
}

/// What to say after the first of `count` instances of a generic function.
pub(crate) fn of_instances(count: Option<u32>) -> String {
    let count = count.map(|count| format!("  (or others of its {} instances)", num(count)));
    count.unwrap_or_default()
}

fn copies_text(found: &inlines::Copies) -> String {
    if found.unplaced {
        return unplaced_copies(found);
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}: {}, {} bytes, inlined into {}, most first:",
        found.inlinee,
        counted(found.copy_count, "copy", "copies"),
        num(found.size),
        counted(found.function_count, "function", "functions")
    );
    let _ = writeln!(out, "  {:>11}  {:>9}  function", "bytes", "copies");
    for f in &found.functions {
        let _ = writeln!(
            out,
            "  {:>11}  {:>9}  {}",
            num(f.size),
            num(f.copy_count),
            f.function
        );
    }
    more(&mut out, found.functions.len(), found.function_count);
    let _ = writeln!(
        out,
        "\nEach copy: its own bytes, and with what is inlined into it:"
    );
    let _ = writeln!(
        out,
        "  {:>11}  {:>11}  {:<18}  function",
        "bytes", "whole", "address"
    );
    for s in &found.sites {
        let address = s.address.map(|a| a.to_string()).unwrap_or_default();
        let through = match &s.through {
            Some(name) => format!("  (in {name}, inlined there)"),
            None => String::new(),
        };
        let _ = writeln!(
            out,
            "  {:>11}  {:>11}  {address:<18}  {}{through}",
            num(s.size),
            num(s.whole_size),
            s.function
        );
    }
    more(&mut out, found.sites.len(), found.copy_count);
    out
}

/// The functions inlined, of a list that doesn't say where.
fn unplaced_text(found: &inlines::Response) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} inlined into others, those in the most functions first:",
        counted(found.inlinee_count, "function", "functions")
    );
    let _ = writeln!(out, "  {:>9}  inlined function", "functions");
    for i in &found.inlinees {
        let _ = writeln!(out, "  {:>9}  {}", num(i.function_count), i.name);
    }
    more(&mut out, found.inlinees.len(), found.inlinee_count);
    out
}

fn inlines_text(found: &inlines::Response) -> String {
    if found.unplaced && found.inlinee_count > 0 {
        return unplaced_text(found);
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} of {}: {} bytes of code, most first:",
        counted(found.site_count, "inline site", "inline sites"),
        counted(found.inlinee_count, "function", "functions"),
        num(found.size)
    );
    let _ = writeln!(
        out,
        "  {:>11}  {:>9}  {:>9}  inlined function",
        "bytes", "copies", "functions"
    );
    for i in &found.inlinees {
        let _ = writeln!(
            out,
            "  {:>11}  {:>9}  {:>9}  {}",
            num(i.size),
            num(i.copy_count),
            num(i.function_count),
            i.name
        );
    }
    more(&mut out, found.inlinees.len(), found.inlinee_count);
    out
}

pub(crate) fn run_sourcefiles(args: &Arguments, session: &Session) -> Outcome {
    let request = sourcefiles::Request {
        image: Path::new(args.one("image")?),
        debug: args.debug(),
        limit: args.limit()?,
    };
    match (args.value("of"), args.value("text")) {
        (Some(_), Some(_)) => Err(options::misused("give --of or --text, not both")),
        (Some(name), None) => answer(
            args,
            sourcefiles::lines(session, &request, name)?,
            lines_text,
        ),
        (None, Some(name)) => {
            let found = sourcefiles::text(session, &request, name)?;
            if found.text.is_none() && !args.has("json") {
                return Err(options::Failure::Failed(no_text(&found)));
            }
            answer(args, found, |found| found.text.clone().unwrap_or_default())
        }
        (None, None) => {
            let found = sourcefiles::compute(session, &request)?;
            notes(&found.notes);
            answer(args, found, files_text)
        }
    }
}

/// Why a source file's text isn't shown.
fn no_text(found: &sourcefiles::Text) -> String {
    let source = &found.source;
    let is_at = match &found.url {
        Some(url) => format!("; it says that it is at {url}"),
        None => String::new(),
    };
    format!("the debug information doesn't have the text of {source}{is_at}")
}

fn lines_text(found: &sourcefiles::Lines) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}: {} bytes of code from {} lines, most first:",
        found.source,
        num(found.size),
        num(found.line_count)
    );
    let _ = writeln!(out, "  {:>11}  line", "bytes");
    for l in &found.lines {
        let _ = writeln!(out, "  {:>11}  {}", num(l.size), l.line);
    }
    more(&mut out, found.lines.len(), found.line_count);
    out
}

fn files_text(found: &sourcefiles::Response) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}: {} bytes of code, most first:",
        counted(found.file_count, "source file", "source files"),
        num(found.size)
    );
    let _ = writeln!(out, "  {:>11}  {:>9}  file", "bytes", "lines");
    for f in &found.files {
        let _ = writeln!(
            out,
            "  {:>11}  {:>9}  {}{}",
            num(f.size),
            num(f.line_count),
            f.source,
            if f.is_embedded { " (embedded)" } else { "" }
        );
    }
    more(&mut out, found.files.len(), found.file_count);
    out
}

pub(crate) fn run_annotations(args: &Arguments, session: &Session) -> Outcome {
    let request = annotations::Request {
        image: Path::new(args.one("image")?),
        debug: args.debug(),
    };
    let found = annotations::compute(session, &request)?;
    notes(&found.notes);
    answer(args, found, annotations_text)
}

fn annotations_text(found: &annotations::Response) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}:",
        counted(found.annotations.len(), "annotation", "annotations")
    );
    for a in &found.annotations {
        let place = if a.source.is_empty() {
            "unknown source".to_string()
        } else {
            let name = a.source.rsplit(['\\', '/']).next().unwrap_or(&a.source);
            format!("{name}:{}", a.line)
        };
        let _ = writeln!(
            out,
            "  {}  {place}{}  {}",
            a.rva,
            if a.inlined { " (inlined)" } else { "" },
            a.strings.join(" | ")
        );
    }
    out
}
