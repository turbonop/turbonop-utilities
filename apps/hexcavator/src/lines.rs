//! `hexcavator inlines`, `hexcavator sourcefiles`, and `hexcavator
//! annotations`: an image's code by the functions inlined into it, and by
//! the source files (and lines) it came from; and the strings annotated in
//! it.

use std::fmt::Write as _;
use std::path::Path;

use turbonop_explore::{Session, annotations, inlines, sourcefiles};

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::{answer, more, note};

pub(crate) const INLINES_ABOUT: &str = "\
The functions inlined into an image's code (from its PDB or DWARF), by the
bytes their inlined copies take: each with how many copies there are and how
many functions they are in. A copy's bytes are its own code, not that of
functions inlined into it, and a function folded with others (identical
code folding) counts once.";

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
An image's code by the source files it came from (from its debug
information's line tables: a PDB's, or DWARF's): headers too, for the
functions defined in them that weren't inlined (inlined code counts where
it was inlined).";

pub(crate) const SOURCEFILES_OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::value(
        &["file"],
        "<name>",
        "one file's code, by line (its path, or a regular expression that matches just one)",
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
            note(found.note.as_deref());
            answer(args, found, inlines_text)
        }
    }
}

fn copies_text(found: &inlines::Copies) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}: {} cop{}, {} bytes, inlined into {} function{}, most first:",
        found.inlinee,
        found.copies,
        if found.copies == 1 { "y" } else { "ies" },
        found.bytes,
        found.function_count,
        if found.function_count == 1 { "" } else { "s" }
    );
    let _ = writeln!(out, "  {:>8}  {:>6}  function", "bytes", "copies");
    for f in &found.functions {
        let _ = writeln!(out, "  {:>8}  {:>6}  {}", f.bytes, f.copies, f.function);
    }
    more(&mut out, found.functions.len(), found.function_count);
    let _ = writeln!(
        out,
        "\nEach copy: its own bytes, and with what is inlined into it:"
    );
    let _ = writeln!(
        out,
        "  {:>8}  {:>8}  {:<18}  function",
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
            "  {:>8}  {:>8}  {address:<18}  {}{through}",
            s.bytes, s.whole, s.function
        );
    }
    more(&mut out, found.sites.len(), found.copies);
    out
}

fn inlines_text(found: &inlines::Response) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} inline sites of {} functions: {} bytes of code, most first:",
        found.sites, found.inlinees, found.bytes
    );
    let _ = writeln!(
        out,
        "  {:>8}  {:>6}  {:>9}  inlined function",
        "bytes", "copies", "functions"
    );
    for i in &found.list {
        let _ = writeln!(
            out,
            "  {:>8}  {:>6}  {:>9}  {}",
            i.bytes, i.copies, i.functions, i.name
        );
    }
    more(&mut out, found.list.len(), found.inlinees);
    out
}

pub(crate) fn run_sourcefiles(args: &Arguments, session: &Session) -> Outcome {
    let request = sourcefiles::Request {
        image: Path::new(args.one("image")?),
        debug: args.debug(),
        limit: args.limit()?,
    };
    match args.value("file") {
        Some(name) => answer(
            args,
            sourcefiles::lines(session, &request, name)?,
            lines_text,
        ),
        None => {
            let found = sourcefiles::compute(session, &request)?;
            note(found.note.as_deref());
            answer(args, found, files_text)
        }
    }
}

fn lines_text(found: &sourcefiles::Lines) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}: {} bytes of code from {} lines, most first:",
        found.file, found.bytes, found.line_count
    );
    let _ = writeln!(out, "  {:>8}  line", "bytes");
    for l in &found.lines {
        let _ = writeln!(out, "  {:>8}  {}", l.bytes, l.line);
    }
    more(&mut out, found.lines.len(), found.line_count);
    out
}

fn files_text(found: &sourcefiles::Response) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} source files: {} bytes of code, most first:",
        found.files, found.bytes
    );
    let _ = writeln!(out, "  {:>8}  {:>6}  file", "bytes", "lines");
    for f in &found.list {
        let _ = writeln!(out, "  {:>8}  {:>6}  {}", f.bytes, f.lines, f.file);
    }
    more(&mut out, found.list.len(), found.files);
    out
}

pub(crate) fn run_annotations(args: &Arguments, session: &Session) -> Outcome {
    let request = annotations::Request {
        image: Path::new(args.one("image")?),
        debug: args.debug(),
    };
    let found = annotations::compute(session, &request)?;
    note(found.note.as_deref());
    answer(args, found, annotations_text)
}

fn annotations_text(found: &annotations::Response) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{} annotations:", found.annotations.len());
    for a in &found.annotations {
        let place = if a.file.is_empty() {
            "unknown source".to_string()
        } else {
            let name = a.file.rsplit(['\\', '/']).next().unwrap_or(&a.file);
            format!("{name}:{}", a.line)
        };
        let _ = writeln!(
            out,
            "  {:08x}  {place}{}  {}",
            a.rva.0,
            if a.inlined { " (inlined)" } else { "" },
            a.strings.join(" | ")
        );
    }
    out
}
