//! `hexcavator generics`: a Rust program's generic functions, by what their
//! copies cost (see `turbonop_explore::generics`).

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::generics::{self, Instantiator, Request, Response};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
A Rust program's generic functions, by what they cost: each by its path
without its type arguments, with the size of all its copies, how many there
are, how many of them differ in their arguments (the rest are the same one,
compiled in more than one crate), and which crates caused them to be
compiled. Given text, only those whose name, or crate, has it.

A function is generic if its debug information's name, or its mangled one,
has type arguments, if it is a trait's own method (it has the type it is
used on), or if its impl was compiled for several types. Names mangled the
older way (before Rust's v0) have no type arguments: without debug
information, functions of one name are shown as one, marked `~', which two
versions of a crate can have too.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::flag(&["copies"], "each copy, with its arguments and size"),
    options::LIMIT,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let (image, text) = args.image_and("text")?;
    let limit = args.limit()?;
    let request = Request {
        image: &image,
        debug: args.debug(),
        text,
    };
    let found = generics::compute(session, &request)?;
    let copies = args.has("copies");
    crate::out::note(found.note.as_deref());
    crate::out::answer(args, found, |found| shown(found, limit, copies))
}

fn shown(found: &Response, limit: usize, copies: bool) -> String {
    let mut out = String::new();
    if let Some(path) = &found.unnamed {
        return format!(
            "there is Rust in it (it names the source file {path}), but nothing names its functions: which of its functions are generic isn't known\n"
        );
    }
    if !found.rust {
        return if found.note.is_some() {
            "nothing in it shows that it has any Rust\n"
        } else {
            "no Rust in it\n"
        }
        .to_string();
    }
    let _ = writeln!(
        out,
        "{} bytes in {} copies of {} generic functions, of {} bytes of functions:",
        found.size,
        found.copies,
        found.functions.len(),
        found.code_size
    );
    let _ = writeln!(
        out,
        "  {:>8}  {:>6}  {:>9}  function",
        "bytes", "copies", "different"
    );
    for f in found.functions.iter().take(limit) {
        let mark = if f.certain { "" } else { "~" };
        let _ = writeln!(
            out,
            "  {:>8}  {:>6}  {:>9}  {mark}{}  ({})",
            f.size, f.copies, f.instantiations, f.name, f.of_crate
        );
        let folded = match f.folded {
            0 => String::new(),
            n => format!("; {n} more folded into others"),
        };
        let _ = writeln!(out, "{:31}by {}{folded}", "", by(&f.by));
        if copies {
            for c in &f.list {
                let _ = writeln!(out, "{:31}{:>8}  {}  {}", "", c.size, c.address, c.name);
            }
        }
    }
    if let Some(more) = found.functions.len().checked_sub(limit).filter(|&n| n > 0) {
        let _ = writeln!(out, "  ({more} more; --limit 0 lists all)");
    }
    if found.functions.iter().any(|f| !f.certain) {
        let _ = writeln!(
            out,
            "\n~: compiled more than once under one name, which doesn't say whether it is\n\
             generic, or of two versions of its crate."
        );
    }
    if !found.crates.is_empty() {
        let _ = writeln!(out, "\nThe crates that caused them:");
        let _ = writeln!(out, "  {:>8}  {:>6}  crate", "bytes", "copies");
        for c in &found.crates {
            let _ = writeln!(out, "  {:>8}  {:>6}  {}", c.size, c.copies, c.name);
        }
    }
    if found.unsaid.functions > 0 {
        let _ = writeln!(
            out,
            "\nNot counted, as their names don't say whether they are generic: {} \
             ({} bytes),\neach an impl's, compiled where it is used, and for one type only.",
            match found.unsaid.functions {
                1 => "1 function".to_string(),
                n => format!("{n} functions"),
            },
            found.unsaid.size
        );
    }
    out
}

/// `shop (3 copies, 800 bytes), pricing (...)`.
fn by(crates: &[Instantiator]) -> String {
    let each: Vec<String> = crates
        .iter()
        .map(|c| format!("{} ({}, {} bytes)", c.name, copies(c.copies), c.size))
        .collect();
    each.join(", ")
}

fn copies(n: usize) -> String {
    if n == 1 {
        "1 copy".to_string()
    } else {
        format!("{n} copies")
    }
}
