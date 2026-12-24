//! `hexcavator generics`: a Rust program's generic functions, by what their
//! copies cost (see `turbonop_explore::generics`).

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::generics::{self, Instantiator, Request, Response};

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::num;

pub(crate) const ABOUT: &str = "\
A Rust program's generic functions, by what they cost: each by its path
without its type arguments, with the size of all its copies, how many there
are, how many of them differ in their arguments (the rest are the same one,
compiled in more than one crate), and which crates caused them to be
compiled.

A function is generic if its debug information's name, or its mangled one,
has type arguments, if it is a trait's own method (it has the type it is
used on), or if its impl was compiled for several types. Names mangled the
older way (before Rust's v0) have no type arguments: without debug
information, functions of one name are shown as one, marked `~', which two
versions of a crate can have too.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::flag(&["copies"], "each copy, with its arguments and size"),
    options::value(
        &["filter"],
        "<text>",
        "only those whose names, or crates' names, have it, in any case",
    ),
    options::LIMIT,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let request = Request {
        image: args.one("image")?.as_ref(),
        debug: args.debug(),
        filter: args.value("filter"),
        limit: args.limit()?,
    };
    let found = generics::compute(session, &request)?;
    let copies = args.has("copies");
    crate::out::notes(&found.notes);
    // (As many crates of each as anyone reads, unless all is asked for.)
    let crates = if request.limit == 0 {
        usize::MAX
    } else {
        CRATES_NAMED
    };
    crate::out::answer(args, found, |found| shown(found, copies, crates))
}

/// The crates named as each function's, unless all of a list is asked for.
const CRATES_NAMED: usize = 5;

fn shown(found: &Response, copies: bool, crates: usize) -> String {
    let mut out = String::new();
    if let Some(path) = &found.unnamed {
        return format!(
            "there is Rust in it (it names the source file {path}), but nothing names its functions: which of its functions are generic isn't known\n"
        );
    }
    if !found.rust {
        return if found.notes.is_empty() {
            "no Rust in it\n"
        } else {
            "nothing in it shows that it has any Rust\n"
        }
        .to_string();
    }
    let _ = writeln!(
        out,
        "{} bytes in {} of {}, of {} bytes of functions:",
        num(found.size),
        copies_of(found.copy_count),
        crate::out::counted(
            found.function_count,
            "generic function",
            "generic functions"
        ),
        num(found.code_size)
    );
    let _ = writeln!(
        out,
        "  {:>11}  {:>9}  {:>9}  function",
        "bytes", "copies", "different"
    );
    for f in &found.functions {
        let mark = if f.certain { "" } else { "~" };
        let _ = writeln!(
            out,
            "  {:>11}  {:>9}  {:>9}  {mark}{}  ({})",
            num(f.size),
            num(f.copy_count),
            num(f.instantiation_count),
            f.name,
            f.of_crate
        );
        let folded = match f.folded_count {
            0 => String::new(),
            n => format!("; {} more folded into others", num(n)),
        };
        let _ = writeln!(out, "{:36}by {}{folded}", "", by(&f.instantiators, crates));
        if copies {
            for c in &f.copies {
                let _ = writeln!(
                    out,
                    "{:36}{:>11}  {}  {}",
                    "",
                    num(c.size),
                    c.address,
                    c.name
                );
            }
        }
    }
    crate::out::more(&mut out, found.functions.len(), found.function_count);
    if found.functions.iter().any(|f| !f.certain) {
        let _ = writeln!(
            out,
            "\n~: compiled more than once under one name, which doesn't say whether it is\n\
             generic, or of two versions of its crate."
        );
    }
    if !found.crates.is_empty() {
        let _ = writeln!(out, "\nThe crates that caused them:");
        let _ = writeln!(out, "  {:>11}  {:>9}  crate", "bytes", "copies");
        for c in &found.crates {
            let _ = writeln!(
                out,
                "  {:>11}  {:>9}  {}",
                num(c.size),
                num(c.copy_count),
                c.name
            );
        }
    }
    if found.unsaid.function_count > 0 {
        let _ = writeln!(
            out,
            "\nNot counted, as their names don't say whether they are generic: {} \
             ({} bytes),\neach an impl's, compiled where it is used, and for one type only.",
            match found.unsaid.function_count {
                1 => "1 function".to_string(),
                n => format!("{} functions", num(n)),
            },
            num(found.unsaid.size)
        );
    }
    out
}

/// `shop (3 copies, 800 bytes), pricing (...)`: the first `most`, and how
/// many more there are.
fn by(crates: &[Instantiator], most: usize) -> String {
    let mut each: Vec<String> = crates
        .iter()
        .take(most)
        .map(|c| {
            format!(
                "{} ({}, {} bytes)",
                c.name,
                copies_of(c.copy_count),
                num(c.size)
            )
        })
        .collect();
    if crates.len() > most {
        let more = crates.len() - most;
        each.push(format!(
            "and {} more",
            crate::out::counted(more, "crate", "crates")
        ));
    }
    each.join(", ")
}

fn copies_of(n: usize) -> String {
    if n == 1 {
        "1 copy".to_string()
    } else {
        format!("{} copies", num(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As many crates as asked for, and how many there are besides.
    #[test]
    fn crates_named() {
        let of = |name: &str| Instantiator {
            name: name.to_string(),
            copy_count: 1,
            size: 1200,
        };
        let all = [of("a"), of("b"), of("c")];
        assert_eq!(by(&all, 1), "a (1 copy, 1,200 bytes), and 2 crates more");
        assert!(by(&all, 2).ends_with(", and 1 crate more"));
        assert!(by(&all, 3).ends_with("c (1 copy, 1,200 bytes)"));
    }
}
