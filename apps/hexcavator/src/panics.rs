//! `hexcavator panics`: what a Rust program's panics cost it, and whose they
//! are (see `turbonop_explore::panics`).

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::panics::{self, Request, Response};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
What a Rust program's panics cost it, as its code and what refers to what
prove: the functions that do nothing but panic; the code in other functions
that runs only on the way to one (each block every way on from which is a
panic); and the functions and data nothing else reaches, such as what
formats a message and prints a backtrace. Then the crates whose code
panics, how (which functions it calls: a bounds check's, `unwrap's), and
the functions with the most code for it.

What isn't certain isn't counted: code after an indirect jump, and a panic
of a library loaded beside the program (std's own, with -C
prefer-dynamic). A check before a panic, and the code to unwind from one,
aren't either. A location is what a panic says of where it was
(core::panic::Location: a file, a line, and a column).";

pub(crate) const OPTIONS: &[OptionSpec] = &[options::DEBUG, options::LIMIT, options::JSON];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let image = args.one("image")?;
    let limit = args.limit()?;
    let request = Request {
        image: image.as_ref(),
        debug: args.debug(),
    };
    let found = panics::compute(session, &request)?;
    crate::out::note(found.note.as_deref());
    crate::out::answer(args, found, |found| shown(found, limit))
}

fn shown(found: &Response, limit: usize) -> String {
    let mut out = String::new();
    if let Some(path) = &found.unnamed {
        return format!(
            "there is Rust in it (it names the source file {path}), but nothing names its functions: what its panics cost isn't known\n"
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
    let _ = writeln!(out, "{} bytes are there only for panics:", found.size);
    let _ = writeln!(out, "  {:>8}  {:>6}", "bytes", "count");
    for (size, count, what) in [
        (
            found.functions.size,
            found.functions.count,
            "functions that do nothing but panic".to_string(),
        ),
        (
            found.code.size,
            found.code.count,
            format!(
                "other functions' code on the way to one ({} calls)",
                found.calls
            ),
        ),
        (
            found.reached_functions.size,
            found.reached_functions.count,
            "more functions that nothing else reaches".to_string(),
        ),
        (
            found.reached_data.map_or(0, |d| d.size),
            found.reached_data.map_or(0, |d| d.count),
            match found.reached_data {
                Some(_) => "data that nothing else reaches (at most)",
                None => "data (not counted: no symbol or pointer tells it apart)",
            }
            .to_string(),
        ),
    ] {
        let _ = writeln!(out, "  {size:>8}  {count:>6}  {what}");
    }
    let _ = writeln!(
        out,
        "They are given {} source locations ({} bytes), in {} files ({} bytes, in {} \
         copies of their names).",
        found.locations.count,
        found.locations.size,
        found.distinct_files,
        found.files.size,
        found.files.count
    );
    let more = |out: &mut String, all: usize| {
        if let Some(more) = all.checked_sub(limit).filter(|&n| n > 0) {
            let _ = writeln!(out, "  ({more} more; --limit 0 lists all)");
        }
    };
    if !found.crates.is_empty() {
        let _ = writeln!(out, "\nBy crate:");
        let _ = writeln!(
            out,
            "  {:>8}  {:>6}  {:>9}  {:>9}  crate",
            "code", "calls", "functions", "locations"
        );
        for c in &found.crates {
            let _ = writeln!(
                out,
                "  {:>8}  {:>6}  {:>9}  {:>9}  {}",
                c.code.size, c.calls, c.code.count, c.locations.count, c.name
            );
        }
    }
    if !found.kinds.is_empty() {
        let _ = writeln!(out, "\nBy what is called:\n  {:>6}  function", "calls");
        for k in found.kinds.iter().take(limit) {
            let _ = writeln!(out, "  {:>6}  {}", k.calls, k.name);
        }
        more(&mut out, found.kinds.len());
    }
    if !found.callers.is_empty() {
        let _ = writeln!(
            out,
            "\nThe functions with the most code for it:\n  {:>8}  {:>6}  {:>8}  function",
            "code", "calls", "of"
        );
        for c in found.callers.iter().take(limit) {
            let _ = writeln!(
                out,
                "  {:>8}  {:>6}  {:>8}  {}",
                c.code, c.calls, c.size, c.name
            );
        }
        more(&mut out, found.callers.len());
    }
    if !found.only.is_empty() {
        let _ = writeln!(
            out,
            "\nThe largest functions only panics need:\n  {:>8}  function",
            "bytes"
        );
        for o in found.only.iter().take(limit) {
            let _ = writeln!(out, "  {:>8}  {}", o.size, o.name);
        }
        more(&mut out, found.only.len());
    }
    out
}
