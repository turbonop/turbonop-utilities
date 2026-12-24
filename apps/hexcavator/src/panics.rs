//! `hexcavator panics`: what a Rust program's panics cost it, and whose they
//! are (see `turbonop_explore::panics`).

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::panics::{self, Request, Response};

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::num;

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
    let request = Request {
        image: image.as_ref(),
        debug: args.debug(),
        limit: args.limit()?,
    };
    let found = panics::compute(session, &request)?;
    crate::out::notes(&found.notes);
    crate::out::answer(args, found, shown)
}

fn shown(found: &Response) -> String {
    let mut out = String::new();
    if let Some(path) = &found.unnamed {
        return format!(
            "there is Rust in it (it names the source file {path}), but nothing names its functions: what its panics cost isn't known\n"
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
    let _ = writeln!(out, "{} bytes are there only for panics:", num(found.size));
    let _ = writeln!(out, "  {:>11}  {:>9}", "bytes", "count");
    for (size, count, what) in [
        (
            found.panic_functions.size,
            found.panic_functions.count,
            "functions that do nothing but panic".to_string(),
        ),
        (
            found.code.size,
            found.code.count,
            format!(
                "other functions' code on the way to one ({} calls)",
                num(found.call_count)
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
        let _ = writeln!(out, "  {:>11}  {:>9}  {what}", num(size), num(count));
    }
    let _ = writeln!(
        out,
        "They are given {} source locations ({} bytes), in {} files ({} bytes, in {} \
         copies of their names).",
        num(found.locations.count),
        num(found.locations.size),
        num(found.distinct_file_count),
        num(found.location_files.size),
        num(found.location_files.count)
    );
    if !found.crates.is_empty() {
        let _ = writeln!(out, "\nBy crate (bytes: the code's and the locations'):");
        let _ = writeln!(
            out,
            "  {:>11}  {:>11}  {:>9}  {:>9}  {:>9}  crate",
            "bytes", "code", "calls", "functions", "locations"
        );
        for c in &found.crates {
            let _ = writeln!(
                out,
                "  {:>11}  {:>11}  {:>9}  {:>9}  {:>9}  {}",
                num(c.code.size + c.locations.size),
                num(c.code.size),
                num(c.call_count),
                num(c.code.count),
                num(c.locations.count),
                c.name
            );
        }
    }
    if !found.kinds.is_empty() {
        let _ = writeln!(out, "\nBy what is called:\n  {:>9}  function", "calls");
        for k in &found.kinds {
            let _ = writeln!(out, "  {:>9}  {}", num(k.call_count), k.name);
        }
        crate::out::more(&mut out, found.kinds.len(), found.kind_count);
    }
    if !found.callers.is_empty() {
        let _ = writeln!(
            out,
            "\nThe functions with the most code for it:\n  {:>11}  {:>9}  {:>11}  function",
            "code", "calls", "of"
        );
        for c in &found.callers {
            let _ = writeln!(
                out,
                "  {:>11}  {:>9}  {:>11}  {}",
                num(c.code_size),
                num(c.call_count),
                num(c.size),
                c.name
            );
        }
        crate::out::more(&mut out, found.callers.len(), found.caller_count);
    }
    if !found.only.is_empty() {
        let _ = writeln!(
            out,
            "\nThe largest functions only panics need:\n  {:>11}  function",
            "bytes"
        );
        for o in &found.only {
            let _ = writeln!(out, "  {:>11}  {}", num(o.size), o.name);
        }
        crate::out::more(&mut out, found.only.len(), found.only_count);
    }
    out
}
