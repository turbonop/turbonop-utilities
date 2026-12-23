//! `hexcavator futures`: the sizes of a Rust program's async functions' and
//! blocks' state machines (see `turbonop_explore::futures`).

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::futures::{self, At, Held, Request, Response};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
The futures of a Rust program's async functions and blocks, by size: each
is a type the compiler makes, which holds what the function needs after
each `.await`, and so is as large as the wait that keeps the most. Under
each, its waits, with what it holds over them: `__awaitee' is the future
waited for, which is held whole (Box::pin holds a pointer). Given text,
only those whose names have it.

They are named as in the debug information, which must be the full one
(debug = 2; line tables have no types). `hexcavator types --layout <name>'
gives one's bytes in order.";

pub(crate) const OPTIONS: &[OptionSpec] = &[options::DEBUG, options::LIMIT, options::JSON];

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    let (image, text) = args.image_and("text")?;
    let limit = args.limit()?;
    let request = Request {
        image: &image,
        debug: args.debug(),
        text,
    };
    let found = futures::compute(&Session::new(slice), &request)?;
    crate::out::answer(args, found, |found| shown(found, limit))
}

fn shown(found: &Response, limit: usize) -> String {
    let mut out = String::new();
    if !found.rust {
        return "no Rust in it\n".to_string();
    }
    if found.futures.is_empty() {
        return "no futures of async functions or blocks in its debug information (a crate's \
                types are there if it is compiled with debug = 2)\n"
            .to_string();
    }
    let _ = writeln!(out, "{:>8}  {:>5}  future", "bytes", "waits");
    for f in found.futures.iter().take(limit) {
        let wait = |at: At| match at {
            At::Wait(n) => Some(n),
            _ => None,
        };
        let waits = f.states.iter().filter(|s| wait(s.at).is_some()).count();
        let of = f.of_crate.as_deref().map(|c| format!("  ({c})"));
        let _ = writeln!(
            out,
            "{:>8}  {waits:>5}  {}{}",
            f.size,
            f.name,
            of.unwrap_or_default()
        );
        if let (Some(file), Some(line)) = (&f.file, f.line) {
            let _ = writeln!(out, "{:17}{file}:{line}", "");
        }
        for s in &f.states {
            let what = match s.at {
                At::Start => "at its start".to_string(),
                At::Wait(n) => format!("wait {n}"),
                At::End => continue,
                At::Unknown => s.name.clone(),
            };
            let holds: Vec<String> = s.holds.iter().map(held).collect();
            let _ = writeln!(
                out,
                "{:17}{what}: {} byte{}{}{}",
                "",
                s.size,
                if s.size == 1 { "" } else { "s" },
                if holds.is_empty() { "" } else { ": " },
                holds.join(", ")
            );
        }
    }
    if let Some(more) = found.futures.len().checked_sub(limit).filter(|&n| n > 0) {
        let _ = writeln!(out, "  ({more} more; --limit 0 lists all)");
    }
    out
}

/// `page 256 ([u8; 256])`.
fn held(h: &Held) -> String {
    format!("{} {} ({})", h.name, h.size, h.type_name)
}
