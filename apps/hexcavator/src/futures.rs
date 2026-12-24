//! `hexcavator futures`: the sizes of a Rust program's async functions' and
//! blocks' state machines (see `turbonop_explore::futures`).

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::futures::{self, At, Held, Request, Response};

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::num;

pub(crate) const ABOUT: &str = "\
The futures of a Rust program's async functions and blocks, by size: each
is a type the compiler makes, which holds what the function needs after
each `.await`, and so is as large as the wait that keeps the most. Under
each, its waits, with what it holds over them: `__awaitee' is the future
waited for, which is held whole (Box::pin holds a pointer).

They are named as in the debug information, which must be the full one
(debug = 2; line tables have no types). `hexcavator types --layout <name>'
gives one's bytes in order.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::FILTER,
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
    let found = futures::compute(session, &request)?;
    crate::out::notes(&found.notes);
    crate::out::answer(args, found, shown)
}

fn shown(found: &Response) -> String {
    let mut out = String::new();
    if !found.rust {
        return "no Rust in it\n".to_string();
    }
    if found.futures.is_empty() {
        return "no futures of async functions or blocks in its debug information (a crate's \
                types are there if it is compiled with debug = 2)\n"
            .to_string();
    }
    let _ = writeln!(out, "{:>11}  {:>5}  future", "bytes", "waits");
    for f in &found.futures {
        let wait = |at: At| match at {
            At::Wait(n) => Some(n),
            _ => None,
        };
        let waits = f.states.iter().filter(|s| wait(s.at).is_some()).count();
        let of = f.of_crate.as_deref().map(|c| format!("  ({c})"));
        let _ = writeln!(
            out,
            "{:>11}  {waits:>5}  {}{}",
            num(f.size),
            f.name,
            of.unwrap_or_default()
        );
        if let (Some(file), Some(line)) = (&f.source, f.line) {
            let _ = writeln!(out, "{:20}{file}:{line}", "");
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
                "{:20}{what}: {} byte{}{}{}",
                "",
                num(s.size),
                if s.size == 1 { "" } else { "s" },
                if holds.is_empty() { "" } else { ": " },
                holds.join(", ")
            );
        }
    }
    crate::out::more(&mut out, found.futures.len(), found.future_count);
    out
}

/// `page 256 ([u8; 256])`.
fn held(h: &Held) -> String {
    format!("{} {} ({})", h.name, num(h.size), h.type_name)
}
