//! `hexcavator init`: what runs when an image is loaded, before its `main`,
//! with what each function calls.

use std::fmt::Write as _;
use std::path::Path;

use turbonop_explore::Session;
use turbonop_explore::init::{self, Calls, Function, Request, Response};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
What runs when an image is loaded, before its own code's main (of a
library: when it's loaded), in the order it runs, with what each function
calls (from its PDB or DWARF):

  PE: TLS callbacks, the entry point, then the CRT's lists: runtime
      checks' (.rtc$I*), C initializers (.CRT$XI*), C++ dynamic
      initializers (.CRT$XC*: global objects' constructors); then main,
      wmain, WinMain (or DllMain).
  ELF: .preinit_array, DT_INIT, .ctors, .init_array, the entry point; main.
  Mach-O: __mod_init_func (or __init_offsets), the entry point (main).

A function shown before is shown again as \"(above)\".";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::value(
        &["depth"],
        "<n>",
        "how many levels of callees to show (default 2; 0: none)",
    ),
    options::flag(
        &["json"],
        "as JSON (each function's direct callees counted)",
    ),
    options::flag(
        &["calls"],
        "(with --json) each function listed with what it calls (its \"calls\", as --callees \
         gives them)",
    ),
    options::value(
        &["callees"],
        "<node>",
        "(with --json) what the function node <node> calls, for an editor's tree",
    ),
    options::value(
        &["debug", "pdb"],
        "<path>",
        "its debug information: a PDB, or a file with its DWARF",
    ),
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let image = Path::new(args.one("image")?);
    let json = args.has("json");
    for name in ["calls", "callees"] {
        if args.has(name) && !json {
            return Err(options::misused(format!("--{name} is for --json")));
        }
    }
    let depth = args.number("depth")?.unwrap_or(2);
    let request = Request {
        image,
        debug: args.debug(),
        calls: match (json, args.has("calls")) {
            (true, true) => Calls::Direct,
            (true, false) => Calls::Counted,
            (false, _) => Calls::Tree(depth),
        },
    };
    if let Some(node) = args.number("callees")? {
        let found = init::callees(session, &request, node)?;
        return crate::out::answer(args, found, |_| String::new());
    }
    let found = init::compute(session, &request)?;
    crate::out::note(found.note.as_deref());
    crate::out::answer(args, found, |found| {
        let name = image.file_name().unwrap_or(image.as_os_str());
        text(found, &name.to_string_lossy())
    })
}

fn text(found: &Response, file: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{file}: {}",
        if found.library {
            "what runs when it is loaded"
        } else {
            "what runs before main"
        }
    );
    if found.phases.is_empty() && !found.unknown.is_empty() {
        let _ = writeln!(out, "\nNothing that the image shows.");
    } else if found.phases.is_empty() {
        let _ = writeln!(out, "\nNothing: no initializers, no entry point.");
    }
    for p in &found.phases {
        let _ = writeln!(out, "\n{}: {}", p.name, p.detail);
        for (i, f) in p.entries.iter().enumerate() {
            let number = if p.entries.len() > 1 {
                format!("{:>3}  ", i + 1)
            } else {
                "  ".into()
            };
            if f.node.is_none() {
                let _ = writeln!(out, "{number}{}  (no function known there)", f.name);
                continue;
            }
            let above = if f.above { "  (above)" } else { "" };
            let _ = writeln!(out, "{number}{}{}{above}", f.name, place(f));
            callees(&mut out, f, &" ".repeat(number.len() + 2));
        }
    }
    if let Some(m) = &found.main {
        let _ = writeln!(out, "\nThen the program's own code: {}{}", m.name, place(m));
    }
    if !found.unknown.is_empty() {
        let _ = writeln!(out);
    }
    for what in &found.unknown {
        let _ = writeln!(out, "Not known: {what}.");
    }
    out
}

/// Where a function is in the source, to follow its name.
fn place(f: &Function) -> String {
    match (&f.file, f.line) {
        (Some(file), Some(line)) => format!("  {file}:{line}"),
        (Some(file), None) => format!("  {file}"),
        (None, _) => String::new(),
    }
}

/// What `f` calls, and so on.
fn callees(out: &mut String, f: &Function, pad: &str) {
    for c in f.calls.iter().flatten() {
        let verb = if c.jump { "jumps to" } else { "calls" };
        let place = if c.above {
            "  (above)".to_string()
        } else {
            place(c)
        };
        let _ = writeln!(out, "{pad}{verb} {}{place}", c.name);
        callees(out, c, &format!("{pad}  "));
    }
}
