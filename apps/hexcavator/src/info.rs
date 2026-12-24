//! `hexcavator info`: what files are, and what they hold (see
//! `turbonop_explore::info`).

use std::fmt::Write as _;
use std::path::PathBuf;

use turbonop_explore::Session;
use turbonop_explore::info::{self, File, Outcome as Read, Request, Response};

use crate::options::{self, Arguments, Failure, OptionSpec, Outcome};
use crate::out::num;

pub(crate) const ABOUT: &str = "\
What each file is, and what it holds: its format and architecture, and, as
its kind has them, its tools, certificates, libraries, build ID, symbols,
and debug information.";

pub(crate) const OPTIONS: &[OptionSpec] = &[options::flag(
    &["json"],
    "as JSON, with the commands that read each",
)];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    if args.rest.is_empty() {
        return Err(options::misused("no file given"));
    }
    let files: Vec<PathBuf> = args.rest.iter().map(PathBuf::from).collect();
    let found = info::compute(session, &Request { files: &files })?;
    let mut unread = false;
    for file in &found.files {
        if let Read::Unread { error } = &file.outcome {
            ereport!("hexcavator info: {}: {error}", file.path.display());
            unread = true;
        }
    }
    let printed = crate::out::answer(args, found, text)?;
    Ok(if unread {
        Failure::Said.code()
    } else {
        printed
    })
}

fn text(found: &Response) -> String {
    let mut out = String::new();
    for File { path, outcome } in &found.files {
        if let Read::Read(it) = outcome {
            let (what, size) = (&it.facts.description, it.facts.size);
            let _ = writeln!(out, "{}: {what}, {} bytes", path.display(), num(size));
            for line in &it.details {
                let _ = writeln!(out, "  {line}");
            }
        }
    }
    out
}
