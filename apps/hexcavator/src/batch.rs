//! `hexcavator batch`: a summary of each of many images (PE, ELF, Mach-O,
//! WebAssembly), one JSON line each, for tracking sizes across a product's
//! binaries and builds.

use std::path::PathBuf;
use std::process::ExitCode;

use turbonop_explore::Session;
use turbonop_explore::batch::{self, Image, Request};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
A summary of each image (an executable or shared library: PE, ELF, Mach-O,
or WebAssembly) given, or found in the directories given (by what the files
are, not their names): one JSON object per line, with its path, its debug
information's (without any, null, and no libraries or compilands), its
sections' sizes, its largest libraries and compilands, and its findings'
totals (wasted bytes of duplicated data, and template families' bytes). An
image that can't be read gets a line with its error, and the rest go on.
Images are read in parallel; the lines are in the images' order.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::flag(&["recurse", "r"], "look in directories' subdirectories too"),
    options::value(
        &["limit", "n"],
        "<n>",
        "how many libraries and compilands to give of each image (default 20; 0: all)",
    ),
    options::flag(
        &["findings"],
        "include the findings' totals (slower: reads every symbol)",
    ),
    options::flag(&["json"], "as JSON: as it always is"),
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    if args.rest.is_empty() {
        return Err(options::misused("no files or directories given"));
    }
    let paths: Vec<PathBuf> = args.rest.iter().map(PathBuf::from).collect();
    let request = Request {
        paths: &paths,
        recurse: args.has("recurse"),
        limit: args.limit()?,
        findings: args.has("findings"),
    };
    let images = batch::compute(session, &request)?;
    let mut text = Vec::new();
    for image in &images {
        serde_json::to_writer(&mut text, &turbonop_explore::Answer::new(image))
            .map_err(|e| e.to_string())?;
        text.push(b'\n');
    }
    let printed = crate::out::print(&text);
    let unread = |i: &Image| matches!(i.outcome, batch::Outcome::Unread { .. });
    Ok(if images.iter().any(unread) {
        ExitCode::from(options::FAILED)
    } else {
        printed
    })
}
