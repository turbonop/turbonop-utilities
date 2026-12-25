//! `hexcavator budget`: an image's sizes, and their growth, held to limits.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use turbonop_explore::Session;
use turbonop_explore::budget::{self, Request, Response};
use turbonop_program::maps::Files;

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = r#"Holds an image to a size budget: a file of JSON rules, limits on sizes (of
the whole, or of a section, library, symbol, ... by any data source of
`hexcavator size`) and on growth from a base image, given after `--`. Prints
what exceeds it.

  { "rules": [
    { "name": "image", "maxFile": "120 MiB" },
    { "source": "sections", "match": "^\\.text$", "maxVm": "90 MiB" },
    { "source": "symbols", "maxFileGrowth": "4 KiB" },
    { "source": "libraries", "match": "third_party", "sum": true,
      "maxFileGrowth": 0 }
  ] }

A rule with no `source` is for the whole image; with one, for each of its
names that `match` (a regular expression) finds, or, with `sum`, for all of
them together. The limits: maxFile and maxVm, sizes in the file and in
memory; maxFileGrowth and maxVmGrowth, more than the base has. Each is a
number of bytes, or a string with a unit.

Exit status: 0 if nothing does, 1 if anything does."#;

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::ARCHIVE,
    options::value(
        &["map"],
        "<path>",
        "the linker's map, instead of debug information",
    ),
    options::value(
        &["debug-file"],
        "<path>",
        "separate debug information for compileunits, as size has it",
    ),
    options::value(
        &["source-map"],
        "<id>=<path>",
        "a WebAssembly module's source map, as size has it",
    ),
    options::BASE_DEBUG,
    options::value(&["base-map"], "<path>", "the base image's map"),
    options::value(
        &["base-debug-file"],
        "<path>",
        "the base image's --debug-file",
    ),
    options::flag(
        &["stripped"],
        "as if the file were stripped, as size has it",
    ),
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let [budget, image] = &args.rest[..] else {
        return Err(options::misused("give a budget file and an image"));
    };
    let file = |name: &str| args.value(name).map(Path::new);
    let base = args.one_base()?;
    let request = Request {
        budget: Path::new(budget),
        image: Files {
            image: Path::new(image),
            debug: args.debug(),
            map: file("map"),
            debug_file: file("debug-file"),
            archives: session.archives(),
        },
        base: base.as_deref().map(|base| Files {
            image: base,
            debug: file("base-debug"),
            map: file("base-map"),
            debug_file: file("base-debug-file"),
            archives: session.archives(),
        }),
        source_maps: &args.source_maps()?,
        stripped: args.has("stripped"),
    };
    let found = budget::compute(session, &request)?;
    crate::out::notes(&found.notes);
    let met = found.met;
    let printed = crate::out::answer(args, found, shown)?;
    Ok(if met || printed != ExitCode::SUCCESS {
        printed
    } else {
        ExitCode::from(options::NO)
    })
}

/// A line for each limit exceeded, then a verdict.
fn shown(found: &Response) -> String {
    let mut out = String::new();
    for v in &found.violations {
        let what = match &v.label {
            Some(l) => format!("{}: {l}", v.rule),
            None => v.rule.clone(),
        };
        let _ = writeln!(
            out,
            "FAIL  {what}: {} {} > {}",
            v.measure.replace('-', " "),
            number(v.actual),
            number(v.limit)
        );
    }
    let failed: BTreeSet<&str> = found.violations.iter().map(|v| v.rule.as_str()).collect();
    let _ = if found.met {
        writeln!(
            out,
            "Budget met: {}",
            crate::out::counted(found.rule_count, "rule", "rules")
        )
    } else {
        writeln!(
            out,
            "Budget exceeded: {} of {}, {}",
            failed.len(),
            crate::out::counted(found.rule_count, "rule", "rules"),
            crate::out::counted(found.violations.len(), "limit", "limits")
        )
    };
    out
}

/// `-1,234,567`.
fn number(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}
