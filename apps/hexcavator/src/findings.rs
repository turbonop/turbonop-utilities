//! `hexcavator findings`: what wastes space in an image, with advice.

use std::path::PathBuf;

use turbonop_advice::findings;
use turbonop_explore::Session;

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
What wastes space in an image: duplicate data, template bloat, wasteful
virtual functions, with advice on each. (See also `hexcavator recommend`:
changes to the build, measured.)

With a base image after `--`: what changed from it, by item, largest change
first.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::BASE_DEBUG,
    options::flag(
        &["com"],
        "COM classes' wasteful virtuals too (left out otherwise: their virtual functions are \
         interfaces that other code calls)",
    ),
    options::LIMIT,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let slice = session.slice();
    let image = PathBuf::from(args.one("image")?);
    let (com, json, limit) = (args.has("com"), args.has("json"), args.limit()?);
    // (They take 0 for all.)
    let limit = if limit == usize::MAX { 0 } else { limit };
    let opened = turbonop_program::Opened::open_with(&image, args.path("debug").as_deref(), slice)?;
    let program = opened.program()?;
    let symbols = program.symbols()?;
    let (text, as_json) = if let Some(base) = args.one_base()? {
        let base =
            turbonop_program::Opened::open_with(&base, args.path("base-debug").as_deref(), slice)?;
        let base = base.program()?;
        let new = findings::find(&program.image, &program.debug, symbols);
        let old = findings::find(&base.image, &base.debug, base.symbols()?);
        findings::compare(&new, &old, limit, com)
    } else {
        let modules = program.debug.compilands().map_err(|e| e.to_string())?;
        let name = |c: u32| {
            modules
                .get(c as usize)
                .map_or_else(String::new, |m| m.name.clone())
        };
        findings::report(
            &program.image,
            &program.debug,
            symbols,
            &name,
            findings::ReportOptions { limit, com },
        )
    };
    let out = if json { as_json } else { text };
    Ok(crate::out::print(out.as_bytes()))
}
