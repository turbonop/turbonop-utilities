//! `hexcavator budget`: an image's sizes, and their growth, held to limits.

use std::path::Path;
use std::process::ExitCode;

use turbonop_size::rollup::Rollup;
use turbonop_size::sources::Source;

use crate::commands::maps_of;
use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::size::{Options, asked};
use turbonop_program::maps::{Files, source_map_for};

pub(crate) const ABOUT: &str = "\
Holds an image to a size budget: a file of JSON rules, limits on sizes (of
the whole, or of a section, library, symbol, ... by any data source of
`hexcavator size`) and on growth from a base image, given after `--`. Prints
what exceeds it.

Exit status: 0 if nothing does, 1 if anything does.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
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

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    let [budget, image] = &args.rest[..] else {
        return Err(options::misused("give a budget file and an image"));
    };
    let o = asked(args, std::slice::from_ref(image))?;
    let (text, met) = check(&o, Path::new(budget), args.has("json"), slice)?;
    let printed = crate::out::print(text.as_bytes());
    Ok(if met || printed != ExitCode::SUCCESS {
        printed
    } else {
        ExitCode::from(options::NO)
    })
}

/// Checks the image (and its growth from the base) against the rules of the
/// budget at `path`: what is said of it, and whether it is met.
fn check(
    options: &Options,
    path: &Path,
    json: bool,
    slice: turbonop_macho::SliceChoice,
) -> Result<(String, bool), String> {
    use turbonop_size::budget::{Budget, Totals, report};
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let budget = Budget::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let names = budget.sources();
    let mut list = Vec::new();
    for n in &names {
        list.push(Source::parse(n).ok_or_else(|| {
            format!(
                "{}: unknown data source '{n}' (hexcavator size --list-sources lists them)",
                path.display()
            )
        })?);
    }
    if budget.needs_base() && options.base.is_none() {
        return Err(format!(
            "{}: its growth limits need a base image (-- <base>)",
            path.display()
        ));
    }
    let totals = |image: &Path,
                  pdb: Option<&Path>,
                  map: Option<&Path>,
                  debug: Option<&Path>|
     -> Result<Totals, String> {
        // The sections source at least, for the total.
        let sources = if list.is_empty() {
            vec![Source::Sections]
        } else {
            list.clone()
        };
        let maps = maps_of(
            &Files {
                image,
                debug: pdb,
                map,
                debug_file: debug,
            },
            &sources,
            options.stripped,
            slice,
        )?;
        let whole = Rollup::of_sources(&maps, &[0]);
        let mut t = Totals {
            file: whole.file,
            vm: whole.vm,
            ..Totals::default()
        };
        for (k, name) in names.iter().enumerate() {
            let r = Rollup::of_sources(&maps, &[k]);
            let labels = r
                .children
                .iter()
                .map(|(l, c)| (l.to_string(), (c.file, c.vm)))
                .collect();
            t.by_source.insert(name.clone(), labels);
        }
        Ok(t)
    };
    let current = totals(
        &options.image,
        options.pdb.as_deref(),
        options.map.as_deref(),
        options
            .debug_file
            .clone()
            .or_else(|| source_map_for(&options.image, &options.source_maps))
            .as_deref(),
    )?;
    let base = match &options.base {
        Some(b) => Some(totals(
            b,
            options.base_pdb.as_deref(),
            options.base_map.as_deref(),
            options
                .base_debug_file
                .clone()
                .or_else(|| source_map_for(b, &options.source_maps))
                .as_deref(),
        )?),
        None => None,
    };
    let violations = budget
        .check(&current, base.as_ref())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let text = if json {
        let json = serde_json::json!({
            "met": violations.is_empty(),
            "rules": budget.rules.len(),
            "violations": violations,
        });
        format!("{json}\n")
    } else {
        report(budget.rules.len(), &violations)
    };
    Ok((text, violations.is_empty()))
}
