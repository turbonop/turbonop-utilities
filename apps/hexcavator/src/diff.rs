//! `hexcavator diff`: what differs between two images, or two PDBs, and
//! why. The comparison is `turbonop_binary_diff`'s; this is its command
//! line and its output, and the way to what other commands compare.

use std::path::Path;
use std::process::ExitCode;

use turbonop_binary_diff::{Options, compare};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
What differs between two images, or two PDBs (by their contents: given an
image and a PDB, each is compared with its kind). For images: the bytes
that differ and what holds them, then each structure, then the functions
and data by name. For PDBs: what they say, not their bytes (types compared
as graphs, so that renumbered records are the same; symbols without their
offsets).

Or one thing of theirs: where the bytes went (--sizes), the functions
(--functions), the types (--types), or what wastes space (--findings).

Exit status: 0 if they are the same (with --sizes and the others of its
kind: the files, byte for byte), 1 if not.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::value(
        &["only"],
        "<parts>",
        "only these parts (comma-separated: bytes, headers, \
         sections, directories, imports, exports, relocations, exceptions, loadconfig, tls, \
         resources, debug, coffgroups, rich, functions; for ELF, Mach-O, and WebAssembly: bytes, \
         headers, sections, libraries, imports, exports, initializers, functions, data; for \
         PDBs: info, types, ids, modules, contributions, sectionmap, symbols, lines, globals, \
         publics, names, debug)",
    ),
    options::flag(
        &["sizes"],
        "by data sources instead: what grew, and what shrank (as `hexcavator size <new> -- \
         <old>`)",
    ),
    options::value(
        &["by"],
        "<sources>",
        "with --sizes: the data sources (see `hexcavator help size`)",
    ),
    options::flag(
        &["functions"],
        "the functions alone: changed, renamed, added, removed, with their sizes",
    ),
    options::flag(
        &["types"],
        "the types whose layout changed, and those added or removed",
    ),
    options::flag(&["findings"], "what wastes space, and what no longer does"),
    options::value(
        &["limit", "n"],
        "<n>",
        "how many differences to list in each part (default 20; 0: all)",
    ),
    options::JSON,
    options::value(
        &["debug", "pdb"],
        "<path>",
        "the new one's debug information, for names (default: found, as every \
         command finds it)",
    ),
    options::value(&["base-debug", "base-pdb"], "<path>", "the old one's"),
    options::value(
        &["map"],
        "<path>",
        "the new one's linker map (link.exe's /MAP, or turbonop-link's), for names when \
         there is no debug information",
    ),
    options::value(&["base-map"], "<path>", "the old one's"),
];

/// What may be compared instead of everything, each its own option.
const VIEWS: [&str; 4] = ["sizes", "functions", "types", "findings"];

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    let [old, new] = &args.rest[..] else {
        return Err(options::misused(
            "give two files to compare: the old, then the new",
        ));
    };
    let views: Vec<&str> = VIEWS.into_iter().filter(|v| args.has(v)).collect();
    if let [a, b, ..] = views[..] {
        return Err(options::misused(format!("--{a} and --{b}: give one")));
    }
    if let Some(view) = views.first() {
        if args.has("only") {
            return Err(options::misused(format!("--only doesn't go with --{view}")));
        }
        return one_view(view, old, new, args, slice);
    }
    let json = args.has("json");
    let o = Options {
        a: old.into(),
        b: new.into(),
        debug: [args.path("base-debug"), args.path("debug")],
        map: [args.path("base-map"), args.path("map")],
        rows: args.limit()?,
        only: args.value("only").map(|v| {
            v.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .collect()
        }),
        equivalent: false,
    };
    let report = compare(&o, slice)?;
    let text = if json {
        let json = serde_json::to_string_pretty(&report.json(&o)).unwrap_or_default();
        format!("{json}\n")
    } else {
        report.text(&o)
    };
    Ok(ended(
        crate::out::print(text.as_bytes()),
        report.identical(),
    ))
}

/// One view (of [`VIEWS`]) of what differs.
fn one_view(
    view: &str,
    old: &str,
    new: &str,
    args: &Arguments,
    slice: turbonop_macho::SliceChoice,
) -> Outcome {
    let compared = args.comparing(new, old);
    let code = match view {
        "sizes" => crate::size::run(&compared, slice)?,
        "types" => crate::types::run(&compared, slice)?,
        "findings" => crate::findings::run(&compared, slice)?,
        _ => {
            let text = crate::refs::compare_builds(
                [Path::new(old), Path::new(new)],
                [
                    args.path("base-debug").as_deref(),
                    args.path("debug").as_deref(),
                ],
                args.limit()?,
                args.has("json"),
                slice,
            )?;
            crate::out::print(text.as_bytes())
        }
    };
    let read = |p: &str| turbonop_mmap::Mmap::open(p).map_err(|e| format!("{p}: {e}"));
    let same = *read(old)? == *read(new)?;
    Ok(ended(code, same))
}

/// How a comparison ends: as printing it did, or by whether the two are the
/// same.
fn ended(printed: ExitCode, same: bool) -> ExitCode {
    if printed == ExitCode::SUCCESS && !same {
        ExitCode::from(options::NO)
    } else {
        printed
    }
}
