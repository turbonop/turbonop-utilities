//! `hexcavator diff`: what differs between two images, or two PDBs, and
//! why (see `turbonop_explore::diff`); and the way to what other commands
//! compare.

use std::path::Path;
use std::process::ExitCode;

use turbonop_explore::Session;
use turbonop_explore::diff::{self, Request, Side};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
What differs between two images, or two PDBs (by their contents: given an
image and a PDB, each is compared with its kind). For images of any format:
the bytes that differ and what holds them, then each structure (every
format's, then those only its own has), then the functions and data by
name, what they refer to compared by what it is, not by where. Images'
DWARF, in them or in files apart from them, and PDBs: what they say, not
their bytes (types compared as graphs, so that renumbered records or units
in another order are the same; symbols without their offsets).

The old file comes first, as `diff` and `git diff` have it; `<new> -- <old>`,
as Hexcavator's other commands compare, does as well.

Or one thing of theirs: where the bytes went (--sizes), the functions
(--functions), the types (--types), or what wastes space (--findings).

Exit status: 0 if they are the same (with --sizes and the others of its
kind: the files, byte for byte), 1 if not.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::value(
        &["only"],
        "<parts>",
        "only these parts (comma-separated). Every image's: bytes, headers, sections, \
         libraries, imports, exports, initializers, functions, data; all but WebAssembly's: \
         relocations, exceptions, tls; ELF's and Mach-O's: segments; PE's: directories, \
         loadconfig, resources, debug, coffgroups, rich; ELF's: dynamic, versions, notes; \
         Mach-O's: loadcommands, signature; WebAssembly's: memories, tables, globals, custom; \
         those with DWARF: modules (its units), types, symbols, lines, macros, \
         sources (its files, and their MD5 sums), indexes. \
         PDBs': info, types, ids, modules, contributions, sectionmap, symbols, lines, globals, \
         publics, names, debug",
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

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let (old, new) = files(args)?;
    let views: Vec<&str> = VIEWS.into_iter().filter(|v| args.has(v)).collect();
    if let [a, b, ..] = views[..] {
        return Err(options::misused(format!("--{a} and --{b}: give one")));
    }
    if let Some(view) = views.first() {
        if args.has("only") {
            return Err(options::misused(format!("--only doesn't go with --{view}")));
        }
        return one_view(view, old, new, args, session);
    }
    let path = |name: &str| args.value(name).map(Path::new);
    let request = Request {
        old: Side {
            file: old.as_ref(),
            debug: path("base-debug"),
            map: path("base-map"),
        },
        new: Side {
            file: new.as_ref(),
            debug: args.debug(),
            map: path("map"),
        },
        only: args.value("only").map(|parts| {
            let parts = parts.split(',');
            parts.map(|s| s.trim().to_ascii_lowercase()).collect()
        }),
        limit: args.limit()?,
    };
    let found = diff::compute(session, &request)?;
    let same = found.report.identical();
    let printed = crate::out::answer(args, found, |found| {
        found.report.text(&found.old, &found.new)
    })?;
    Ok(ended(printed, same))
}

/// The two files, old and new: given in that order, or as other commands
/// have them, the new one and then its base after `--`.
fn files(args: &Arguments) -> Result<(&str, &str), options::Failure> {
    match (&args.rest[..], args.dashes) {
        ([new, old], Some(1)) | ([old, new], _) => Ok((old, new)),
        _ => Err(options::misused(
            "give two files to compare: the old, then the new",
        )),
    }
}

/// One view (of [`VIEWS`]) of what differs.
fn one_view(view: &str, old: &str, new: &str, args: &Arguments, session: &Session) -> Outcome {
    let compared = args.comparing(new, old);
    let code = match view {
        "sizes" => crate::size::run(&compared, session)?,
        "types" => crate::types::run(&compared, session)?,
        "findings" => crate::findings::run(&compared, session)?,
        _ => crate::refs::run_comparison(args, Path::new(old), Path::new(new), session)?,
    };
    let same = diff::same_bytes(old.as_ref(), new.as_ref())?;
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
