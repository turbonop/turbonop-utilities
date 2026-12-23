//! `hexcavator dump dwarf`: a file's DWARF, as `llvm-dwarfdump` shows it (see
//! [`turbonop_dump::dwarf`]).

use crate::options::{self, Arguments, OptionSpec, Outcome};

use turbonop_dump::dwarf::Options;

pub(crate) const ABOUT: &str = "\
A file's DWARF, as llvm-dwarfdump shows it. The file: an ELF or Mach-O
image or object with DWARF, a separate debug file (a dSYM's DWARF, a .debug
file), or an image whose debug file is found as every command finds it.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::flag(
        &["summary"],
        "the sections, their sizes, and each unit (default)",
    ),
    options::flag(
        &["info"],
        "each unit's DIEs and their attributes (llvm-dwarfdump --debug-info's layout)",
    ),
    options::flag(
        &["lines"],
        "each line table: its directories, files, and rows",
    ),
    options::flag(&["aranges"], ".debug_aranges"),
    options::flag(&["abbrev"], "the abbreviation tables"),
    options::flag(&["str"], ".debug_str's strings"),
    options::flag(
        &["frames"],
        ".eh_frame and .debug_frame: CIEs, FDEs, and unwind rows",
    ),
    options::value(
        &["find"],
        "<name>",
        "the DIEs named <name> (and their children)",
    ),
    options::value(
        &["lookup"],
        "<addr>",
        "the unit, function, and line at an address",
    ),
    options::flag(&["all"], "everything above except --find and --lookup"),
    options::DEBUG,
];

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    let all = args.has("all");
    let mut o = Options {
        file: Some(args.one("file")?.to_string()),
        summary: all || args.has("summary"),
        info: all || args.has("info"),
        lines: all || args.has("lines"),
        aranges: all || args.has("aranges"),
        abbrev: all || args.has("abbrev"),
        str: all || args.has("str"),
        frames: all || args.has("frames"),
        find: args.text("find"),
        lookup: args
            .value("lookup")
            .map(|v| address(v).ok_or_else(|| misplaced("lookup", v)))
            .transpose()?,
        debug: args.text("debug"),
        ..Options::default()
    };
    let any = o.info || o.lines || o.aranges || o.abbrev || o.str || o.frames;
    if !any && o.find.is_none() && o.lookup.is_none() {
        o.summary = true;
    }
    let mut out = crate::out::stdout();
    let dumped = turbonop_dump::dwarf::dump(&mut out, &o, slice);
    Ok(crate::out::finished_with("dump dwarf", dumped))
}

/// An address, in hexadecimal (`0x` or not).
pub(crate) fn address(v: &str) -> Option<u64> {
    let digits = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X"));
    u64::from_str_radix(digits.unwrap_or(v), 16).ok()
}

/// What is said of an option whose value isn't an address.
pub(crate) fn misplaced(option: &str, v: &str) -> options::Failure {
    options::misused(format!(
        "--{option} needs an address (hexadecimal), not '{v}'"
    ))
}
