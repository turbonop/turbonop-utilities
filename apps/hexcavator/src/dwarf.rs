//! `hexcavator dwarf`: a file's DWARF, as `llvm-dwarfdump` shows it (see
//! [`turbonop_dump::dwarf`]).

use std::process::ExitCode;

use turbonop_dump::dwarf::Options;

pub const USAGE: &str = "\
usage: hexcavator dwarf [options] <file>

A file's DWARF, as llvm-dwarfdump shows it. The file: an ELF or Mach-O
image or object with DWARF, a separate debug file (a dSYM's DWARF, a .debug
file), or an image whose debug file is found as every command finds it.

options:
  -summary        the sections, their sizes, and each unit (default)
  -info           each unit's DIEs and their attributes (llvm-dwarfdump
                  --debug-info's layout)
  -lines          each line table: its directories, files, and rows
  -aranges        .debug_aranges
  -abbrev         the abbreviation tables
  -str            .debug_str's strings
  -frames         .eh_frame and .debug_frame: CIEs, FDEs, and unwind rows
  -find <name>    the DIEs named <name> (and their children)
  -lookup <addr>  the unit, function, and line at an address
  -all            everything above except -find and -lookup
  -debug <path>   the debug file to read (default: the file's own DWARF, or
                  the one it names)";

fn parse(args: &[String]) -> Result<Options, String> {
    let mut o = Options::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.strip_prefix('-').or_else(|| a.strip_prefix('/')) {
            Some("summary") => o.summary = true,
            Some("info") => o.info = true,
            Some("lines") => o.lines = true,
            Some("aranges") => o.aranges = true,
            Some("abbrev") => o.abbrev = true,
            Some("str") => o.str = true,
            Some("frames") => o.frames = true,
            Some("all") => {
                o.summary = true;
                o.info = true;
                o.lines = true;
                o.aranges = true;
                o.abbrev = true;
                o.str = true;
                o.frames = true;
            }
            Some("find") => o.find = Some(it.next().ok_or("-find: expected a name")?.clone()),
            Some("lookup") => {
                let v = it.next().ok_or("-lookup: expected an address")?;
                let t = v.trim_start_matches("0x").trim_start_matches("0X");
                o.lookup = Some(
                    u64::from_str_radix(t, 16)
                        .map_err(|_| format!("-lookup: not an address: {v}"))?,
                );
            }
            Some("debug" | "pdb") => {
                o.debug = Some(it.next().ok_or("-debug: expected a path")?.clone());
            }
            Some(other) if !other.is_empty() && o.file.is_none() && !a.starts_with('-') => {
                // (A path that starts with '/'.)
                o.file = Some(a.clone());
            }
            Some(other) => return Err(format!("unknown option '-{other}'")),
            None if o.file.is_none() => o.file = Some(a.clone()),
            None => return Err(format!("unexpected argument '{a}'")),
        }
    }
    if o.file.is_none() {
        return Err("expected a file".into());
    }
    let any = o.info || o.lines || o.aranges || o.abbrev || o.str || o.frames;
    if !any && o.find.is_none() && o.lookup.is_none() {
        o.summary = true;
    }
    Ok(o)
}

pub fn run(args: &[String], slice: turbonop_macho::SliceChoice) -> ExitCode {
    if args.is_empty() {
        ereport!("{USAGE}");
        return ExitCode::from(2);
    }
    let o = match parse(args) {
        Ok(o) => o,
        Err(e) => {
            crate::commands::misused("dwarf", &e);
            return ExitCode::from(2);
        }
    };
    let mut out = crate::out::stdout();
    crate::out::finished_with("dwarf", turbonop_dump::dwarf::dump(&mut out, &o, slice))
}
