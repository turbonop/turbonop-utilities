//! `hexcavator pdb`: a PDB's contents (see [`turbonop_dump::pdb`]).

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use turbonop_dump::pdb::Options;

pub const USAGE: &str = "\
usage: hexcavator pdb [options] <file>

Dumps a PDB: the file given, or (given an image) the one found for it, as
every command finds an image's debug information (-debug gives it).

options:
  -summary          header, GUID/age, stream counts (default)
  -streams          stream directory
  -sizes            where the file's bytes go: each stream by its role (types,
                    ids, DBI substreams, globals, publics, modules' symbols,
                    lines, checksums, ...), the blocks each takes, and the
                    record kinds that take the most; modules of turbonop-lib's
                    synthesized members (S_OBJNAME turbonop-lib:...) apart
  -modules          modules and their source files
  -contribs         section contributions
  -publics          public symbols (in address order)
  -globals          global symbols
  -symbols          each module's symbols
  -lines            each module's line numbers
  -types            type records (TPI)
  -ids              id records (IPI)
  -linker           the linker's recorded environment (command line, ...)
  -find <name>      look up a global, public, and type by name
  -addr <sec:off>   the public symbol and source line at an address
  -lookup <address> the same, at an address relative to the image (an RVA,
                    hexadecimal), as hexcavator dwarf -lookup takes one
  -debug <path>     the image's PDB, if it isn't found from the image
  -all              everything above except -find/-addr/-lookup
  -diaformat        the line format of tools/diadump (for comparison tests)";

pub fn run(args: &[String], slice: turbonop_macho::SliceChoice) -> ExitCode {
    let mut o = Options::default();
    let mut path = None;
    let mut debug: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.trim_start_matches(['-', '/']) {
            "summary" => o.summary = true,
            "streams" => o.streams = true,
            "sizes" => o.sizes = true,
            "modules" => o.modules = true,
            "contribs" => o.contribs = true,
            "publics" => o.publics = true,
            "globals" => o.globals = true,
            "symbols" => o.symbols = true,
            "lines" => o.lines = true,
            "types" => o.types = true,
            "ids" => o.ids = true,
            "linker" => o.linker = true,
            "all" => {
                o = Options {
                    find: o.find,
                    addr: o.addr,
                    lookup: o.lookup,
                    dia: o.dia,
                    ..Options::all()
                }
            }
            "diaformat" => o.dia = true,
            "find" => o.find.extend(it.next().cloned()),
            "addr" => {
                let v = it.next().map_or("", String::as_str);
                match v.split_once(':').and_then(|(s, off)| {
                    Some((
                        u16::from_str_radix(s, 16).ok()?,
                        u32::from_str_radix(off, 16).ok()?,
                    ))
                }) {
                    Some(a) => o.addr.push(a),
                    None => {
                        ereport!("hexcavator pdb: -addr: not <section>:<offset> (hex): '{v}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "lookup" => {
                let v = it.next().map_or("", String::as_str);
                let hex = v.trim_start_matches("0x").trim_start_matches("0X");
                match u32::from_str_radix(hex, 16) {
                    Ok(a) => o.lookup.push(a),
                    Err(_) => {
                        ereport!("hexcavator pdb: -lookup: not an address (hex): '{v}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "debug" | "pdb" => debug = it.next().map(PathBuf::from),
            _ if !a.starts_with('-') => path = Some(a.clone()),
            _ => {
                crate::commands::misused("pdb", &format!("unknown option '{a}'"));
                return ExitCode::from(2);
            }
        }
    }
    let Some(path) = path else {
        ereport!("{USAGE}");
        return ExitCode::from(2);
    };
    if o.is_empty() {
        o.summary = true;
    }
    let mut out = io::BufWriter::new(crate::out::stdout());
    let dumped = turbonop_dump::pdb::dump(&mut out, Path::new(&path), debug.as_deref(), &o, slice)
        .and_then(|r| out.flush().map(|()| r));
    crate::out::finished_with("pdb", dumped)
}
