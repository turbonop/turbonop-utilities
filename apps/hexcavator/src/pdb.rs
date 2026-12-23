//! `hexcavator dump pdb`: a PDB's contents (see [`turbonop_dump::pdb`]).

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::io::{self, Write as _};
use std::path::Path;

use turbonop_dump::pdb::Options;
use turbonop_explore::Session;
use turbonop_program::addresses::hexadecimal;

pub(crate) const ABOUT: &str = "\
A PDB's contents: the file given, or (given an image) the one found for it,
as every command finds an image's debug information.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::flag(&["summary"], "header, GUID/age, stream counts (default)"),
    options::flag(&["streams"], "stream directory"),
    options::flag(
        &["sizes"],
        "where the file's bytes go: each stream by its role (types, ids, DBI substreams, \
         globals, publics, modules' symbols, lines, checksums, ...), the blocks each takes, \
         and the record kinds that take the most; modules of turbonop-lib's synthesized \
         members (S_OBJNAME turbonop-lib:...) apart",
    ),
    options::flag(&["modules"], "modules and their source files"),
    options::flag(&["contribs"], "section contributions"),
    options::flag(&["publics"], "public symbols (in address order)"),
    options::flag(&["globals"], "global symbols"),
    options::flag(&["symbols"], "each module's symbols"),
    options::flag(&["lines"], "each module's line numbers"),
    options::flag(&["types"], "type records (TPI)"),
    options::flag(&["ids"], "id records (IPI)"),
    options::flag(
        &["linker"],
        "the linker's recorded environment (command line, ...)",
    ),
    options::value(
        &["find"],
        "<name>",
        "look up a global, public, and type by name",
    )
    .repeated(),
    options::value(
        &["addr"],
        "<sec:off>",
        "the public symbol and source line at an address",
    )
    .repeated(),
    options::value(
        &["lookup"],
        "<address>",
        "the same, at an address relative to the image (an RVA, hexadecimal), as \
         `hexcavator dump dwarf --lookup` takes one",
    )
    .repeated(),
    options::flag(
        &["all"],
        "everything above except --find, --addr, and --lookup",
    ),
    options::flag(
        &["diaformat"],
        "the line format of tools/diadump (for comparison tests)",
    ),
    options::DEBUG,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let mut o = if args.has("all") {
        Options::all()
    } else {
        Options::default()
    };
    for (name, on) in [
        ("summary", &mut o.summary),
        ("streams", &mut o.streams),
        ("sizes", &mut o.sizes),
        ("modules", &mut o.modules),
        ("contribs", &mut o.contribs),
        ("publics", &mut o.publics),
        ("globals", &mut o.globals),
        ("symbols", &mut o.symbols),
        ("lines", &mut o.lines),
        ("types", &mut o.types),
        ("ids", &mut o.ids),
        ("linker", &mut o.linker),
        ("diaformat", &mut o.dia),
    ] {
        *on |= args.has(name);
    }
    o.find.extend(args.values("find").map(str::to_string));
    for v in args.values("addr") {
        let at = v.split_once(':').and_then(|(section, offset)| {
            Some((
                u16::from_str_radix(section, 16).ok()?,
                u32::from_str_radix(offset, 16).ok()?,
            ))
        });
        o.addr.push(at.ok_or_else(|| {
            options::misused(format!(
                "--addr needs <section>:<offset> (hexadecimal), not '{v}'"
            ))
        })?);
    }
    for v in args.values("lookup") {
        let at = hexadecimal(v).and_then(|a| u32::try_from(a).ok());
        o.lookup
            .push(at.ok_or_else(|| crate::dwarf::misplaced("lookup", v))?);
    }
    let path = args.one("file")?;
    if o.is_empty() {
        o.summary = true;
    }
    let mut out = io::BufWriter::new(crate::out::stdout());
    let debug = args.path("debug");
    let dumped = turbonop_dump::pdb::dump(
        &mut out,
        Path::new(path),
        debug.as_deref(),
        &o,
        session.slice(),
    )
    .and_then(|r| out.flush().map(|()| r));
    Ok(crate::out::finished_with("dump pdb", dumped))
}
