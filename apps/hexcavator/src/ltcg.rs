//! `hexcavator dump ltcg`: Visual C++ link-time code generation (`/GL`) objects
//! (see [`turbonop_dump::ltcg`]).

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::io::{self, Write as _};
use std::process::ExitCode;

use turbonop_dump::ltcg::Options;
use turbonop_explore::Session;
use turbonop_mmap::Mmap;

pub(crate) const ABOUT: &str = "\
Dumps Visual C++ LTCG objects (compiled with /GL), and those in libraries:
the intermediate language the linker hands to the compiler's back end.

Without options, everything but --types, --publics, --records, --locals,
and --init.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::flag(
        &["headers"],
        "the object's header, back end, and IL sections (default)",
    ),
    options::flag(&["options"], "the back end's command line (default)"),
    options::flag(
        &["sources"],
        "the source files, with their checksums (default)",
    ),
    options::flag(&["directives"], "the linker directives (default)"),
    options::flag(&["symbols"], "the functions and variables (default)"),
    options::flag(
        &["publics"],
        "of those, only the public definitions lib.exe lists in a library's index (inline \
         functions only if something emitted refers to them)",
    ),
    options::flag(
        &["records"],
        "the other records: sections, namespaces, named types, constants, attributes",
    ),
    options::flag(
        &["refs"],
        "what each function refers to (calls, reads, writes, and addresses taken), and how \
         many times its IL names each; and what each variable's initializer refers to",
    ),
    options::flag(
        &["locals"],
        "each function's scopes and local symbols (.cil$sy)",
    ),
    options::flag(&["init"], "the variables' initial values (.cil$in)"),
    options::flag(&["types"], "the CodeView type and id records"),
    options::flag(&["all"], "everything above"),
];

pub(crate) fn run(args: &Arguments, _: &Session) -> Outcome {
    let mut o = if args.has("all") {
        Options::all()
    } else {
        Options::default()
    };
    for (name, on) in [
        ("headers", &mut o.headers),
        ("options", &mut o.options),
        ("sources", &mut o.sources),
        ("directives", &mut o.directives),
        ("symbols", &mut o.symbols),
        ("publics", &mut o.publics),
        ("types", &mut o.types),
        ("refs", &mut o.refs),
        ("records", &mut o.records),
        ("locals", &mut o.locals),
        ("init", &mut o.init),
    ] {
        *on |= args.has(name);
    }
    let paths = &args.rest;
    if paths.is_empty() {
        return Err(options::misused("no file given"));
    }
    if o.is_empty() {
        o = Options::usual();
    }
    let mut out = io::BufWriter::new(crate::out::stdout());
    let mut ok = true;
    for path in paths {
        let result = match Mmap::open(path) {
            Ok(map) => turbonop_dump::ltcg::dump(&mut out, &o, path, &map),
            Err(e) => Ok(Err(turbonop_program::Error::io(path.as_ref())(e).into())),
        };
        match result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = out.flush();
                ereport!("hexcavator: {e}");
                ok = false;
            }
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(ExitCode::SUCCESS),
            Err(e) => return Err(options::Failure::Failed(e.to_string())),
        }
    }
    out.flush()
        .map_err(|e| options::Failure::Failed(e.to_string()))?;
    if ok {
        Ok(ExitCode::SUCCESS)
    } else {
        Err(options::Failure::Said)
    }
}
