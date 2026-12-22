//! `hexcavator ltcg`: Visual C++ link-time code generation (`/GL`) objects
//! (see [`turbonop_dump::ltcg`]).

use std::io::{self, Write as _};
use std::process::ExitCode;

use turbonop_dump::ltcg::Options;
use turbonop_mmap::Mmap;

pub const USAGE: &str = "\
usage: hexcavator ltcg [options] <file>...

Dumps Visual C++ LTCG objects (compiled with /GL), and those in libraries:
the intermediate language the linker hands to the compiler's back end.

options:
  -headers      the object's header, back end, and IL sections (default)
  -options      the back end's command line (default)
  -sources      the source files, with their checksums (default)
  -directives   the linker directives (default)
  -symbols      the functions and variables (default)
  -publics      of those, only the public definitions lib.exe lists in a
                library's index (inline functions only if something
                emitted refers to them)
  -records      the other records: sections, namespaces, named types,
                constants, attributes
  -refs         what each function refers to (calls, reads, writes, and
                addresses taken), and how many times its IL names each;
                and what each variable's initializer refers to
  -locals       each function's scopes and local symbols (.cil$sy)
  -init         the variables' initial values (.cil$in)
  -types        the CodeView type and id records
  -all          everything above

Without options, everything but -types, -publics, -records, -locals,
and -init.";

pub fn run(args: &[String]) -> ExitCode {
    let mut o = Options::default();
    let mut paths = Vec::new();
    for a in args {
        match a.trim_start_matches('-') {
            _ if !a.starts_with('-') => paths.push(a.as_str()),
            "headers" => o.headers = true,
            "options" => o.options = true,
            "sources" => o.sources = true,
            "directives" => o.directives = true,
            "symbols" => o.symbols = true,
            "publics" => o.publics = true,
            "types" => o.types = true,
            "refs" => o.refs = true,
            "records" => o.records = true,
            "locals" => o.locals = true,
            "init" => o.init = true,
            "all" => o = Options::all(),
            _ => {
                crate::commands::misused("ltcg", &format!("unknown option '{a}'"));
                return ExitCode::from(2);
            }
        }
    }
    if paths.is_empty() {
        ereport!("{USAGE}");
        return ExitCode::from(2);
    }
    if o.is_empty() {
        o = Options::usual();
    }
    let mut out = io::BufWriter::new(crate::out::stdout());
    let mut ok = true;
    for path in paths {
        let result = match Mmap::open(path) {
            Ok(map) => turbonop_dump::ltcg::dump(&mut out, &o, path, &map),
            Err(e) => Ok(Err(e.to_string())),
        };
        match result {
            Ok(Ok(())) => {}
            Ok(Err(message)) => {
                let _ = out.flush();
                ereport!("hexcavator: {path}: {message}");
                ok = false;
            }
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return ExitCode::SUCCESS,
            Err(e) => {
                ereport!("hexcavator: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    if out.flush().is_err() {
        return ExitCode::FAILURE;
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
