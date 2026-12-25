//! `hexcavator dump dotnet`: a .NET assembly's metadata, IL, resources, and
//! native code, or a portable PDB's tables (see [`turbonop_dump::dotnet`]).

use std::io::{self, Write as _};
use std::process::ExitCode;

use turbonop_dump::dotnet::{self, Options};
use turbonop_explore::Session;

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
A .NET assembly's or module's metadata, its methods' IL, its resources, and
the native code of one compiled ahead of time (ReadyToRun); or a portable
PDB's tables. Each row of a table is a line, with what it names by its name,
and what belongs to it under it. Of a program compiled ahead of time without
its IL (Native AOT, whatever system it is for): its runtime's header, and the
types, members, resources, strings, functions, and method tables it keeps.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::flag(
        &["headers"],
        "the CLI header, the metadata's heaps, and how many rows each table has (default)",
    ),
    options::flag(&["tables"], "every row of every table"),
    options::value(
        &["table"],
        "<table>",
        "the rows of one: TypeDef, MethodDef, AssemblyRef, Document, ... (or its number: 0x02)",
    )
    .repeated(),
    options::flag(&["il"], "the methods, with their handlers and IL"),
    options::flag(
        &["resources"],
        "the resources, with the entries of those that are .resources files",
    ),
    options::flag(&["strings"], "the strings that IL loads"),
    options::flag(
        &["native"],
        "a ReadyToRun image's native code: each method's functions, what the runtime must \
         resolve before it runs, and the IL its code is of; and the cells the runtime fills in; or a \
         Native AOT program's functions and method tables",
    ),
    options::flag(
        &["pdb"],
        "an assembly's portable PDB, embedded in it or beside it: its documents, lines, \
         scopes, locals, constants, imports, and what else the compiler says there",
    ),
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
        ("tables", &mut o.tables),
        ("il", &mut o.il),
        ("resources", &mut o.resources),
        ("strings", &mut o.strings),
        ("native", &mut o.native),
        ("pdb", &mut o.pdb),
    ] {
        *on |= args.has(name);
    }
    for name in args.values("table") {
        let table = dotnet::table_named(name);
        o.only.push(table.ok_or_else(|| {
            options::misused(format!(
                "--table: no table of .NET metadata is named '{name}'"
            ))
        })?);
    }
    if args.rest.is_empty() {
        return Err(options::misused("no file given"));
    }
    if o.is_empty() {
        o = Options::usual();
    }
    let mut out = io::BufWriter::new(crate::out::stdout());
    let mut ok = true;
    for path in &args.rest {
        let result = match turbonop_member::open(path) {
            Ok(map) => dotnet::dump(&mut out, &o, path, &map),
            Err(e) => Ok(Err(turbonop_program::Error::io(path.as_ref())(e).into())),
        };
        match result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = out.flush();
                ereport!("hexcavator dump dotnet: {e}");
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
