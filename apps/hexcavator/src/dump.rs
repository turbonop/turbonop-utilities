//! `hexcavator dump`: a dumpbin-compatible dumper (see
//! [`turbonop_dump::image`]).

use std::io::{self, Write as _};
use std::path::PathBuf;

use turbonop_dump::image::Options;
use turbonop_explore::Session;
use turbonop_explore::contents::{self, Parts, Request};

use crate::options::{self, Arguments, Failure, Outcome};

pub(crate) const ABOUT: &str = "\
A file's headers, tables, and code. PE images, objects, and libraries as
dumpbin shows them, others as llvm-readobj does, with their options. A PDB
is dumped as `hexcavator dump pdb` does, and a portable one as `hexcavator
dump dotnet` does.

options (dumpbin-style; write as /name, -name, or --name):
  /all          everything below
  /coffgroups   the COFF groups the linker laid out (the POGO debug entry's;
                hexcavator's own: dumpbin doesn't decode them)
  /disasm       disassembly of code sections
  /exports      exported functions
  /headers      file, optional, and section headers
  /imports      imported functions, including delay-loaded ones
  /loadconfig   load configuration directory
  /nopdb        do not load symbols from the image's PDB
  /pdata        exception directory (function table)
  /relocations  base relocations
  /summary      section size totals (the default)
  /symbols      COFF symbol table (an object's, or an image's that has one)
  /tls          thread-local storage directory
  /unwindinfo   function table with unwind information

ELF, Mach-O, and WebAssembly files (and archives of them) are dumped as
llvm-readobj shows them, with its options' names: --file-headers,
--sections, --program-headers, --dynamic-table, --relocations, --symbols,
--dyn-symbols, --notes, --needed-libs, --macho-segment, --macho-dysymtab,
--macho-version-min. /headers gives the file header, sections, and
segments; /relocations, the relocations; /symbols, the symbols; /imports or
/exports, the dynamic symbols and needed libraries; /all, everything; and
nothing, the file header and sections. A Mach-O file's fixups (rebases and
binds, and arm64e's signed pointers' keys and discriminators) are listed as
llvm-objdump's --macho --dyld-info lists them, with --dyld-info.

A Java class file is dumped as javap -v -p shows it, and an Android DEX file as
dexdump does: its header and map, or with /symbols its classes, fields, and
methods, and with /disasm the methods' instructions too. Of an archive (a JAR,
an APK, an app bundle, any ZIP) the entries and an APK's signing block are
listed; with /symbols or /disasm, the classes in it are dumped, of the archives
in it too; and with /all, everything, an Android package's compiled XML and
resource table as aapt2 dump shows them, and its native libraries.

LLVM bitcode is dumped as llvm-bcanalyzer shows it: its kinds of blocks and
records, how many of each, and their sizes, or with /headers every block and
record; with /symbols, what each module defines and declares; and with
/disasm, its IR as llvm-dis writes it. Of LLVM's other bitstreams (serialized
diagnostics, optimization remarks) there are only blocks and records.

A .NET assembly is dumped as any PE image; `hexcavator dump dotnet` dumps its
metadata, IL, and resources.

  --json        what each file holds, as JSON: with /headers its sections, with
                /symbols, /relocations, /imports, and /exports those, and
                with /all, or nothing, all of these. The same of every format,
                a static library's members and a universal file's images each
                by itself. (Code, and types, are `disasm`'s and `types`'.)

More is in `hexcavator help dump pdb`, `dump dwarf`, `dump dotnet`, and `dump
ltcg`.";

/// Options that may be written with a leading `/` as well as `-`/`--`.
const OPTIONS: &[&str] = &[
    "all",
    "coffgroups",
    "disasm",
    "exports",
    "headers",
    "imports",
    "loadconfig",
    "nopdb",
    "pdata",
    "relocations",
    "summary",
    "symbols",
    "tls",
    "unwindinfo",
];

pub(crate) fn run(args: &[String], session: &Session) -> Outcome {
    let mut options = Options::default();
    let mut paths = Vec::new();
    let mut json = false;
    for arg in args {
        match option_name(arg) {
            Some("json") => json = true,
            Some(name) => match name.to_ascii_lowercase().as_str() {
                "headers" => options.headers = true,
                "disasm" => options.disasm = true,
                "loadconfig" => options.loadconfig = true,
                "imports" => options.imports = true,
                "exports" => options.exports = true,
                "relocations" => options.relocations = true,
                "pdata" => options.pdata = true,
                "unwindinfo" => options.unwindinfo = true,
                "tls" => options.tls = true,
                "coffgroups" => options.coffgroups = true,
                "symbols" => options.symbols = true,
                "nopdb" => options.nopdb = true,
                "all" => {
                    options = Options {
                        readobj: options.readobj,
                        pdata: options.pdata,
                        nopdb: options.nopdb,
                        ..Options::all()
                    }
                }
                "summary" => {}
                other if options.readobj.set(other) => {}
                _ => ereport!("hexcavator dump: warning: unknown option '{arg}', skipped"),
            },
            None => paths.push(arg.as_str()),
        }
    }
    if paths.is_empty() {
        return Err(options::misused("no file given"));
    }
    if json {
        return as_json(&options, &paths, session);
    }
    // A PDB is neither tool's to dump.
    if let [path] = paths[..]
        && args.len() == 1
        && let Ok(data) = turbonop_member::open(path)
    {
        if turbonop_pdb::check(&data).is_ok() {
            let args = Arguments::parse(args, crate::pdb::OPTIONS, false)?;
            return crate::pdb::run(&args, session);
        }
        if turbonop_dump::dotnet::is_metadata_file(&data) {
            let args = Arguments::parse(args, crate::dotnet::OPTIONS, false)?;
            return crate::dotnet::run(&args, session);
        }
    }

    let mut out = io::BufWriter::new(crate::out::stdout());
    let mut note = |message: &str| ereport!("hexcavator dump: {message}");
    let dumped = turbonop_dump::image::dump(&mut out, &options, &paths, &mut note);
    Ok(crate::out::finished(
        dumped.and_then(|ok| out.flush().map(|()| ok)),
    ))
}

/// What the files at `paths` hold, as JSON: the parts that `options` ask for.
fn as_json(options: &Options, paths: &[&str], session: &Session) -> Outcome {
    let readobj = &options.readobj;
    let parts = Parts {
        sections: options.headers
            || readobj.sections
            || readobj.file_headers
            || readobj.program_headers
            || readobj.macho_segment,
        symbols: options.symbols || readobj.symbols,
        relocations: options.relocations || readobj.relocations || readobj.dyld_info,
        imports: options.imports || readobj.needed_libs || readobj.dyn_symbols,
        exports: options.exports || readobj.dyn_symbols,
    };
    let parts = if parts.any() { parts } else { Parts::all() };
    let files: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    let found = contents::compute(
        session,
        &Request {
            files: &files,
            parts,
        },
    )?;
    let mut unread = false;
    for file in &found.files {
        if let contents::Outcome::Unread { error } = &file.outcome {
            ereport!("hexcavator dump: {}: {error}", file.path.display());
            unread = true;
        }
    }
    let printed = crate::out::json(found, false)?;
    Ok(if unread {
        Failure::Said.code()
    } else {
        printed
    })
}

/// The option name in `arg`, if it is an option.
///
/// `/name` is only treated as an option when `name` is a known option, so
/// that absolute Unix paths still work.
fn option_name(arg: &str) -> Option<&str> {
    if let Some(rest) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) {
        return (!rest.is_empty()).then_some(rest);
    }
    let rest = arg.strip_prefix('/')?;
    let name = rest.split(':').next().unwrap_or(rest);
    OPTIONS
        .iter()
        .any(|o| o.eq_ignore_ascii_case(name))
        .then_some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_syntax() {
        assert_eq!(option_name("/headers"), Some("headers"));
        assert_eq!(option_name("/HEADERS"), Some("HEADERS"));
        assert_eq!(option_name("-headers"), Some("headers"));
        assert_eq!(option_name("--headers"), Some("headers"));
        assert_eq!(option_name("--bogus"), Some("bogus"));
        assert_eq!(option_name("/usr/lib/foo.so"), None);
        assert_eq!(option_name("foo.dll"), None);
        assert_eq!(option_name("-"), None);
    }
}
