//! `hexcavator info`: what a file is, and what it holds.

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use turbonop_explore::Session;

use serde_json::{Value, json};
use turbonop_metadata::{Facts, Format, Kind};
use turbonop_mmap::Mmap;

use crate::out;

pub(crate) const ABOUT: &str = "\
What each file is, and what it holds: its format and architecture, and, as
its kind has them, its tools, certificates, libraries, build ID, symbols,
and debug information.";

pub(crate) const OPTIONS: &[OptionSpec] = &[options::flag(
    &["json"],
    "as JSON, with the commands that can read each",
)];

/// What a file is and what hexcavator does with it, for editors: its
/// [`Facts`], and the tools that apply (see [`tools_for`]).
fn info_json(path: &str, session: &Session) -> Value {
    let data = match Mmap::open(path) {
        Ok(m) => m,
        Err(e) => return json!({ "path": path, "error": e.to_string() }),
    };
    let facts = Facts::of(Path::new(path), &data, session.slice());
    // (Whether a strip would take something from it: its debug information
    // or symbols.)
    let stripped = !turbonop_size::strip::ranges(&data).is_empty();
    let mut v = json!(facts);
    v["path"] = path.into();
    v["tools"] = json!(tools_for(&facts, stripped));
    v
}

/// The tools that apply to a file, by the editor's names for them:
/// `stripped` if a strip would take something from it.
fn tools_for(facts: &Facts, stripped: bool) -> Vec<&'static str> {
    let mut t = vec!["report", "compare", "info"];
    if stripped {
        t.push("stripped");
    }
    if facts.format != Format::Other {
        t.push("dump");
    }
    let image = facts.kind == Kind::Linked && facts.format != Format::Other;
    let debug = facts.has_debug();
    if image {
        t.extend(["disassemble", "part", "resources", "deps", "checksec"]);
        t.push("everythingDiff");
        if debug {
            t.push("audit");
        }
        // (A WebAssembly module's references are by index: it has none.)
        if facts.format != Format::Wasm {
            t.push("relocations");
        }
        if debug {
            t.push("init");
        }
        // (What Rust compiles to, by its names; a future's type, only the
        // debug information has.)
        if facts.rust {
            t.extend(["generics", "panics"]);
            if debug {
                t.push("futures");
            }
        }
    }
    if facts.kind == Kind::Linked && debug {
        t.extend([
            "findings",
            "recommend",
            "why",
            "refs",
            "xref",
            "unreachable",
            "vtables",
            "identical",
            "query",
            "types",
            "templates",
            "layout",
            "inlines",
            "sourcefiles",
            "data",
            "functionsDiff",
            "findingsDiff",
            "typesDiff",
            "lenses",
        ]);
        // (MSVC's `__annotation`s: a PDB's.)
        if facts.has_pdb() {
            t.push("annotations");
        }
    }
    // Its debug information's dump: a PDB's, or DWARF's.
    if facts.has_pdb() {
        t.push("pdb");
    }
    if facts.has_dwarf {
        t.push("dwarf");
    }
    t
}

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let paths = &args.rest;
    if paths.is_empty() {
        return Err(options::misused("no file given"));
    }
    if args.has("json") {
        let all: Vec<Value> = paths.iter().map(|p| info_json(p, session)).collect();
        let failed = all.iter().any(|v| v.get("error").is_some());
        let printed = out::print(format!("{}\n", Value::Array(all)).as_bytes());
        // (Each file's error is in its place, and said by the status too.)
        return Ok(if failed {
            options::Failure::Said.code()
        } else {
            printed
        });
    }
    let mut status = ExitCode::SUCCESS;
    for path in paths {
        let data = match Mmap::open(path) {
            Ok(data) => data,
            Err(e) => {
                ereport!("hexcavator info: {path}: {e}");
                status = ExitCode::from(options::FAILED);
                continue;
            }
        };
        let what = turbonop_metadata::describe(&data);
        let mut text = format!("{path}: {what}, {} bytes\n", data.len());
        for line in turbonop_metadata::details(&data) {
            let _ = writeln!(text, "  {line}");
        }
        if !out::printed(text.as_bytes()) {
            status = ExitCode::from(options::FAILED);
        }
    }
    Ok(status)
}
