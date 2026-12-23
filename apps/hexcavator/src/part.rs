//! `hexcavator part`: one library, object, section, or COFF group of an
//! image: its size, what it holds, its symbols, and what it was built with.

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::part::{self, Build, Kind, Place, Request, Response};
use turbonop_explore::size::Named;

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::{answer, more};

pub(crate) const ABOUT: &str = "\
One part of an image: a library, an object (an object file, or a compile
unit, as the debug information names it), a section, or a COFF group. Its
name is given whole, or as its file's without the directory, or as any text
that only its name has:

- its size, and that beside the image's;
- the sections and COFF groups it is in, or the libraries and objects it
  is made of;
- its symbols, the largest first, with their addresses; and how much of it
  they cover;
- what it was built with: the compiler, the language, and an object's
  source file and command line, as far as they are recorded. (A library's
  objects that were linked, but of which no bytes are left, count too.)

A symbol folded into another (identical code folding) is listed with no
size: its bytes are the other's.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::value(
        &["kind"],
        "<section|group|object|library>",
        "what it is, if several have the name (default: the first of these that has it)",
    ),
    options::LIMIT,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let (image, name) = args.image_with("name")?;
    let kind = match args.value("kind") {
        None => None,
        Some(given) => Some(
            Kind::ALL
                .into_iter()
                .find(|k| k.name() == given)
                .ok_or_else(|| {
                    options::Failure::Misused(format!(
                        "--kind {given}: not section, group, object, or library"
                    ))
                })?,
        ),
    };
    let request = Request {
        image: &image,
        debug: args.debug(),
        name,
        kind,
        limit: args.limit()?,
    };
    answer(args, part::compute(session, &request)?, text)
}

fn text(p: &Response) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", p.name);
    if let Some(note) = &p.note {
        let _ = writeln!(out, "({note})");
    }
    let what = match p.kind {
        Kind::Section => "A section",
        Kind::Group => "A COFF group",
        Kind::Object => "An object",
        Kind::Library => "A library",
    };
    let at = p.address.map(|a| format!(" at {a}")).unwrap_or_default();
    let holds = p.description.map(|d| format!(": {d}")).unwrap_or_default();
    let _ = writeln!(out, "{what}{at}{holds}");
    let _ = writeln!(
        out,
        "{} bytes in the file, {} in memory ({} of the sections' {})",
        p.size.file,
        p.size.vm,
        percent(p.size.vm, p.of.vm),
        p.of.vm
    );
    if matches!(p.kind, Kind::Section | Kind::Group) {
        let _ = writeln!(
            out,
            "{} of it is known to be some object's",
            percent(p.attributed.vm, p.size.vm)
        );
    }
    let _ = writeln!(out, "{} of it has a symbol", percent(p.named, p.size.vm));
    for kind in &p.also {
        let _ = writeln!(
            out,
            "There is a {0} of that name too: --kind {0}",
            kind.name()
        );
    }
    places(&mut out, "Sections it is in", &p.sections);
    places(&mut out, "COFF groups", &p.groups);
    let (libraries, objects) = match p.kind {
        Kind::Object => ("Its library", ""),
        _ => ("Libraries", "Objects"),
    };
    all_named(&mut out, libraries, &p.libraries, p.library_count);
    all_named(&mut out, objects, &p.objects, p.object_count);
    if !p.builds.is_empty() {
        let _ = writeln!(out, "\nBuilt with:");
        for b in &p.builds {
            build(&mut out, b, p.kind);
        }
        more(&mut out, p.builds.len(), p.build_count);
    }
    if !p.symbols.is_empty() {
        let _ = writeln!(out, "\nSymbols, {}:", p.symbol_count);
        let _ = writeln!(
            out,
            "  {:>9} {:>9}  {:<18}  name",
            "file", "memory", "address"
        );
        for s in &p.symbols {
            let folded = if s.folded {
                "  (folded into another)"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "  {:>9} {:>9}  {:<18}  {}{folded}",
                s.size.file,
                s.size.vm,
                s.address.to_string(),
                s.name
            );
        }
        more(&mut out, p.symbols.len(), p.symbol_count);
    }
    out
}

/// `part` of `whole`, in percent.
fn percent(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "none".into();
    }
    #[allow(clippy::cast_precision_loss)]
    let share = part as f64 * 100.0 / whole as f64;
    format!("{share:.1}%")
}

fn places(out: &mut String, title: &str, all: &[Place]) {
    if all.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n{title}:");
    let _ = writeln!(out, "  {:>9} {:>9}  name", "file", "memory");
    for p in all {
        let holds = p
            .description
            .map(|d| format!("  ({d})"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  {:>9} {:>9}  {}{holds}",
            p.size.file, p.size.vm, p.name
        );
    }
}

fn all_named(out: &mut String, title: &str, all: &[Named], count: usize) {
    if all.is_empty() {
        return;
    }
    let _ = match count {
        1 => writeln!(out, "\n{title}:"),
        n => writeln!(out, "\n{title}, {n}:"),
    };
    let _ = writeln!(out, "  {:>9} {:>9}  name", "file", "memory");
    for n in all {
        let _ = writeln!(out, "  {:>9} {:>9}  {}", n.size.file, n.size.vm, n.name);
    }
    more(out, all.len(), count);
}

fn build(out: &mut String, b: &Build, kind: Kind) {
    let compiler = b.compiler.as_deref().unwrap_or("(compiler not recorded)");
    let language = b.language.as_deref().unwrap_or("language not recorded");
    let objects = match (kind, b.objects) {
        (Kind::Object, 1) => String::new(),
        (_, 1) => ": 1 object".into(),
        (_, n) => format!(": {n} objects"),
    };
    let _ = writeln!(out, "  {compiler} ({language}){objects}");
    if let Some(source) = &b.source {
        let _ = writeln!(out, "    source: {source}");
    }
    if let Some(directory) = &b.directory {
        let _ = writeln!(out, "    in: {directory}");
    }
    if kind == Kind::Object {
        let _ = match &b.arguments {
            Some(a) => writeln!(out, "    arguments: {}", a.join(" ")),
            None => writeln!(out, "    arguments: not recorded"),
        };
    }
}
