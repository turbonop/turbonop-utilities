//! `hexcavator part`: one library, object, section, or COFF group of an
//! image: its size, what it holds, its symbols, and what it was built with;
//! or its share of one section; or it in two builds.

mod difference;

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::part::{self, Build, Kind, Place, Request, Response, Within};
use turbonop_explore::size::Named;

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::{answer, more, num};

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

With --in, only an object's or library's share of one section or COFF
group: how much of either that is, and its symbols there.

A symbol folded into another (identical code folding) is listed with no
size: its bytes are the other's.

With a base: it before and after: its size, and which of its symbols,
objects, libraries, sections, and groups were added or removed, or have
another size (those of one name are counted together); and what it was
built with, where that differs. An object or library is the one of the same
name, or of the same file's name, wherever its file was. What has the same
size may still differ: `about` compares one symbol's code.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::ARCHIVE,
    options::BASE_DEBUG,
    options::value(
        &["kind"],
        "<section|group|object|library>",
        "what it is, if several have the name (default: the first of these that has it)",
    ),
    options::value(
        &["in"],
        "<section|group>",
        "only an object's or library's share of the section or COFF group of this name",
    ),
    options::value(
        &["in-kind"],
        "<section|group>",
        "which --in names, if both have the name (default: the section)",
    ),
    options::LIMIT,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let (image, name) = args.image_with("name")?;
    let kind = kind_of(
        args,
        "kind",
        &Kind::ALL,
        "section, group, object, or library",
    )?;
    let places = [Kind::Section, Kind::Group];
    let within_kind = kind_of(args, "in-kind", &places, "section or group")?;
    let within = args.value("in").map(|name| Within {
        name,
        kind: within_kind,
    });
    if within_kind.is_some() && within.is_none() {
        return Err(options::Failure::Misused(
            "--in-kind says what --in names, which isn't given".into(),
        ));
    }
    let request = Request {
        image: &image,
        debug: args.debug(),
        name,
        kind,
        within,
        limit: args.limit()?,
    };
    if let Some(base) = args.one_base()? {
        return difference::run(args, &request, &base, session);
    }
    let found = part::compute(session, &request)?;
    crate::out::notes(&found.notes);
    answer(args, found, text)
}

/// The kind `option` gives, one of `kinds` (`listed`).
fn kind_of(
    args: &Arguments,
    option: &str,
    kinds: &[Kind],
    listed: &str,
) -> Result<Option<Kind>, options::Failure> {
    let Some(given) = args.value(option) else {
        return Ok(None);
    };
    let found = kinds.iter().find(|k| k.name() == given);
    found
        .copied()
        .map(Some)
        .ok_or_else(|| options::Failure::Misused(format!("--{option} {given}: not {listed}")))
}

/// What a part is, with an article.
fn a_kind(kind: Kind) -> &'static str {
    match kind {
        Kind::Section => "a section",
        Kind::Group => "a COFF group",
        Kind::Object => "an object",
        Kind::Library => "a library",
    }
}

fn text(p: &Response) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", p.name);
    let what = match (p.kind, &p.within) {
        (Kind::Section, _) => "A section",
        (Kind::Group, _) => "A COFF group",
        (Kind::Object, None) => "An object",
        (Kind::Object, Some(_)) => "An object's share",
        (Kind::Library, None) => "A library",
        (Kind::Library, Some(_)) => "A library's share",
    };
    let of = (p.within.as_ref())
        .map(|w| format!(" of {}, {}", w.name, a_kind(w.kind)))
        .unwrap_or_default();
    let at = p.address.map(|a| format!(" at {a}")).unwrap_or_default();
    let holds = p.description.map(|d| format!(": {d}")).unwrap_or_default();
    let _ = writeln!(out, "{what}{of}{at}{holds}");
    let _ = writeln!(
        out,
        "{} bytes in the file, {} in memory ({} of the sections' {})",
        num(p.size.file),
        num(p.size.vm),
        percent(p.size.vm, p.of.vm),
        num(p.of.vm)
    );
    if let Some(w) = &p.within {
        let _ = writeln!(
            out,
            "{} of the {}'s {}, and {} of the {}'s {}",
            percent(p.size.vm, w.size.vm),
            w.kind.name(),
            num(w.size.vm),
            percent(p.size.vm, w.part_total.vm),
            p.kind.name(),
            num(w.part_total.vm)
        );
    }
    if matches!(p.kind, Kind::Section | Kind::Group) {
        let _ = writeln!(
            out,
            "{} of it is known to be some object's",
            percent(p.attributed.vm, p.size.vm)
        );
    }
    let _ = writeln!(
        out,
        "{} of it has a symbol",
        percent(p.named_size, p.size.vm)
    );
    for kind in &p.also {
        let _ = writeln!(
            out,
            "There is a {0} of that name too: --kind {0}",
            kind.name()
        );
    }
    if p.within.is_none() {
        places(&mut out, "Sections it is in", &p.sections);
    }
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
        let _ = writeln!(out, "\nSymbols, {}:", num(p.symbol_count));
        let _ = writeln!(
            out,
            "  {:>11} {:>11}  {:<18}  name",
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
                "  {:>11} {:>11}  {:<18}  {}{folded}",
                num(s.size.file),
                num(s.size.vm),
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
    let _ = writeln!(out, "  {:>11} {:>11}  name", "file", "memory");
    for p in all {
        let holds = p
            .description
            .map(|d| format!("  ({d})"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  {:>11} {:>11}  {}{holds}",
            num(p.size.file),
            num(p.size.vm),
            p.name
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
    let _ = writeln!(out, "  {:>11} {:>11}  name", "file", "memory");
    for n in all {
        let sure = match (n.likely, n.possible) {
            (_, true) => " (possible)",
            (true, _) => " (likely)",
            _ => "",
        };
        let _ = writeln!(
            out,
            "  {:>11} {:>11}  {}{sure}",
            num(n.size.file),
            num(n.size.vm),
            n.name
        );
    }
    more(out, all.len(), count);
}

fn build(out: &mut String, b: &Build, kind: Kind) {
    let compiler = b.compiler.as_deref().unwrap_or("(compiler not recorded)");
    let language = b.language.as_deref().unwrap_or("language not recorded");
    let objects = match (kind, b.object_count) {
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
