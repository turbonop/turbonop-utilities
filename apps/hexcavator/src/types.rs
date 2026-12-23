//! `hexcavator types`: the layouts of a program's classes, structures, and unions
//! (from its debug information: a PDB, or DWARF), and the bytes their
//! padding wastes (see `turbonop_explore::types`).

use std::fmt::Write as _;
use std::path::Path;

use turbonop_explore::Session;
use turbonop_explore::types::{
    self, Base, ByCode, Diff, Layout, List, Owned, PageRequest, Part, PartKind, Question,
    References, Request, Response, Sort, When, Which,
};

use crate::options::{self, Arguments, OptionSpec, Outcome};

mod layout_diff;
mod templates;

pub(crate) const ABOUT: &str = "\
The classes, structures, and unions of a program (from its PDB or DWARF),
by the bytes their padding wastes; or one type's layout: each base, vfptr,
vbptr, member (bitfields by bit), and hole; a Rust enum's variants (from
DWARF), each with the discriminants it is live for and its members. With a
base: the types whose layout changed, and those added or removed; or, of
one type's layout, what became of each part: added, removed, moved,
resized, or of another type. Or the function templates, by what folding
their identical instances would save.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::BASE_DEBUG,
    options::value(
        &["layout"],
        "<name>",
        "one type's layout (its name, or a regular expression that matches just one); with a \
         base, how it changed, part by part",
    ),
    options::value(
        &["ty"],
        "<n>",
        "one type's layout, by its reference (a layout's parts give their types' as `expand`, \
         with --json)",
    ),
    options::value(
        &["definition"],
        "<name>",
        "where one type is defined: its source file and line (with --json: its name, file, \
         and line)",
    ),
    options::value(
        &["refs"],
        "<name>",
        "what refers to one type: the types it is a base or a member of, and the variables \
         and functions whose types name it",
    ),
    options::flag(
        &["code"],
        "the types by the code and data they own: their member functions (and the lambdas in \
         them), static members, vtables, and RTTI, largest first (an image's: its symbols); \
         with --layout, a type's, symbol by symbol, and the methods it declares that have no \
         code here",
    ),
    options::flag(
        &["templates"],
        "the function templates (and generic functions) with several instances: their size, how \
         many have code of their own, how many are distinct, and what folding the identical \
         ones would save, most first; with --filter, each one's instances, too; with --code: \
         the types by the code they own, a template's instantiations together",
    ),
    options::LIMIT,
    options::JSON,
    options::value(
        &["filter"],
        "<text>",
        "with --json: the types whose name or mangled name has it (any case); with \
         --templates: the templates whose name does",
    ),
    options::value(
        &["sort"],
        "<by>",
        "with --json: by name (the default), mangled, size, waste, or code (an image's: what each owns)",
    ),
    options::value(
        &["from"],
        "<n>",
        "with --json: the first row (with --limit, how many)",
    ),
    options::flag(&["regex"], "--filter is a regular expression"),
    options::flag(&["desc"], "--sort with the largest (or last) first"),
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let limit = args.limit()?;
    let base = args.one_base()?;
    let request = Request {
        image: Path::new(args.one("image or debug file")?),
        debug: args.debug(),
        question: question(args, base.as_deref(), limit)?,
    };
    let response = types::compute(session, &request)?;
    if let Response::List(List { note, .. }) | Response::Page(types::Page { note, .. }) = &response
    {
        crate::out::note(note.as_deref());
    }
    // (Lists are compact: a large program has hundreds of thousands.)
    let compact = matches!(
        response,
        Response::List(_) | Response::Page(_) | Response::Code(_) | Response::Templates(_)
    );
    crate::out::answer_as(args, response, compact, |response| match response {
        Response::List(found) => list(found),
        // (A viewer's, asked for as JSON.)
        Response::Page(_) => String::new(),
        Response::Layout(l) => {
            let mut out = layout(l);
            if let Some(o) = &l.owns {
                owned(&mut out, o, limit);
            }
            out
        }
        Response::Definition(d) => format!("{}:{}\n", d.file, d.line),
        Response::References(found) => references(found),
        Response::Code(found) => by_code(found, args.has("templates")),
        Response::Templates(found) => templates::text(found, args.has("filter")),
        Response::Diff(found) => diff(found),
        Response::LayoutDiff(found) => layout_diff::text(found),
    })
}

/// What `args` ask.
fn question<'a>(
    args: &'a Arguments,
    base: Option<&'a Path>,
    limit: usize,
) -> Result<Question<'a>, options::Failure> {
    let one = match (args.number("ty")?, args.value("layout")) {
        (Some(reference), _) => Some(Which::Reference(reference)),
        (None, name) => name.map(Which::Name),
    };
    let first = args.number("from")?.unwrap_or(0);
    let paged = args.has("filter") || args.has("sort") || first > 0;
    Ok(if let Some(image) = base {
        // (What asks one build only.)
        let alone = [
            "ty",
            "definition",
            "refs",
            "code",
            "templates",
            "filter",
            "sort",
            "from",
        ];
        if let Some(option) = alone.into_iter().find(|o| args.has(o)) {
            return Err(options::misused(format!(
                "--{option} doesn't go with a base image"
            )));
        }
        let base = Base {
            image,
            debug: args.value("base-debug").map(Path::new),
        };
        match args.value("layout") {
            Some(name) => Question::LayoutDiff { name, base },
            None => Question::Diff { base, limit },
        }
    } else if let Some(name) = args.value("refs") {
        Question::References(name)
    } else if let Some(name) = args.value("definition") {
        Question::Definition(name)
    } else if let Some(of) = one {
        Question::Layout {
            of,
            owned: args.has("code"),
        }
    } else if args.has("code") {
        Question::Code {
            templates: args.has("templates"),
            limit,
        }
    } else if args.has("templates") {
        Question::Templates {
            filter: args.value("filter"),
            limit,
        }
    } else if args.has("json") && paged {
        Question::Page(PageRequest {
            filter: args.value("filter"),
            regex: args.has("regex"),
            sort: match args.value("sort") {
                Some("mangled") => Sort::Mangled,
                Some("size") => Sort::Size,
                Some("waste") => Sort::Waste,
                Some("code") => Sort::Code,
                _ => Sort::Name,
            },
            descending: args.has("desc"),
            from: first,
            limit,
        })
    } else {
        Question::List { limit }
    })
}

/// The line that says how many of `count` aren't among the `shown`.
fn more(out: &mut String, shown: usize, count: usize) {
    if shown < count {
        let _ = writeln!(out, "  ({} more; --limit 0 lists all)", count - shown);
    }
}

fn list(found: &List) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} types; their padding wastes {} bytes (per instance), most first:",
        found.types, found.waste
    );
    let _ = writeln!(out, "  {:>8}  {:>8}  name", "size", "wasted");
    for l in &found.list {
        let _ = writeln!(out, "  {:>8}  {:>8}  {}", l.size, l.waste, l.name);
    }
    more(&mut out, found.list.len(), found.types);
    if found.incomplete > 0 {
        let _ = writeln!(
            out,
            "({} types have a member of a type with no definition in the debug information: their padding isn't known)",
            found.incomplete
        );
    }
    out
}

/// The types by the code they own (`--code`); with `--templates`, a
/// template's instantiations together.
fn by_code(found: &ByCode, templates: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} own {} bytes of code and {} of data: member functions (and the lambdas in them), static members, vtables, RTTI.",
        found.types,
        if templates {
            "templates and types"
        } else {
            "types"
        },
        found.code,
        found.data
    );
    let _ = writeln!(
        out,
        "{:>10} {:>10} {:>9}{}  Type",
        "Code",
        "Data",
        "Functions",
        if templates { "  Instances" } else { "" }
    );
    for t in &found.list {
        let instances = t
            .instances
            .map_or_else(String::new, |n| format!("  {n:>9}"));
        let _ = writeln!(
            out,
            "{:>10} {:>10} {:>9}{instances}  {}",
            t.code, t.data, t.functions, t.name
        );
    }
    if found.list.len() < found.types {
        let _ = writeln!(
            out,
            "({} more: --limit 0 lists them all)",
            found.types - found.list.len()
        );
    }
    out
}

/// What a type owns, as text after its layout.
fn owned(out: &mut String, o: &Owned, limit: usize) {
    if o.symbols.is_empty() {
        let _ = writeln!(out, "\nIts code: none in the binary.");
        return;
    }
    let _ = writeln!(
        out,
        "\nIts code: {} functions, {} bytes; its data (static members, vtables, RTTI): {} bytes.",
        o.functions, o.code, o.data
    );
    for s in o.symbols.iter().take(limit) {
        let _ = writeln!(
            out,
            "{:>10}  {}{}",
            s.file.max(s.vm),
            s.name,
            if s.folded {
                "  (folded into another: no bytes of its own)"
            } else {
                ""
            }
        );
    }
    if limit < o.symbols.len() {
        let _ = writeln!(
            out,
            "({} more: --limit 0 lists them all)",
            o.symbols.len() - limit
        );
    }
    if !o.absent.is_empty() {
        let _ = writeln!(
            out,
            "Declared, with no code in the binary (inlined wherever called, or never called and removed): {}",
            o.absent.join(", ")
        );
    }
}

fn references(found: &References) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}: in {} types, {} variables and functions",
        found.name,
        found.types.len(),
        found.symbols.len()
    );
    if !found.types.is_empty() {
        let _ = writeln!(out, "\nTypes it is in:");
        for t in &found.types {
            let _ = writeln!(out, "  {}  ({}: {})", t.type_name, t.how.label(), t.part);
        }
    }
    if !found.symbols.is_empty() {
        let _ = writeln!(out, "\nVariables and functions whose types name it:");
        for s in &found.symbols {
            let _ = writeln!(out, "  {:<9} {}  ({})", s.kind, s.name, s.type_name);
        }
    }
    out
}

/// Where a part is: its offset, and for bits, `offset.bit`.
fn at(p: &Part) -> String {
    match p.bit {
        Some(bit) => format!("{}.{bit}", p.offset),
        None => p.offset.to_string(),
    }
}

/// How big a part is: bytes, or for bits, `:n`.
fn extent(p: &Part) -> String {
    match p.bits {
        Some(n) => format!(":{n}"),
        None => p.size.to_string(),
    }
}

fn label(p: &Part) -> String {
    match p.kind {
        PartKind::Member => p.name.clone(),
        k => format!("[{}]", k.label()),
    }
}

/// A variant's line: its name, and when it is the live one.
fn variant_title(name: &str, when: Option<&When>, uninhabited: bool) -> String {
    let when = match when {
        Some(When::Discriminant(values)) => format!("discriminant {values}"),
        Some(when) => when.to_string(),
        None => "no discriminant recorded".into(),
    };
    let never = if uninhabited {
        " (can't be: uninhabited)"
    } else {
        ""
    };
    format!("variant {name}: {when}{never}")
}

fn layout(l: &Layout) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}{} ({} bytes; {}{})",
        if l.union { "union " } else { "" },
        l.name,
        l.size,
        if l.incomplete {
            "padding unknown: a member's type has no definition here".to_string()
        } else {
            format!("{} wasted", l.waste)
        },
        if l.bit_padding.is_multiple_of(8) {
            String::new()
        } else {
            format!(", and {} bits", l.bit_padding % 8)
        }
    );
    let row = |p: &Part| (at(p), extent(p), label(p), p.type_name.clone());
    // Those always there (a discriminant is), then each variant's.
    let mut fixed: Vec<&Part> = l.parts.iter().collect();
    fixed.extend(
        l.variant_parts
            .iter()
            .filter_map(|v| v.discriminant.as_ref()),
    );
    if !l.variant_parts.is_empty() {
        fixed.sort_by_key(|p| p.offset);
    }
    let mut sections = vec![(None, fixed.into_iter().map(row).collect::<Vec<_>>())];
    for v in l.variant_parts.iter().flat_map(|part| &part.variants) {
        let title = variant_title(&v.name, v.when.as_ref(), v.uninhabited);
        sections.push((Some(title), v.parts.iter().map(row).collect()));
    }
    let rows = || sections.iter().flat_map(|s| &s.1);
    let w0 = rows().map(|r| r.0.len()).max().unwrap_or(0).max(6);
    let w1 = rows().map(|r| r.1.len()).max().unwrap_or(0).max(4);
    let w2 = rows().map(|r| r.2.chars().count()).max().unwrap_or(0);
    let _ = writeln!(out, "  {:>w0$}  {:>w1$}  part", "offset", "size");
    for (title, rows) in sections {
        if let Some(title) = title {
            let _ = writeln!(out, "  {title}");
        }
        for (a, s, n, t) in rows {
            let _ = writeln!(
                out,
                "  {a:>w0$}  {s:>w1$}  {}",
                if t.is_empty() {
                    n
                } else {
                    format!("{n:<w2$}  {t}")
                }
            );
        }
    }
    out
}

/// The types whose layout changed, and those added or removed.
fn diff(d: &Diff) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Types: {} changed layout, {} added, {} removed",
        d.changed_count, d.added_count, d.removed_count
    );
    if !d.changed.is_empty() {
        let _ = writeln!(
            out,
            "\nChanged (size, and wasted bytes), largest change first:"
        );
        for c in &d.changed {
            let _ = writeln!(
                out,
                "  {:>+8}  {} ({} -> {} bytes; wasted {} -> {})",
                i128::from(c.new_size) - i128::from(c.old_size),
                c.name,
                c.old_size,
                c.new_size,
                c.old_waste,
                c.new_waste
            );
        }
        more(&mut out, d.changed.len(), d.changed_count);
    }
    for (title, list, count) in [
        ("Added", &d.added, d.added_count),
        ("Removed", &d.removed, d.removed_count),
    ] {
        if list.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n{title}:");
        for l in list {
            let _ = writeln!(out, "  {:>8}  {}", l.size, l.name);
        }
        more(&mut out, list.len(), count);
    }
    out
}
