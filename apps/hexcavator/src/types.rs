//! `hexcavator types`: the layouts of a program's classes, structures, and unions
//! (from its debug information: a PDB, or DWARF), and the bytes their
//! padding wastes (see `turbonop_explore::types`).

use std::fmt::Write as _;
use std::path::Path;

use turbonop_explore::Session;
use turbonop_explore::types::{
    self, Base, ByCode, Diff, Layout, List, ListRequest, Owned, Part, PartKind, Question,
    References, Request, Response, Sort, When, Which,
};

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::{change, counted, more, num};

mod layout_diff;
mod templates;

pub(crate) const ABOUT: &str = "\
The classes, structures, and unions of a program (from its PDB or DWARF),
by the bytes their padding wastes; or, with its name, one type's layout:
each base, vfptr, vbptr, member (bitfields by bit), and hole; a Rust enum's
variants, each with the discriminants it is live for and its members. With a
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
        &["expand"],
        "<n>",
        "one type's layout, by its reference (a layout's parts give their types' as `expand`, \
         with --json)",
    ),
    options::value(
        &["definition"],
        "<name>",
        "where one type is defined: its source file and line",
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
        "only those whose names (or mangled names) have it, in any case; with --templates, \
         each one's instances, too",
    ),
    options::value(
        &["sort"],
        "<by>",
        "by waste (the default), size, or code (what each owns, in an image), the largest first; or by name, or mangled name",
    ),
    options::value(
        &["from"],
        "<n>",
        "how many to pass over before the first (--limit: how many to list)",
    ),
    options::flag(&["regex"], "--filter is a regular expression"),
    options::flag(&["reverse"], "the other way round"),
    options::flag(
        &["owned"],
        "also the code and data each owns, as --sort code does",
    ),
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let limit = args.limit()?;
    let base = args.one_base()?;
    // (A name after the image is --layout's.)
    let (image, name) = args.image_and("a type's name")?;
    let named = name.map(|name| args.clone().with("layout", name));
    if named.is_some() && args.has("layout") {
        return Err(options::misused("give one type's name"));
    }
    let args = named.as_ref().unwrap_or(args);
    let request = Request {
        image: &image,
        debug: args.debug(),
        question: question(args, base.as_deref(), limit)?,
    };
    let response = types::compute(session, &request)?;
    match &response {
        Response::List(found) => crate::out::notes(&found.notes),
        Response::Layout(found) => crate::out::notes(&found.notes),
        Response::Templates(found) => crate::out::notes(&found.notes),
        _ => {}
    }
    let order = match (args.value("sort").unwrap_or("waste"), args.has("reverse")) {
        ("name" | "mangled", false) => "by name".to_string(),
        ("name" | "mangled", true) => "by name, the last first".to_string(),
        ("waste", false) => "most first".to_string(),
        ("waste", true) => "least first".to_string(),
        (by, false) => format!("by {by}, largest first"),
        (by, true) => format!("by {by}, smallest first"),
    };
    // (Lists are compact: a large program has hundreds of thousands.)
    let compact = matches!(
        response,
        Response::List(_) | Response::Code(_) | Response::Templates(_)
    );
    crate::out::answer_as(args, response, compact, |response| match response {
        Response::List(found) => list(found, &order),
        Response::Layout(l) => {
            let mut out = layout(l);
            if let Some(o) = &l.owns {
                owned(&mut out, o, limit);
            }
            out
        }
        Response::Definition(d) => format!("{}:{}\n", d.source, d.line),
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
    let one = match (args.number("expand")?, args.value("layout")) {
        (Some(reference), _) => Some(Which::Reference(reference)),
        (None, name) => name.map(Which::Name),
    };
    Ok(if let Some(image) = base {
        // (What asks one build only.)
        let alone = [
            "expand",
            "definition",
            "refs",
            "code",
            "templates",
            "filter",
            "sort",
            "from",
            "reverse",
            "owned",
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
    } else {
        Question::List(ListRequest {
            filter: args.value("filter"),
            regex: args.has("regex"),
            sort: match args.value("sort") {
                None | Some("waste") => Sort::Waste,
                Some("size") => Sort::Size,
                Some("code") => Sort::Code,
                Some("name") => Sort::Name,
                Some("mangled") => Sort::Mangled,
                Some(other) => {
                    return Err(options::misused(format!(
                        "--sort needs waste, size, code, name, or mangled, not '{other}'"
                    )));
                }
            },
            reverse: args.has("reverse"),
            owned: args.has("owned"),
            from: args.number("from")?.unwrap_or(0),
            limit,
        })
    })
}

fn list(found: &List, order: &str) -> String {
    if found.type_count == 0 {
        return "No types.\n".into();
    }
    let mut out = String::new();
    let matching = match found.match_count == found.type_count {
        true => String::new(),
        false => format!(" ({} of them listed here)", num(found.match_count)),
    };
    let _ = writeln!(
        out,
        "{}{matching}; their padding wastes {} bytes (per instance), {order}:",
        counted(found.type_count, "type", "types"),
        num(found.waste)
    );
    // (What each owns, if that was asked for, and there is an image.)
    let owned = found.types.iter().any(|t| t.code_size.is_some());
    let code = if owned { "         code" } else { "" };
    let _ = writeln!(out, "  {:>11}  {:>11}{code}  name", "size", "wasted");
    for l in &found.types {
        let code = match l.code_size {
            Some(n) => format!("  {:>11}", num(n)),
            None => String::new(),
        };
        let waste = match l.size {
            Some(_) => num(l.waste),
            None => "?".into(),
        };
        let _ = writeln!(
            out,
            "  {:>11}  {waste:>11}{code}  {}",
            known(l.size),
            l.name
        );
    }
    more(&mut out, found.from + found.types.len(), found.match_count);
    // (Else that is the note's to say.)
    if found.incomplete_count > 0 && found.notes.is_empty() {
        let _ = writeln!(
            out,
            "({} a member of a type with no definition in the debug information: {} padding isn't known)",
            counted(found.incomplete_count, "type has", "types have"),
            if found.incomplete_count == 1 {
                "its"
            } else {
                "their"
            }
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
        "{} own {} bytes of code and {} of data: member functions (and the lambdas in them), static members, vtables, RTTI.",
        if templates {
            format!("{} templates and types", found.type_count)
        } else {
            counted(found.type_count, "type", "types")
        },
        num(found.code_size),
        num(found.data_size)
    );
    let _ = writeln!(
        out,
        "{:>11} {:>11} {:>9}{}  Type",
        "Code",
        "Data",
        "Functions",
        if templates { "  Instances" } else { "" }
    );
    for t in &found.types {
        let instances = t
            .instance_count
            .map_or_else(String::new, |n| format!("  {:>9}", num(n)));
        let _ = writeln!(
            out,
            "{:>11} {:>11} {:>9}{instances}  {}",
            num(t.code_size),
            num(t.data_size),
            num(t.function_count),
            t.name
        );
    }
    more(&mut out, found.types.len(), found.type_count);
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
        "\nIts code: {}, {} bytes; its data (static members, vtables, RTTI): {} bytes.",
        counted(o.function_count, "function", "functions"),
        num(o.code_size),
        num(o.data_size)
    );
    for s in o.symbols.iter().take(limit) {
        let _ = writeln!(
            out,
            "{:>11}  {}{}",
            num(s.file.max(s.vm)),
            s.name,
            if s.folded {
                "  (folded into another: no bytes of its own)"
            } else {
                ""
            }
        );
    }
    more(out, o.symbols.len().min(limit), o.symbols.len());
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
        "{}: in {}, and {}",
        found.name,
        counted(found.types.len(), "type", "types"),
        counted(
            found.symbols.len(),
            "variable or function",
            "variables and functions"
        )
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

/// A size, or a question mark if it isn't recorded.
fn known(n: Option<u64>) -> String {
    n.map_or_else(|| "?".into(), num)
}

/// An offset or a size in a layout's own columns, or a question mark if it
/// isn't recorded.
fn plain(n: Option<u64>) -> String {
    n.map_or_else(|| "?".into(), |n| n.to_string())
}

/// Where a part is: its offset, and for bits, `offset.bit`.
fn at(p: &Part) -> String {
    match p.bit {
        Some(bit) => format!("{}.{bit}", plain(p.offset)),
        None => plain(p.offset),
    }
}

/// How big a part is: bytes, or for bits, `:n`.
fn extent(p: &Part) -> String {
    match p.bits {
        Some(n) => format!(":{n}"),
        None => plain(p.size),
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
        "{}{} ({}; {}{})",
        if l.is_union { "union " } else { "" },
        l.name,
        match l.size {
            Some(n) => format!("{} bytes", num(n)),
            None => "size unknown".into(),
        },
        if !l.notes.is_empty() {
            "padding unknown".to_string()
        } else if l.incomplete {
            "padding unknown: a member's type has no definition here".to_string()
        } else {
            format!("{} wasted", num(l.waste))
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
        num(d.changed_count),
        num(d.added_count),
        num(d.removed_count)
    );
    if !d.changed.is_empty() {
        let _ = writeln!(
            out,
            "\nChanged (size, and wasted bytes), largest change first:"
        );
        for c in &d.changed {
            let _ = writeln!(
                out,
                "  {:>11}  {} ({} -> {} bytes; wasted {} -> {})",
                match (c.old_size, c.new_size) {
                    (Some(old), Some(new)) => change(i128::from(new) - i128::from(old)),
                    _ => "?".into(),
                },
                c.name,
                known(c.old_size),
                known(c.new_size),
                num(c.old_waste),
                num(c.new_waste)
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
            let _ = writeln!(out, "  {:>11}  {}", known(l.size), l.name);
        }
        more(&mut out, list.len(), count);
    }
    out
}
