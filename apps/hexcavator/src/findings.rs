//! `hexcavator findings`: what wastes space in an image, with advice.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::path::Path;

use turbonop_explore::Session;
use turbonop_explore::findings::{
    self, Changed, Changes, Duplicates, Families, Findings, Packaging, Request, Response, Virtuals,
};
use turbonop_explore::types::Base;

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::{change, num};

pub(crate) const ABOUT: &str = "\
What wastes space in an image: duplicate data, template bloat, wasteful
virtual functions, with advice on each. (See also `hexcavator recommend`:
changes to the build, measured.) Of a JAR, an APK, a class file, or a DEX file:
identical files, classes defined more than once, debug information, files not
compressed, and native libraries for other processors, not stripped, or not
aligned for 16 KB pages.

With a base image after `--`: what changed from it, by item, largest change
first.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::ARCHIVE,
    options::BASE_DEBUG,
    options::flag(
        &["com"],
        "COM classes' wasteful virtuals too (left out otherwise: their virtual functions are \
         interfaces that other code calls)",
    ),
    options::LIMIT,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let limit = args.limit()?;
    let base = args.one_base()?;
    let request = Request {
        image: Path::new(args.one("image")?),
        debug: args.debug(),
        base: base.as_deref().map(|image| Base {
            image,
            debug: args.value("base-debug").map(Path::new),
        }),
        com: args.has("com"),
        limit,
    };
    let found = findings::compute(session, &request)?;
    match &found {
        Response::Findings(found) => crate::out::notes(&found.notes),
        Response::Changes(changes) => {
            crate::out::notes(&changes.notes);
        }
    }
    crate::out::answer(args, found, |found| match found {
        Response::Findings(found) => shown(found, &request),
        Response::Changes(changes) => compared(changes),
    })
}

fn shown(found: &Findings, request: &Request<'_>) -> String {
    let mut out = String::new();
    // (Asked for all, nothing is cut short: not names, either.)
    let whole = request.limit == usize::MAX;
    if let Some(found) = &found.packaging {
        packaging(&mut out, found);
        return out;
    }
    duplicates(&mut out, &found.duplicate_data, found.rust);
    out.push('\n');
    families(&mut out, found, whole);
    out.push('\n');
    virtuals(&mut out, &found.wasteful_virtuals, request.com, whole);
    out
}

/// Says that what a finding called `title` is of isn't recorded, if it isn't
/// `known`: whether there is nothing more to say.
fn unknown(out: &mut String, title: &str, known: bool, count: usize, missing: &str) -> bool {
    if known {
        return false;
    }
    let _ = if count == 0 {
        writeln!(out, "{title}: not known: nothing read names {missing}.")
    } else {
        writeln!(
            out,
            "({title}: at least these: nothing read names all of {missing}.)"
        )
    };
    count == 0
}

fn duplicates(out: &mut String, found: &Duplicates, rust: bool) {
    let missing = "the variables of one file alone";
    if unknown(out, "Duplicate data", found.known, found.count, missing) {
        return;
    }
    if found.count == 0 {
        let _ = writeln!(out, "Duplicate data: none.");
        return;
    }
    let _ = writeln!(
        out,
        "Duplicate data: {} variables defined in several compilands; {} file bytes wasted ({} in memory).",
        num(found.count),
        num(found.wasted_file),
        num(found.wasted_vm)
    );
    let _ = writeln!(
        out,
        "{}",
        if rust {
            "Each codegen unit that uses it has a copy: lto = true in the Cargo profile (or codegen-units = 1, for the copies of one crate) leaves one copy of what is the same."
        } else {
            "A file-scope `static` or non-`extern` `const` in a header gets a copy in every compiland that includes it; make it `inline constexpr` (C++17) or `extern` with one definition."
        }
    );
    let _ = writeln!(
        out,
        "{:>11} {:>11} {:>7}  Variable",
        "Wasted", "Size", "Copies"
    );
    for d in &found.items {
        let _ = writeln!(
            out,
            "{:>11} {:>11} {:>7}  {}",
            num(d.wasted_file.max(d.wasted_vm)),
            num(d.file.max(d.vm)),
            num(d.copy_count),
            d.name
        );
    }
    crate::out::more(out, found.items.len(), found.count);
}

fn families(out: &mut String, all: &Findings, whole: bool) {
    let (found, rust): (&Families, _) = (&all.template_families, all.rust);
    let (families, one, many, template) = if rust || all.dotnet {
        ("Generic families", "generic", "generics", "Generic")
    } else {
        ("Template families", "template", "templates", "Template")
    };
    if unknown(out, families, found.known, found.count, "its functions") {
        return;
    }
    if found.count == 0 {
        let _ = writeln!(out, "{families}: none.");
        return;
    }
    let _ = writeln!(
        out,
        "{families}: {} with several instantiations, {} bytes in all.",
        crate::out::counted(found.count, one, many),
        num(found.size)
    );
    let _ = writeln!(
        out,
        "{}",
        if rust {
            "Instances whose code is nearly identical (similarity near 100%) can share a non-generic inner function; many instances of a small generic often come from a type parameter that could be a `&dyn` or a slice. (`hexcavator generics` says which crates they are for.)"
        } else if all.dotnet {
            "Those over classes share one instance's code (over `System.__Canon`): each value type has its own. Instances whose code is nearly identical (similarity near 100%) can share a method that isn't generic."
        } else {
            "Instances whose code is nearly identical (similarity near 100%) can share a type-independent base or helper; many instances of a small template often come from a parameter that needn't be one."
        }
    );
    let _ = writeln!(
        out,
        "{:>11} {:>9} {:>7}  {template} (largest instance)",
        "Size", "Instances", "Similar"
    );
    for f in &found.items {
        let similar = f
            .similarity
            .map_or_else(|| "-".to_string(), |s| format!("{:.0}%", s * 100.0));
        let _ = writeln!(
            out,
            "{:>11} {:>9} {:>7}  {}  ({}: {})",
            num(f.file.max(f.vm)),
            num(f.instance_count),
            similar,
            f.family,
            ellipsize(&f.largest, if whole { usize::MAX } else { 120 }),
            num(f.largest_size)
        );
    }
    crate::out::more(out, found.items.len(), found.count);
}

fn virtuals(out: &mut String, found: &Virtuals, com: bool, whole: bool) {
    let missing = "its classes' virtual functions";
    if unknown(out, "Wasteful virtuals", found.known, found.count, missing) {
        return;
    }
    if found.count == 0 {
        let _ = writeln!(out, "Wasteful virtuals: none.");
    } else {
        let _ = writeln!(
            out,
            "Wasteful virtuals: {} with virtual functions that needn't be; {} bytes of vtable slots.",
            crate::out::counted(found.count, "class", "classes"),
            num(found.wasted)
        );
    }
    if found.com_count > 0 && !com {
        let _ = writeln!(
            out,
            "({} COM classes, {} bytes, are left out: their virtual functions are interfaces that other code calls. --com includes them.)",
            num(found.com_count),
            num(found.com_wasted)
        );
    }
    if found.count == 0 {
        return;
    }
    let _ = writeln!(
        out,
        "A virtual function no derived class overrides needn't be virtual; a pure one exactly one derived class implements could be that class's. Each costs a vtable slot in the class and in every class derived from it (and an indirect call)."
    );
    let _ = writeln!(out, "{:>11} {:>11}  Class: functions", "Wasted", "Per slot");
    for v in &found.items {
        let pure = v.pure_with_one_override.iter();
        let functions: Vec<String> = pure
            .map(|f| format!("{f} (pure, one override)"))
            .chain(
                v.never_overridden
                    .iter()
                    .map(|f| format!("{f} (never overridden)")),
            )
            .collect();
        let _ = writeln!(
            out,
            "{:>11} {:>11}  {}: {}",
            num(v.wasted),
            num(v.per_slot),
            v.class,
            ellipsize(&functions.join("; "), if whole { usize::MAX } else { 240 })
        );
    }
    crate::out::more(out, found.items.len(), found.count);
}

/// What a file of bytecode has instead of data, templates, and virtual
/// functions.
fn packaging(out: &mut String, found: &[Packaging]) {
    if found.is_empty() {
        out.push_str("Nothing in it is there twice, uncompressed, or for debugging.\n");
    }
    for (i, group) in found.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let about = if group.is_estimate { "about " } else { "" };
        let _ = write!(out, "{}: {}", group.title, num(group.count));
        let _ = match group.wasted_file {
            0 => writeln!(out, "."),
            n => writeln!(out, "; {about}{} bytes.", num(n)),
        };
        let _ = writeln!(out, "To do: {}.", group.advice);
        for item in &group.items {
            let about = if item.is_estimate { "~" } else { "" };
            let size = format!("{about}{}", num(item.wasted_file));
            let _ = writeln!(out, "{size:>12}  {}  ({})", item.name, item.detail);
            // (The first is its name, or all there is.)
            for path in &item.paths {
                if item.paths.len() > 1 && *path != item.name {
                    let _ = writeln!(out, "{:>12}    {path}", "");
                }
            }
        }
        crate::out::more(out, group.items.len(), group.count);
    }
}

fn compared(changes: &Changes) -> String {
    let mut out = String::new();
    let mut section = |title: &str, unit: &str, found: &Changed| {
        if !found.known && found.changed_count == 0 {
            let _ = writeln!(
                out,
                "{title}: not compared: what was read of the builds doesn't record them"
            );
            return;
        }
        let _ = writeln!(
            out,
            "{title}: {} -> {} ({}), {} changed",
            num(found.old),
            num(found.new),
            change(i128::from(found.new) - i128::from(found.old)),
            num(found.changed_count)
        );
        let count = |n: Option<usize>| n.map_or_else(|| "none".to_string(), num);
        for c in &found.changes {
            let _ = writeln!(
                out,
                "  {:>11}  {} ({} -> {} {unit})",
                change(c.delta()),
                c.name,
                count(c.old_count),
                count(c.new_count)
            );
        }
        crate::out::more(&mut out, found.changes.len(), found.changed_count);
    };
    if let Some(kinds) = &changes.packaging {
        for p in kinds {
            section(&format!("{} (bytes)", p.title), "files", &p.changed);
        }
        if kinds.is_empty() {
            out.push_str(
                "Neither build has anything there twice, uncompressed, or for debugging.\n",
            );
        }
        return out;
    }
    section(
        "Duplicate data (wasted file bytes)",
        "copies",
        &changes.duplicate_data,
    );
    section(
        "Template families (bytes)",
        "instances",
        &changes.template_families,
    );
    section(
        "Wasteful virtuals (wasted bytes)",
        "functions",
        &changes.wasteful_virtuals,
    );
    out
}

/// `s`, cut to about `max` characters (on a character boundary) with an
/// ellipsis if longer.
fn ellipsize(s: &str, max: usize) -> Cow<'_, str> {
    match s.char_indices().nth(max) {
        Some((i, _)) => Cow::Owned(format!("{}...", &s[..i])),
        None => Cow::Borrowed(s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use turbonop_explore::findings::Change;

    #[test]
    fn ellipses() {
        assert_eq!(ellipsize("short", 10), "short");
        assert_eq!(ellipsize("abcdefghij", 4), "abcd...");
        assert_eq!(ellipsize("ééééé", 2), "éé...");
    }

    #[test]
    fn a_comparison_says_what_it_leaves_out() {
        let nothing = || Changed {
            known: true,
            old: 0,
            new: 0,
            changed_count: 0,
            changes: Vec::new(),
        };
        let changes = |listed: usize| Changes {
            duplicate_data: Changed {
                new: 80,
                changed_count: 10,
                changes: (0..listed)
                    .map(|i| Change {
                        name: format!("table{i}"),
                        old: None,
                        new: Some(8),
                        old_count: None,
                        new_count: Some(2),
                    })
                    .collect(),
                ..nothing()
            },
            template_families: nothing(),
            wasteful_virtuals: nothing(),
            packaging: None,
            notes: Vec::new(),
        };
        let text = compared(&changes(3));
        assert!(text.contains("  (7 more; --limit 0 lists all)\n"), "{text}");
        assert!(text.contains("+8  table2 (none -> 2 copies)\n"), "{text}");
        let text = compared(&changes(10));
        assert!(!text.contains("more"), "{text}");
    }
}
