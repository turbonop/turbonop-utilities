//! What ties the images to others, and to where they are loaded: the
//! libraries they need, what they import and export, and the relocations
//! the loader applies, compared.

use std::collections::{BTreeMap, BTreeSet};

use turbonop_demangle::Demangler;
use turbonop_image::{ExportTarget, ImageView, Imported};

use crate::side::Side;
use crate::tables::{self, Imports, Relocation};
use crate::{Options, Part};

pub(crate) fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The differences between two sets of names, and how many each has.
pub(crate) fn sets(p: &mut Part, a: &BTreeSet<String>, b: &BTreeSet<String>) {
    if !(a.is_empty() && b.is_empty()) {
        p.note(format!("{} in a, {} in b", a.len(), b.len()));
    }
    for n in a.difference(b) {
        p.add_with(|| format!("{n}: only in a"));
    }
    for n in b.difference(a) {
        p.add_with(|| format!("{n}: only in b"));
    }
}

/// The same of two lists, whose order counts.
pub(crate) fn lists(p: &mut Part, a: &[String], b: &[String]) {
    let set = |v: &[String]| v.iter().cloned().collect::<BTreeSet<_>>();
    sets(p, &set(a), &set(b));
    if p.differences == 0 && a != b {
        p.add("the same, in another order");
    }
}

pub(crate) fn libraries(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("libraries", "Libraries", o.rows);
    let list = |s: &Side<'_, '_>| -> Vec<String> {
        let all = s.image.libraries();
        all.iter()
            .map(|l| format!("{} ({:?})", text(l.name), l.kind))
            .collect()
    };
    lists(&mut p, &list(a), &list(b));
    p
}

/// What `s` imports, by its import slots, each library's together.
pub(crate) fn imports_by_slot(s: &Side<'_, '_>) -> Vec<Imports> {
    let prefix = s.image.symbol_prefix();
    let mut demangler = Demangler::new();
    let mut of: BTreeMap<(bool, Option<String>), BTreeSet<String>> = BTreeMap::new();
    // (An object's: every symbol it doesn't define.)
    if let Some(placement) = s.image.placement() {
        let undefined = placement.symbols.iter().filter(|s| !s.common);
        let names: BTreeSet<String> = undefined
            .map(|s| {
                let flags = turbonop_demangle::msvc::flags::NO_PTR64;
                demangler.source_name(&text(s.name), flags, prefix)
            })
            .collect();
        if !names.is_empty() {
            of.insert((false, None), names);
        }
    } else {
        for slot in s.image.import_slots() {
            let name = match slot.imported {
                Imported::Name(n) => demangler.source_name(
                    &text(n),
                    turbonop_demangle::msvc::flags::NO_PTR64,
                    prefix,
                ),
                Imported::Ordinal(n) => format!("#{n}"),
                _ => slot.qualified_name(),
            };
            of.entry((slot.delayed, slot.library.map(text)))
                .or_default()
                .insert(name);
        }
    }
    of.into_iter()
        .map(|((delayed, library), names)| Imports {
            library,
            delayed,
            names: names.into_iter().collect(),
            stamp: None,
            tables: None,
        })
        .collect()
}

pub(crate) fn imports(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("imports", "Imports", o.rows);
    let tables = tables::of(a.image);
    let (all_a, all_b) = (tables.imports(a), tables.imports(b));
    let count = |v: &[Imports]| v.iter().map(|i| i.names.len()).sum::<usize>();
    if !a.is_pe() && count(&all_a) + count(&all_b) > 0 {
        p.note(format!("{} in a, {} in b", count(&all_a), count(&all_b)));
    }
    for delay in [false, true] {
        let of = |v: &[Imports]| -> Vec<Imports> {
            v.iter().filter(|i| i.delayed == delay).cloned().collect()
        };
        imports_of(&mut p, a, &of(&all_a), &of(&all_b), delay, o);
    }
    p
}

/// The imports filled as the image loads, or those filled on first use.
fn imports_of(
    p: &mut Part,
    a: &Side<'_, '_>,
    da: &[Imports],
    db: &[Imports],
    delay: bool,
    o: &Options,
) {
    let what = if delay { "delay-load " } else { "" };
    let library = |i: &Imports| i.library.clone().unwrap_or_default();
    // (Whose name each is said with, if the format says.)
    let of = |i: &Imports| match &i.library {
        Some(l) => format!("{what}{l}: "),
        None => what.to_owned(),
    };
    let order = |d: &[Imports]| d.iter().map(library).collect::<Vec<_>>().join(", ");
    // (Comparing for equivalence, a note: the order is the link's
    // layout, and a DLL only one has is said below. The other formats'
    // order is the libraries'.)
    if a.is_pe() && order(da) != order(db) {
        let line = format!("{what}DLLs: {} | {}", order(da), order(db));
        if o.equivalent {
            p.note(line);
        } else {
            p.add(line);
        }
    }
    let namesake = |x: &Imports, among: &[Imports]| -> Option<Imports> {
        let name = library(x);
        among
            .iter()
            .find(|y| {
                if a.is_pe() {
                    library(y).eq_ignore_ascii_case(&name)
                } else {
                    library(y) == name
                }
            })
            .cloned()
    };
    for x in da {
        let Some(y) = namesake(x, db) else {
            match &x.library {
                Some(l) => p.add(format!("{what}{l} is only in a")),
                None => {
                    for f in &x.names {
                        p.add_with(|| format!("{what}{f}: only in a"));
                    }
                }
            }
            continue;
        };
        if x.names != y.names {
            let sa: BTreeSet<&String> = x.names.iter().collect();
            let sb: BTreeSet<&String> = y.names.iter().collect();
            let only = |f: &str, side: &str| match &x.library {
                Some(_) => format!("{}{f} only in {side}", of(x)),
                None => format!("{what}{f}: only in {side}"),
            };
            for f in sa.difference(&sb) {
                p.add_with(|| only(f, "a"));
            }
            for f in sb.difference(&sa) {
                p.add_with(|| only(f, "b"));
            }
            // (Comparing for equivalence, a note: each function's
            // address is by its name, wherever its slot.)
            if sa == sb {
                let line = format!("{}the same functions in another order", of(x));
                if o.equivalent {
                    p.note(line);
                } else {
                    p.add(line);
                }
            }
        }
        if let (Some(sx), Some(sy)) = (&x.stamp, &y.stamp)
            && sx != sy
        {
            p.add(format!("{}time stamp / forwarder chain {sx} | {sy}", of(x)));
        }
        if let (Some([nx, ax]), Some([ny, ay])) = (x.tables, y.tables)
            && (nx, ax) != (ny, ay)
        {
            p.note(format!(
                "{}name table at {nx:#x} | {ny:#x}, address table at {ax:#x} | {ay:#x}",
                of(x)
            ));
        }
    }
    for y in db {
        if namesake(y, da).is_none() {
            match &y.library {
                Some(l) => p.add(format!("{what}{l} is only in b")),
                None => {
                    for f in &y.names {
                        p.add_with(|| format!("{what}{f}: only in b"));
                    }
                }
            }
        }
    }
}

/// An export.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Exported {
    /// What it is found by: its ordinal, of a format with them; else its
    /// name.
    key: String,
    name: String,
    /// What it is, if that can be said by name.
    target: Option<String>,
}

fn exported(s: &Side<'_, '_>) -> Vec<Exported> {
    let prefix = s.image.symbol_prefix();
    let mut demangler = Demangler::new();
    let mut out: Vec<Exported> = s
        .image
        .exports()
        .iter()
        .map(|e| {
            let name = match e.name.as_deref() {
                None => "[NONAME]".into(),
                Some(n) if s.is_pe() => text(n),
                Some(n) => demangler.source_name(
                    &text(n),
                    turbonop_demangle::msvc::flags::NO_PTR64,
                    prefix,
                ),
            };
            let target = match &e.target {
                // (A PE export's by whatever says where it is; another
                // format's own name says what it is, so only by one both
                // images have.)
                &ExportTarget::Address(at) => {
                    (s.is_pe() || s.names.all_at(at).is_some()).then(|| s.describe(at))
                }
                ExportTarget::Forwarder(to) => Some(format!("-> {}", text(to))),
                ExportTarget::Reexport { name, .. } => Some(format!("re-exported: {}", text(name))),
                // (Its index: only where the module puts it.)
                ExportTarget::Index(_) => None,
            };
            Exported {
                key: match e.ordinal {
                    Some(n) => format!("#{n}"),
                    None => name.clone(),
                },
                name,
                target,
            }
        })
        .collect();
    if !s.is_pe() {
        out.sort_by(|x, y| x.key.cmp(&y.key));
        out.dedup();
    }
    out
}

pub(crate) fn exports(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("exports", "Exports", o.rows);
    let tables = tables::of(a.image);
    match (tables.export_table(a), tables.export_table(b)) {
        (Some(_), None) => {
            p.add("only a exports");
            return p;
        }
        (None, Some(_)) => {
            p.add("only b exports");
            return p;
        }
        (Some(x), Some(y)) => {
            // (The output's own name: not compared for equivalence.)
            if !o.equivalent {
                p.field("DLL name", &x.0, &y.0);
            }
            p.field("ordinal base", x.1, y.1);
        }
        (None, None) => {}
    }
    let (x, y) = (exported(a), exported(b));
    if x.len() != y.len() {
        let line = format!("{} | {}", x.len(), y.len());
        if a.is_pe() {
            p.add(format!("count: {line}"));
        } else {
            p.note(format!("{} in a, {} in b", x.len(), y.len()));
        }
    }
    let index = |v: &'_ [Exported]| -> BTreeMap<String, Exported> {
        let mut m = BTreeMap::new();
        for e in v {
            m.entry(e.key.clone()).or_insert_with(|| e.clone());
        }
        m
    };
    let (in_a, in_b) = (index(&x), index(&y));
    let only = |e: &Exported, side: &str| {
        if a.is_pe() {
            format!("{} {} only in {side}", e.key, e.name)
        } else {
            format!("{}: only in {side}", e.name)
        }
    };
    for e in &x {
        let Some(f) = in_b.get(&e.key) else {
            p.add(only(e, "a"));
            continue;
        };
        let target = |e: &Exported| e.target.clone().unwrap_or_else(|| "?".into());
        if a.is_pe() {
            if f != e {
                p.add(format!(
                    "{}: {} = {} | {} = {}",
                    e.key,
                    e.name,
                    target(e),
                    f.name,
                    target(f)
                ));
            }
        } else if let (Some(tx), Some(ty)) = (&e.target, &f.target)
            && tx != ty
        {
            p.add(format!("{}: {tx} | {ty}", e.name));
        }
    }
    for f in &y {
        if !in_a.contains_key(&f.key) {
            p.add(only(f, "b"));
        }
    }
    p
}

/// Objects' relocations, by what each is in and what it refers to: how many
/// of the one refer to the other, wherever in it they are. (Of what only
/// one of the two has, nothing: that it has it is another part's to say.)
fn references(
    p: &mut Part,
    (a, x): (&Side<'_, '_>, &turbonop_image::Placement<'_>),
    (b, y): (&Side<'_, '_>, &turbonop_image::Placement<'_>),
) {
    let counted = |s: &Side<'_, '_>, placement: &turbonop_image::Placement<'_>| {
        // (Without how far into what it is: that is its own difference.)
        let name = |at: u64| match s.all.at(at) {
            Some((n, _)) => n.name.clone(),
            None => s
                .section_at(at)
                .map_or_else(|| s.describe(at), |x| x.name.clone()),
        };
        let mut m: BTreeMap<(String, String), usize> = BTreeMap::new();
        for r in &placement.references {
            // (Not known from the relocation alone: its bytes tell.)
            let Some(to) = r.symbol.or(r.target) else {
                continue;
            };
            let to = name(to);
            *m.entry((name(r.address), to)).or_insert(0) += 1;
        }
        m
    };
    if x.references.len() != y.references.len() {
        p.note(format!(
            "{} relocations | {}",
            x.references.len(),
            y.references.len()
        ));
    }
    let (ma, mb) = (counted(a, x), counted(b, y));
    let either: std::collections::BTreeSet<_> = ma.keys().chain(mb.keys()).collect();
    let has = |s: &Side<'_, '_>| -> turbonop_hash::Set<String> {
        let names = s.all.list.iter().map(|n| n.name.clone());
        names
            .chain(s.sections.iter().map(|x| x.name.clone()))
            .collect()
    };
    let (in_a, in_b) = (has(a), has(b));
    for key in either {
        if !in_a.contains(&key.0) || !in_b.contains(&key.0) {
            continue;
        }
        let count = |m: &BTreeMap<_, usize>| m.get(key).copied().unwrap_or(0);
        let (n, m) = (count(&ma), count(&mb));
        if n != m {
            p.add_with(|| format!("{} refers to {}: {n} | {m}", key.0, key.1));
        }
    }
}

pub(crate) fn relocations(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let title = if a.is_pe() {
        "Base relocations"
    } else {
        "Relocations"
    };
    let mut p = Part::new("relocations", title, o.rows);
    if let (Some(x), Some(y)) = (a.image.placement(), b.image.placement()) {
        references(&mut p, (a, x), (b, y));
        return p;
    }
    let tables = tables::of(a.image);
    let (ra, rb) = (tables.relocations(a), tables.relocations(b));
    let (pa, pb) = (tables.relocation_pages(a), tables.relocation_pages(b));
    // (Comparing for equivalence, the pages only say where things are.)
    if ra.len() != rb.len() || pa != pb {
        let pages = |n: Option<usize>, more: &str| match n {
            Some(n) => format!(" in {n}{more}"),
            None => String::new(),
        };
        let line = format!(
            "{} relocations{} | {}{}",
            ra.len(),
            pages(pa, " pages"),
            rb.len(),
            pages(pb, "")
        );
        if o.equivalent && ra.len() == rb.len() {
            p.note(line);
        } else {
            p.add(line);
        }
    }
    if ra == rb {
        return p;
    }
    // By what they patch, so that a moved function's are the same.
    let by_name = |s: &Side<'_, '_>, r: &[Relocation]| -> BTreeMap<String, usize> {
        let mut m = BTreeMap::new();
        for (at, kind) in r {
            // (Where nothing has a name, by section.)
            let place = match s.section_at(*at) {
                Some(x) if s.names.list.is_empty() && !s.is_pe() => x.name.clone(),
                _ => s.describe(*at),
            };
            *m.entry(format!("{place} ({kind})")).or_insert(0) += 1;
        }
        m
    };
    let (ma, mb) = (by_name(a, &ra), by_name(b, &rb));
    if ma == mb {
        p.note("the same locations (by name), at other addresses");
        return p;
    }
    for (k, &n) in &ma {
        let m = mb.get(k).copied().unwrap_or(0);
        if n != m {
            p.add_with(|| format!("{k}: {n} | {m}"));
        }
    }
    for (k, &m) in &mb {
        if !ma.contains_key(k) {
            p.add_with(|| format!("{k}: 0 | {m}"));
        }
    }
    p
}
