//! Images of any format compared by what every format has: ELF's,
//! Mach-O's, and WebAssembly's (PE's own comparison, [`crate::image`],
//! says more, of its many tables).
//!
//! Functions and data are paired by name, and are the same if they do the
//! same thing: their instructions and bytes with what they refer to
//! named, so that code that only moved is no difference (see
//! `turbonop_references::fingerprint`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use turbonop_image::{AnyImage, ExportTarget, ImageView, SectionFlags};
use turbonop_program::{Opened, Program};
use turbonop_references::fingerprint::{self, FunctionDiff, Mode};
use turbonop_references::xref::Xref;

use crate::{Options, Part, Report, differing_ranges};

/// The parts of this comparison (`-only`).
const PARTS: &[&str] = &[
    "bytes",
    "headers",
    "sections",
    "libraries",
    "imports",
    "exports",
    "initializers",
    "functions",
    "data",
];

/// One of the two images.
struct Side<'p, 'd> {
    program: &'p Program<'d>,
    data: &'p [u8],
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

impl<'p, 'd> Side<'p, 'd> {
    fn image(&self) -> &'p AnyImage<'d> {
        &self.program.image
    }

    fn graph(&self) -> Result<&'p Xref, String> {
        self.program
            .references()
            .map(|x| &**x)
            .map_err(|e| e.to_string())
    }

    /// What holds the byte of the file at `at`: its section, and the
    /// function or datum there.
    fn holder(&self, at: u64) -> String {
        let image = self.image();
        let Some(s) = image
            .sections()
            .iter()
            .filter(|s| at >= s.file_offset && at - s.file_offset < s.file_size)
            // (A WebAssembly data segment is in its data section.)
            .min_by_key(|s| s.file_size)
        else {
            return "between sections (headers, tables, padding)".into();
        };
        let name = section_name(s);
        let into = at - s.file_offset;
        if s.vm_size == 0 {
            return format!("{name}+{into:#x}");
        }
        let address = s.address.saturating_add(into);
        let named = self.graph().ok().and_then(|x| {
            let n = x.graph.node_at(address)?;
            let start = x.graph.nodes()[n as usize].start;
            let off = address - start;
            let name = &x.names[n as usize];
            Some(if off == 0 {
                name.clone()
            } else {
                format!("{name}+{off:#x}")
            })
        });
        match named {
            Some(n) => format!("{name} {n}"),
            None => format!("{name}+{into:#x}"),
        }
    }
}

fn section_name(s: &turbonop_image::Section<'_>) -> String {
    if s.segment.is_empty() {
        text(s.name)
    } else {
        format!("{},{}", text(s.segment), text(s.name))
    }
}

fn flags(f: SectionFlags) -> String {
    [
        (SectionFlags::READ, 'r'),
        (SectionFlags::WRITE, 'w'),
        (SectionFlags::EXECUTE, 'x'),
    ]
    .iter()
    .map(|&(bit, c)| if f.contains(bit) { c } else { '-' })
    .collect()
}

/// Compares the images `a` and `b`, neither of them a PE image.
pub(crate) fn compare(
    a: &[u8],
    b: &[u8],
    o: &Options,
    slice: turbonop_macho::SliceChoice,
) -> Result<Report, String> {
    o.check_parts(PARTS)?;
    if o.map.iter().any(Option::is_some) {
        return Err(
            "-map and -map2 are for PE images: other formats have their own symbols".into(),
        );
    }
    let open = |path: &Path, debug: Option<&Path>| {
        Opened::open_with(path, debug, slice).map_err(|e| e.to_string())
    };
    let (oa, ob) = (
        open(&o.a, o.debug[0].as_deref())?,
        open(&o.b, o.debug[1].as_deref())?,
    );
    let (pa, pb) = (
        oa.program().map_err(|e| e.to_string())?,
        ob.program().map_err(|e| e.to_string())?,
    );
    let (fa, fb) = (pa.image.format(), pb.image.format());
    if fa != fb {
        return Err(format!(
            "one is {} and the other {}: compare images of one format",
            fa.name(),
            fb.name()
        ));
    }
    let (sa, sb) = (
        Side {
            program: &pa,
            data: a,
        },
        Side {
            program: &pb,
            data: b,
        },
    );
    let mut parts = Vec::new();
    if o.wants("bytes") {
        parts.push(bytes(&sa, &sb, o));
    }
    if a == b {
        return Ok(Report {
            kind: "image",
            parts,
        });
    }
    if o.wants("headers") {
        parts.push(headers(&sa, &sb, o));
    }
    if o.wants("sections") {
        parts.push(sections(&sa, &sb, o));
    }
    if o.wants("libraries") {
        parts.push(libraries(&sa, &sb, o));
    }
    if o.wants("imports") {
        parts.push(imports(&sa, &sb, o));
    }
    if o.wants("exports") {
        parts.push(exports(&sa, &sb, o));
    }
    if o.wants("initializers") {
        parts.push(initializers(&sa, &sb, o)?);
    }
    if o.wants("functions") || o.wants("data") {
        let (xa, xb) = (sa.graph()?, sb.graph()?);
        let prints = |p: &Program<'_>| p.fingerprints(Mode::Same).map_err(|e| e.to_string());
        let (ga, gb) = (prints(&pa)?, prints(&pb)?);
        for (key, title, code) in [("functions", "Functions", true), ("data", "Data", false)] {
            if o.wants(key) {
                let d = fingerprint::compare_nodes(xa, &ga, xb, &gb, code);
                parts.push(named(key, title, &d, xa, xb, o));
            }
        }
    }
    Ok(Report {
        kind: "image",
        parts,
    })
}

fn bytes(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("bytes", "Bytes", o.rows);
    let (x, y) = (a.data, b.data);
    if x == y {
        return p;
    }
    if x.len() != y.len() {
        p.add(format!("sizes: {} | {} bytes", x.len(), y.len()));
    }
    let (ranges, differing) = differing_ranges(x, y);
    p.note(format!(
        "{differing} bytes differ in {} ranges (of {} compared)",
        ranges.len(),
        x.len().min(y.len())
    ));
    for (start, end) in ranges {
        p.add_with(|| {
            let (ha, hb) = (a.holder(start as u64), b.holder(start as u64));
            let what = if ha == hb { ha } else { format!("{ha} | {hb}") };
            format!("{start:#x}..{end:#x} ({} bytes) {what}", end - start)
        });
    }
    p
}

fn headers(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("headers", "Headers", o.rows);
    let (x, y) = (a.image(), b.image());
    p.field("architecture", x.arch(), y.arch());
    let shown = |v: Option<u64>| v.map_or("none".to_string(), |v| format!("{v:#x}"));
    // (An entry point that only moved is the same function.)
    let place = |s: &Side<'_, '_>| match s.image().entry() {
        Some(e) => s
            .graph()
            .ok()
            .and_then(|g| Some(g.names[g.graph.node_starting_at(e)? as usize].clone()))
            .unwrap_or_else(|| shown(Some(e))),
        None => "none".into(),
    };
    let (ea, eb) = (place(a), place(b));
    if ea != eb {
        p.add(format!("entry point: {ea} | {eb}"));
    } else if x.entry() != y.entry() {
        p.note(format!(
            "entry point: {} | {} ({ea}, moved)",
            shown(x.entry()),
            shown(y.entry())
        ));
    }
    let extent = |i: &AnyImage<'_>| i.extent().map_or(0, |(s, e)| e.saturating_sub(s));
    p.field("size in memory", extent(x), extent(y));
    p.field(
        "segments the loader maps",
        x.segments().len(),
        y.segments().len(),
    );
    let ids = |i: &AnyImage<'_>| format!("{:?}", i.code_id());
    if ids(x) != ids(y) {
        // (What identifies a build differs because the builds do.)
        p.note("build ID: different");
    }
    p
}

fn sections(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("sections", "Sections", o.rows);
    // By name, and among those of one name, by order.
    fn list<'d>(s: &Side<'_, 'd>) -> Vec<((String, usize), turbonop_image::Section<'d>)> {
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        let mut out = Vec::new();
        for sec in s.image().sections() {
            let name = section_name(sec);
            let n = seen.entry(name.clone()).or_default();
            *n += 1;
            out.push(((name, *n), *sec));
        }
        out
    }
    let (la, lb) = (list(a), list(b));
    let in_b: BTreeMap<_, _> = lb.iter().map(|(k, s)| (k, s)).collect();
    let in_a: BTreeSet<_> = la.iter().map(|(k, _)| k).collect();
    let size = |s: &turbonop_image::Section<'_>| s.vm_size.max(s.file_size);
    for (k, x) in &la {
        let Some(y) = in_b.get(k) else {
            p.add(format!("{}: only in a ({} bytes)", k.0, size(x)));
            continue;
        };
        let mut what = Vec::new();
        if size(x) != size(y) {
            what.push(format!("size {} | {}", size(x), size(y)));
        }
        if x.file_size != y.file_size && (size(x), size(y)) != (x.file_size, y.file_size) {
            what.push(format!("in the file {} | {}", x.file_size, y.file_size));
        }
        if x.flags != y.flags {
            what.push(format!("flags {} | {}", flags(x.flags), flags(y.flags)));
        }
        if !what.is_empty() {
            p.add(format!("{}: {}", k.0, what.join(", ")));
        }
    }
    for (k, y) in &lb {
        if !in_a.contains(k) {
            p.add(format!("{}: only in b ({} bytes)", k.0, size(y)));
        }
    }
    p
}

/// The differences between two sets of names, and how many each has.
fn sets(p: &mut Part, a: &BTreeSet<String>, b: &BTreeSet<String>) {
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

fn libraries(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("libraries", "Libraries", o.rows);
    let list = |s: &Side<'_, '_>| -> BTreeSet<String> {
        let all = s.image().libraries();
        all.iter()
            .map(|l| format!("{} ({:?})", text(l.name), l.kind))
            .collect()
    };
    sets(&mut p, &list(a), &list(b));
    p
}

fn imports(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("imports", "Imports", o.rows);
    let list = |s: &Side<'_, '_>| -> BTreeSet<String> {
        s.program
            .import_names()
            .into_iter()
            .map(|(_, name)| name)
            .collect()
    };
    sets(&mut p, &list(a), &list(b));
    p
}

fn exports(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("exports", "Exports", o.rows);
    let list = |s: &Side<'_, '_>| -> BTreeSet<String> {
        let prefix = s.image().symbol_prefix();
        let mut demangler = turbonop_demangle::Demangler::new();
        s.image()
            .exports()
            .iter()
            .map(|e| {
                let name = e.name.as_deref().map_or_else(
                    || format!("#{}", e.ordinal.unwrap_or(0)),
                    |n| {
                        demangler.source_name(
                            &text(n),
                            turbonop_demangle::msvc::flags::NO_PTR64,
                            prefix,
                        )
                    },
                );
                match &e.target {
                    ExportTarget::Forwarder(to) => format!("{name} (forwarded to {})", text(to)),
                    ExportTarget::Reexport { name: to, .. } => {
                        format!("{name} (re-exported: {})", text(to))
                    }
                    _ => name,
                }
            })
            .collect()
    };
    sets(&mut p, &list(a), &list(b));
    p
}

fn initializers(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Result<Part, String> {
    let mut p = Part::new("initializers", "Initializers", o.rows);
    let list = |s: &Side<'_, '_>| -> Result<Vec<String>, String> {
        let x = s.graph()?;
        let lists = s.image().initializers();
        Ok(lists
            .iter()
            .flat_map(|l| l.entries.iter().map(move |&(_, at)| (l, at)))
            .map(|(l, at)| {
                let name = x
                    .graph
                    .node_at(at)
                    .map_or_else(|| format!("{at:#x}"), |n| x.names[n as usize].clone());
                format!("{} {name}", l.name)
            })
            .collect())
    };
    let (x, y) = (list(a)?, list(b)?);
    let set = |v: &[String]| v.iter().cloned().collect::<BTreeSet<_>>();
    sets(&mut p, &set(&x), &set(&y));
    if p.differences == 0 && x != y {
        p.add("the same functions, in another order");
    }
    Ok(p)
}

fn named(
    key: &'static str,
    title: &str,
    d: &FunctionDiff,
    a: &Xref,
    b: &Xref,
    o: &Options,
) -> Part {
    let mut p = Part::new(key, title, o.rows);
    p.note(format!(
        "{} the same, {} changed, {} renamed, {} only in a, {} only in b",
        d.unchanged,
        d.changed.len(),
        d.renamed.len(),
        d.removed.len(),
        d.added.len()
    ));
    for &(x, y) in &d.changed {
        p.add_with(|| {
            let (sx, sy) = (a.size(x), b.size(y));
            let name = &b.names[y as usize];
            if sx == sy {
                format!("{name}: changed ({sx} bytes)")
            } else {
                format!("{name}: size {sx:#x} | {sy:#x}")
            }
        });
    }
    for &(x, y) in &d.renamed {
        p.add_with(|| format!("{} | {}: renamed", a.names[x as usize], b.names[y as usize]));
    }
    for &x in &d.removed {
        p.add_with(|| format!("{}: only in a ({} bytes)", a.names[x as usize], a.size(x)));
    }
    for &y in &d.added {
        p.add_with(|| format!("{}: only in b ({} bytes)", b.names[y as usize], b.size(y)));
    }
    p
}
