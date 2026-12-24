//! How the images are laid out: their bytes, headers, sections, and
//! segments, compared.

use std::collections::BTreeMap;

use turbonop_image::{AnyImage, ImageView};

use crate::side::Side;
use crate::tables::{self, Row, Value};
use crate::{Options, Part, differing_ranges};

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What holds each byte of an image's file.
struct Holders<'s, 'p, 'd> {
    side: &'s Side<'p, 'd>,
    /// Each header's and table's fields, by where they are in the file.
    fields: Vec<(std::ops::Range<u64>, String)>,
}

impl<'s, 'p, 'd> Holders<'s, 'p, 'd> {
    fn new(side: &'s Side<'p, 'd>) -> Self {
        let tables = tables::of(side.image);
        let mut fields = Vec::new();
        let mut add = |of: &str, values: &[Value]| {
            for v in values.iter().filter(|v| !v.at.is_empty()) {
                fields.push((v.at.clone(), format!("{of}: {}", v.name)));
            }
        };
        for r in tables.headers(side) {
            add(&r.name, &r.values);
        }
        for (what, rows) in [
            ("segment", tables.segments(side)),
            ("section header", tables.sections(side)),
        ] {
            for (i, r) in rows.iter().enumerate() {
                add(&format!("{what} {} ({})", i + 1, r.name), &r.values);
            }
        }
        fields.sort_by_key(|(at, _)| at.start);
        Self { side, fields }
    }

    /// What holds the byte at `offset`: a header's field, or a section's
    /// data (and what is there by name).
    fn at(&self, offset: u64) -> String {
        let i = self.fields.partition_point(|(at, _)| at.start <= offset);
        if let Some((at, what)) = i.checked_sub(1).and_then(|i| self.fields.get(i))
            && at.contains(&offset)
        {
            return what.clone();
        }
        let s = self.side;
        let tables = tables::of(s.image);
        let section = s
            .sections
            .iter()
            .filter(|x| offset >= x.file_offset && offset - x.file_offset < x.file_size)
            // (A WebAssembly data segment is in its data section.)
            .min_by_key(|x| x.file_size);
        let Some(section) = section else {
            return tables.elsewhere(s, offset);
        };
        let into = offset - section.file_offset;
        let name = &section.name;
        if !section.mapped {
            return format!("{name}+{into:#x}");
        }
        let address = section.address.saturating_add(into);
        if !s.is_pe() && s.names.at(address).is_none() {
            return format!("{name}+{into:#x}");
        }
        let within = tables.within(s, address);
        format!("{name} {}{within}", s.describe(address))
    }
}

/// The bytes: identical, or each differing range and what holds it.
pub(crate) fn bytes(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("bytes", "Bytes", o.rows);
    let (x, y) = (a.data, b.data);
    if x == y {
        return p;
    }
    if x.len() != y.len() {
        p.note(format!("sizes: {} | {} bytes", x.len(), y.len()));
    }
    let n = x.len().min(y.len());
    let (ranges, differing) = differing_ranges(x, y);
    p.note(format!(
        "{differing} bytes differ in {} ranges (of {n} compared)",
        ranges.len()
    ));
    let (ha, hb) = (Holders::new(a), Holders::new(b));
    for (start, end) in ranges {
        p.add_with(|| {
            let show = (end - start).min(16);
            let (wa, wb) = (ha.at(start as u64), hb.at(start as u64));
            let at = if wa == wb { wa } else { format!("{wa} | {wb}") };
            let more = if end - start > show { "..." } else { "" };
            format!(
                "{start:#x}..{end:#x} ({} {}) {at}: {}{more} | {}{more}",
                end - start,
                if end - start == 1 { "byte" } else { "bytes" },
                hex(&x[start..start + show]),
                hex(&y[start..start + show]),
            )
        });
    }
    if x.len() != y.len() {
        p.add(format!(
            "{} has {} more bytes at the end",
            if x.len() > y.len() { "a" } else { "b" },
            x.len().abs_diff(y.len())
        ));
    }
    p
}

pub(crate) fn headers(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("headers", "Headers", o.rows);
    let tables = tables::of(a.image);
    let (ha, hb) = (tables.headers(a), tables.headers(b));
    let (ca, cb) = (tables.class(a), tables.class(b));
    for x in &ha {
        // (Of different widths, one header's fields aren't the other's.)
        if let (Some((of, x_is)), Some((_, y_is))) = (ca, cb)
            && x_is != y_is
            && *of == x.name
        {
            p.add(format!("{of}: {x_is} | {y_is}"));
            return p;
        }
        let Some(y) = hb.iter().find(|y| y.name == x.name) else {
            if !x.values.iter().all(|v| v.aside) {
                p.add(format!("{}: only in a", x.name));
            }
            continue;
        };
        for (u, v) in x.values.iter().zip(&y.values) {
            if u.text == v.text || u.aside {
                continue;
            }
            // (Comparing for equivalence, how an image is laid out isn't
            // compared, and an entry point is what it is.)
            if o.equivalent && (u.layout || u.place.is_some() && u.place == v.place) {
                continue;
            }
            let extra = match (&u.place, &v.place) {
                (Some(x), Some(y)) if x == y => format!(" (both {x})"),
                (Some(x), Some(y)) => format!(" ({x} | {y})"),
                _ => String::new(),
            };
            let line = format!("{} {}: {} | {}{extra}", x.name, u.name, u.text, v.text);
            if u.layout && !a.is_pe() {
                p.note(line);
            } else {
                p.add(line);
            }
        }
    }
    for y in hb.iter().filter(|y| !ha.iter().any(|x| x.name == y.name)) {
        p.add(format!("{}: only in b", y.name));
    }
    tables.more_of_headers(a, b, o, &mut p);
    // (A PE image's header says these.)
    if !a.is_pe() {
        facts(&mut p, a, b);
    }
    p
}

/// What every image has, however its headers say it.
fn facts(p: &mut Part, a: &Side<'_, '_>, b: &Side<'_, '_>) {
    let (x, y) = (a.image, b.image);
    p.field("architecture", x.arch(), y.arch());
    let shown = |v: Option<u64>| v.map_or("none".to_string(), |v| format!("{v:#x}"));
    let place = |s: &Side<'_, '_>| match s.image.entry() {
        Some(e) => s.describe(e),
        None => "none".into(),
    };
    // (An entry point that only moved is the same function.)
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
    let id = |i: &AnyImage<'_>| {
        use turbonop_image::CodeId;
        match i.code_id() {
            Some(CodeId::BuildId(id)) => hex(id),
            Some(CodeId::Uuid(id)) => hex(&id),
            Some(CodeId::Pe { .. }) | None => "none".into(),
        }
    };
    let (ia, ib) = (id(x), id(y));
    if ia != ib {
        // (What identifies a build differs because the builds do.)
        p.note(format!("build ID: {ia} | {ib}"));
    }
}

/// `rows` by name, and among those of one name, by order: each's index.
fn by_name(rows: &[Row]) -> BTreeMap<(&str, usize), usize> {
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let mut out = BTreeMap::new();
    for (i, r) in rows.iter().enumerate() {
        let n = seen.entry(&r.name).or_default();
        out.insert((r.name.as_str(), *n), i);
        *n += 1;
    }
    out
}

/// Two tables compared: how many entries, their order, and each entry with
/// its namesake.
fn rows(p: &mut Part, a: &Side<'_, '_>, x: &[Row], y: &[Row]) -> Vec<(usize, usize)> {
    if x.len() != y.len() {
        p.add(format!("count: {} | {}", x.len(), y.len()));
    }
    let list = |r: &[Row]| {
        r.iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    };
    if list(x) != list(y) {
        p.add(format!("order: {} | {}", list(x), list(y)));
    }
    let (nx, ny) = (by_name(x), by_name(y));
    let index = |of: &BTreeMap<(&str, usize), usize>, n: usize| -> Option<(String, usize)> {
        of.iter()
            .find(|&(_, &i)| i == n)
            .map(|(&(name, k), _)| (name.to_owned(), k))
    };
    let mut pairs = Vec::new();
    let mut moved = 0usize;
    for (i, r) in x.iter().enumerate() {
        let Some(j) = index(&nx, i).and_then(|(n, k)| ny.get(&(n.as_str(), k)).copied()) else {
            continue;
        };
        pairs.push((i, j));
        let mut elsewhere = false;
        for (u, v) in r.values.iter().zip(&y[j].values) {
            if u.text == v.text || u.aside {
                continue;
            }
            if u.layout && !a.is_pe() {
                elsewhere = true;
            } else {
                p.add(format!("{} {}: {} | {}", r.name, u.name, u.text, v.text));
            }
        }
        moved += usize::from(elsewhere);
    }
    if moved > 0 {
        p.note(format!(
            "{moved} of the {} in both are elsewhere, in memory or in the file",
            pairs.len()
        ));
    }
    pairs
}

/// Those of `x` and `y` that aren't among `pairs`.
fn lone(p: &mut Part, x: &[Row], y: &[Row], pairs: &[(usize, usize)]) {
    let (in_a, in_b): (std::collections::BTreeSet<_>, std::collections::BTreeSet<_>) =
        pairs.iter().copied().unzip();
    for (rows, paired, side) in [(x, in_a, "a"), (y, in_b, "b")] {
        for (_, r) in rows.iter().enumerate().filter(|(i, _)| !paired.contains(i)) {
            p.add(format!("{} is only in {side}", r.name));
        }
    }
}

pub(crate) fn sections(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let title = if a.is_pe() {
        "Section table"
    } else {
        "Sections"
    };
    let mut p = Part::new("sections", title, o.rows);
    let tables = tables::of(a.image);
    let (x, y) = (tables.sections(a), tables.sections(b));
    let pairs = rows(&mut p, a, &x, &y);
    // Each section's contents.
    for &(i, j) in &pairs {
        let (Some(ca), Some(cb)) = (section_data(a, i), section_data(b, j)) else {
            continue;
        };
        if ca != cb {
            let same = ca.iter().zip(cb).filter(|(x, y)| x == y).count();
            p.note(format!(
                "{} contents differ ({} | {} bytes; {} of the first {} the same)",
                x[i].name,
                ca.len(),
                cb.len(),
                same,
                ca.len().min(cb.len())
            ));
        }
    }
    lone(&mut p, &x, &y, &pairs);
    p
}

/// What the file holds of section `i`.
fn section_data<'d>(s: &Side<'_, 'd>, i: usize) -> Option<&'d [u8]> {
    let x = s.sections.get(i)?;
    let range = || {
        let start = usize::try_from(x.file_offset).ok()?;
        let end = start.checked_add(usize::try_from(x.file_size).ok()?)?;
        s.data.get(start..end)
    };
    Some(range().unwrap_or(&[]))
}

pub(crate) fn segments(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("segments", "Segments", o.rows);
    let tables = tables::of(a.image);
    let (x, y) = (tables.segments(a), tables.segments(b));
    let pairs = rows(&mut p, a, &x, &y);
    lone(&mut p, &x, &y, &pairs);
    p
}
