//! How the images are laid out: their bytes, headers, sections, and
//! segments, compared.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use turbonop_hash::{Map as HashMap, Set as HashSet};
use turbonop_image::{AnyImage, FileType, ImageView};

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

/// Which of `x` are which of `y`: those of one name, and where several have
/// it (an object's sections, one for each function), those that hold the
/// same thing, by its name; then, by their order, those that nothing tells
/// apart, or, in a linked image, all that are left. By `x`'s order.
pub(crate) fn paired(x: &[Row], y: &[Row], by_order: bool) -> Vec<(usize, usize)> {
    type Named<'r> = HashMap<&'r str, VecDeque<usize>>;
    fn by_name(rows: &[Row]) -> Named<'_> {
        let mut out = Named::default();
        for (i, r) in rows.iter().enumerate() {
            out.entry(&r.name).or_default().push_back(i);
        }
        out
    }
    let (ours, theirs) = (by_name(x), by_name(y));
    let mut pairs = Vec::with_capacity(x.len().min(y.len()));
    for (name, ours) in ours {
        let Some(theirs) = theirs.get(name) else {
            continue;
        };
        if let ([i], [j]) = (ours.as_slices().0, theirs.as_slices().0) {
            pairs.push((*i, *j));
            continue;
        }
        let mut holding: HashMap<&str, VecDeque<usize>> = HashMap::default();
        for &j in theirs {
            if let Some(held) = &y[j].holds {
                holding.entry(held).or_default().push_back(j);
            }
        }
        let mut left = Vec::new();
        let mut taken = HashSet::default();
        for i in ours {
            let same = x[i].holds.as_deref().and_then(|h| holding.get_mut(h));
            match same.and_then(VecDeque::pop_front) {
                Some(j) => {
                    taken.insert(j);
                    pairs.push((i, j));
                }
                None => left.push(i),
            }
        }
        let rest = |r: &Row| by_order || r.holds.is_none();
        let theirs = theirs.iter().copied().filter(|j| !taken.contains(j));
        let theirs = theirs.filter(|&j| rest(&y[j]));
        pairs.extend(left.into_iter().filter(|&i| rest(&x[i])).zip(theirs));
    }
    pairs.sort_unstable();
    pairs
}

/// The names of `x` and `y`, where their order differs: all of them, or, of
/// many, from the first that does.
pub(crate) fn order(x: &[Row], y: &[Row]) -> Option<String> {
    const MOST: usize = 64;
    let first = (0..x.len().max(y.len()))
        .find(|&i| x.get(i).map(|r| &r.name) != y.get(i).map(|r| &r.name))?;
    let from = if x.len().max(y.len()) > MOST {
        first
    } else {
        0
    };
    let list = |rows: &[Row]| {
        let rows = rows.get(from..).unwrap_or_default();
        let names: Vec<&str> = rows.iter().take(MOST).map(|r| r.name.as_str()).collect();
        let more = if rows.len() > MOST { " ..." } else { "" };
        format!("{}{more}", names.join(" "))
    };
    let at = match from {
        0 => String::new(),
        n => format!(", from number {} on", n + 1),
    };
    Some(format!("order{at}: {} | {}", list(x), list(y)))
}

/// Two tables compared: their order, and each entry with its namesake.
fn rows(p: &mut Part, a: &Side<'_, '_>, x: &[Row], y: &[Row]) -> Vec<(usize, usize)> {
    let is_object = a.image.kind() == FileType::Object;
    // (An object's sections' order says nothing.)
    if !is_object && let Some(order) = order(x, y) {
        p.add(order);
    }
    let pairs = paired(x, y, !is_object);
    let mut moved = 0usize;
    for &(i, j) in &pairs {
        let r = &x[i];
        let mut elsewhere = false;
        for (u, v) in r.values.iter().zip(&y[j].values) {
            if u.text == v.text || u.aside {
                continue;
            }
            if u.layout && !a.is_pe() {
                elsewhere = true;
            } else {
                p.add(format!("{} {}: {} | {}", r.told(), u.name, u.text, v.text));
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
    let (in_a, in_b): (BTreeSet<_>, BTreeSet<_>) = pairs.iter().copied().unzip();
    for (rows, paired, side) in [(x, in_a, "a"), (y, in_b, "b")] {
        for (_, r) in rows.iter().enumerate().filter(|(i, _)| !paired.contains(i)) {
            p.add(format!("{} is only in {side}", r.told()));
        }
    }
}

/// Says of each of `rows`, `s`'s sections, that another has the name of too,
/// what it begins with.
fn hold(s: &Side<'_, '_>, rows: &mut [Row]) {
    let mut count: HashMap<String, usize> = HashMap::default();
    for r in &*rows {
        *count.entry(r.name.clone()).or_default() += 1;
    }
    for (r, section) in rows.iter_mut().zip(&s.sections) {
        if section.mapped && count[&r.name] > 1 {
            let held = s.all.at(section.address).filter(|&(_, into)| into == 0);
            r.holds = held.map(|(named, _)| named.name.clone());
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
    let (mut x, mut y) = (tables.sections(a), tables.sections(b));
    hold(a, &mut x);
    hold(b, &mut y);
    if x.len() != y.len() {
        p.add(format!("count: {} | {}", x.len(), y.len()));
    }
    let (mut of_x, mut of_y): (Vec<usize>, Vec<usize>) =
        ((0..x.len()).collect(), (0..y.len()).collect());
    if a.image.kind() == FileType::Object {
        together(&mut p, (a, &x, &mut of_x), (b, &y, &mut of_y));
        x = of_x.iter().map(|&i| x[i].clone()).collect();
        y = of_y.iter().map(|&j| y[j].clone()).collect();
    }
    let pairs = rows(&mut p, a, &x, &y);
    // Each section's contents.
    let mut differ = 0;
    for &(i, j) in &pairs {
        let (Some(ca), Some(cb)) = (section_data(a, of_x[i]), section_data(b, of_y[j])) else {
            continue;
        };
        if ca != cb {
            differ += 1;
            if differ > o.rows {
                continue;
            }
            let same = ca.iter().zip(cb).filter(|(x, y)| x == y).count();
            p.note(format!(
                "{} contents differ ({} | {} bytes; {} of the first {} the same)",
                x[i].told(),
                ca.len(),
                cb.len(),
                same,
                ca.len().min(cb.len())
            ));
        }
    }
    if differ > o.rows {
        p.note(format!(
            "{} more sections' contents differ",
            differ - o.rows
        ));
    }
    lone(&mut p, &x, &y, &pairs);
    p
}

/// An object's or a library's sections of one name that nothing tells apart
/// (a function's debug information, say, one for each), compared together:
/// how many there are, and how many of each side are the other's, byte for
/// byte. They are taken out of the sections left to compare one by one.
fn together(
    p: &mut Part,
    (a, x, of_x): (&Side<'_, '_>, &[Row], &mut Vec<usize>),
    (b, y, of_y): (&Side<'_, '_>, &[Row], &mut Vec<usize>),
) {
    type Groups<'r> = BTreeMap<&'r str, Vec<usize>>;
    fn groups(rows: &[Row]) -> Groups<'_> {
        let mut out = Groups::new();
        for (i, r) in rows.iter().enumerate().filter(|(_, r)| r.holds.is_none()) {
            out.entry(&r.name).or_default().push(i);
        }
        out
    }
    let (gx, gy) = (groups(x), groups(y));
    let of = |groups: &Groups<'_>, name: &str| groups.get(name).cloned().unwrap_or_default();
    let names: BTreeSet<&str> = gx.keys().chain(gy.keys()).copied().collect();
    for name in names {
        let (ix, iy) = (of(&gx, name), of(&gy, name));
        if ix.len().max(iy.len()) < 2 {
            continue;
        }
        let mut count: HashMap<&[u8], usize> = HashMap::default();
        let (mut in_x, mut in_y) = (0, 0);
        for data in ix.iter().filter_map(|&i| section_data(a, i)) {
            *count.entry(data).or_default() += 1;
            in_x += data.len();
        }
        let mut same = 0;
        for data in iy.iter().filter_map(|&j| section_data(b, j)) {
            in_y += data.len();
            if let Some(left) = count.get_mut(data).filter(|n| **n > 0) {
                *left -= 1;
                same += 1;
            }
        }
        if same < ix.len().max(iy.len()) {
            p.add(format!(
                "{name}: {} | {} sections, {in_x} | {in_y} bytes; {same} are the same in both",
                ix.len(),
                iy.len()
            ));
        }
        of_x.retain(|i| ix.binary_search(i).is_err());
        of_y.retain(|j| iy.binary_search(j).is_err());
    }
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
    if x.len() != y.len() {
        p.add(format!("count: {} | {}", x.len(), y.len()));
    }
    let pairs = rows(&mut p, a, &x, &y);
    lone(&mut p, &x, &y, &pairs);
    p
}
