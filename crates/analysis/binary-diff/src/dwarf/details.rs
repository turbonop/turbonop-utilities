//! What differs, in words: each thing named, and what is said of it in
//! one image and not in the other.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use turbonop_debuginfo::TypeRef;
use turbonop_debuginfo::dwarf_backend::DwarfInfo;
use turbonop_dwarf::consts::*;

use super::entries::{Frame, Listener, Open, Reader};
use super::kinds::attribute_name;
use super::{Compared, Difference, Kind, Read, Record, lines};
use crate::{Options, Part};

/// How many of the things that differ in one entry are said.
const FACTS: usize = 4;

/// The name of a type, function, or variable: its linkage name as the
/// source has it, or its name in its scopes.
pub(super) fn name(info: &DwarfInfo<'_>, entry: TypeRef) -> String {
    const CHAIN: usize = 16;
    let mut at = entry;
    for _ in 0..CHAIN {
        let found = info.unit_holding(at).and_then(|(unit, offset)| {
            let (u, abbrevs) = info.open_unit(unit)?;
            let d = u.entry(abbrevs, offset)?;
            Some((u, d))
        });
        let Some((u, d)) = found else { break };
        let own = d.attr(DW_AT_NAME).and_then(|a| u.string(&a.value));
        if let (DW_TAG_FORMAL_PARAMETER | DW_TAG_LABEL, Some(n)) = (d.tag, own) {
            return String::from_utf8_lossy(n.bytes).into_owned();
        }
        if !matches!(
            d.tag,
            DW_TAG_SUBPROGRAM
                | DW_TAG_VARIABLE
                | DW_TAG_MEMBER
                | DW_TAG_FORMAL_PARAMETER
                | DW_TAG_LABEL
        ) {
            // (A type, as others refer to it: a pointer's is what it
            // points to, too.)
            return match d.attr(DW_AT_IMPORT) {
                Some(a) => info
                    .entry_referred_to(&u, a)
                    .filter(|e| *e != at)
                    .map_or_else(String::new, |e| info.qualified_name(e)),
                None if at == entry => info.type_name(entry),
                None => info.qualified_name(at),
            };
        }
        let linkage = d
            .attr(DW_AT_LINKAGE_NAME)
            .or_else(|| d.attr(DW_AT_MIPS_LINKAGE_NAME))
            .and_then(|a| u.string(&a.value));
        if let Some(n) = linkage {
            let n = String::from_utf8_lossy(n.bytes);
            return turbonop_demangle::Demangler::new()
                .demangle(&n, 0)
                .unwrap_or_else(|| n.into_owned());
        }
        let origin = d
            .attr(DW_AT_SPECIFICATION)
            .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))
            .and_then(|a| info.entry_referred_to(&u, a));
        match origin {
            Some(o) if o != at => at = o,
            _ => break,
        }
    }
    info.qualified_name(entry)
}

/// A unit's name: its source file, relative to the compilation's
/// directory.
pub(super) fn unit_name(open: &Open<'_, '_, '_, '_>) -> String {
    let attrs = open.attrs(0);
    let text =
        |name| String::from_utf8_lossy(open.text(&attrs, name).unwrap_or_default()).into_owned();
    lines::relative(&text(DW_AT_NAME), &text(DW_AT_COMP_DIR)).to_owned()
}

/// How many bytes of code the functions numbered `functions` have in the
/// image.
pub(super) fn code_size(open: &Open<'_, '_, '_, '_>, functions: impl Iterator<Item = u32>) -> u64 {
    functions
        .flat_map(|i| open.code(i).0)
        .fold(0, |n, r| n.saturating_add(r.1))
}

/// An attribute, its value's number, and its text.
type Fact = (u16, u64, String);

/// What an entry says, as text: each entry in it, by where it is and what
/// it is called, and what each of its attributes says.
#[derive(Default)]
struct Facts {
    all: Vec<(String, Vec<Fact>)>,
    path: Vec<usize>,
    names: Vec<String>,
}

impl Listener for Facts {
    fn enter(&mut self, _: u16, label: &dyn Fn() -> String) {
        // (The entry itself needs no name.)
        if !self.path.is_empty() {
            self.names.push(label());
        }
        self.path.push(self.all.len());
        self.all.push((self.names.join(" > "), Vec::new()));
    }

    fn leave(&mut self) {
        self.path.pop();
        self.names.pop();
    }

    fn says(&mut self, name: u16, value: u64, show: &dyn Fn() -> String) {
        if let Some(f) = self.path.last().and_then(|&i| self.all.get_mut(i)) {
            f.1.push((name, value, show()));
        }
    }

    fn position(&mut self, _: u64) {}
}

/// What `x` says and `y` doesn't, and the other way.
fn told_apart(x: &Facts, y: &Facts) -> Vec<String> {
    // (Entries of one name, by which of them.)
    type Said<'f> = &'f [Fact];
    type Which<'f> = (&'f str, usize);
    fn by_name(f: &Facts) -> (Vec<Which<'_>>, BTreeMap<Which<'_>, Said<'_>>) {
        let mut count: BTreeMap<&str, usize> = BTreeMap::new();
        let mut order = Vec::new();
        let mut map = BTreeMap::new();
        for (name, said) in &f.all {
            let n = count.entry(name).or_default();
            order.push((name.as_str(), *n));
            map.insert((name.as_str(), *n), said.as_slice());
            *n += 1;
        }
        (order, map)
    }
    let ((order, mx), (others, my)) = (by_name(x), by_name(y));
    let mut out = Vec::new();
    for key in order {
        let Some(sy) = my.get(&key) else {
            out.push(format!("{} only in a", key.0));
            continue;
        };
        let sx = mx.get(&key).copied().unwrap_or_default();
        let value =
            |s: Said<'_>, name: u16| s.iter().find(|a| a.0 == name).map(|a| (a.1, a.2.clone()));
        let mut names: Vec<u16> = sx.iter().map(|a| a.0).collect();
        names.extend(sy.iter().map(|a| a.0).filter(|n| value(sx, *n).is_none()));
        for name in names {
            let (p, q) = (value(sx, name), value(sy, name));
            if p.as_ref().map(|v| v.0) != q.as_ref().map(|v| v.0) {
                let text = |v: Option<(u64, String)>| v.map_or_else(|| "none".into(), |v| v.1);
                let (p, mut q) = (text(p), text(q));
                // (A type of the same name, that is another.)
                if p == q {
                    q = "another of that name".into();
                }
                let what = if key.0.is_empty() {
                    String::new()
                } else {
                    format!("{}: ", key.0)
                };
                out.push(format!("{what}{} {} | {}", attribute_name(name), p, q));
            }
        }
    }
    for key in others {
        if !mx.contains_key(&key) {
            out.push(format!("{} only in b", key.0));
        }
    }
    if out.is_empty() {
        out.push("in the order of what is in it".into());
    }
    out
}

/// The entry `r` is of, in its unit, opened.
fn number(open: &Open<'_, '_, '_, '_>, r: &Record) -> Option<u32> {
    open.at(open.reader.info.unit_holding(r.at)?.1)
}

/// The rows of `r`'s lines: how far into its code each is, its file and
/// line.
fn rows(open: &Open<'_, '_, '_, '_>, r: &Record) -> Vec<(u64, String, u64)> {
    let Some(lines) = open.lines() else {
        return Vec::new();
    };
    let frame = match r.kind {
        Kind::Rest => vec![r.first],
        _ => number(open, r).map_or_else(Vec::new, |i| open.code(i).1),
    };
    let mut paths: BTreeMap<u64, String> = BTreeMap::new();
    let frame: Frame<'_> = &frame;
    lines
        .rows(open)
        .list(frame)
        .into_iter()
        .map(|(at, file, line, _)| {
            let path = paths.entry(file).or_insert_with(|| lines.path(file));
            (at, path.clone(), line)
        })
        .collect()
}

/// An image being told of.
struct Teller<'r, 's, 'p, 'd> {
    reader: &'r Reader<'s, 'p, 'd>,
}

impl<'r, 's, 'p, 'd> Teller<'r, 's, 'p, 'd> {
    fn of(read: &'r Read<'s, 'p, 'd>) -> Self {
        Teller {
            reader: &read.reader,
        }
    }

    fn open(&self, r: &Record) -> Option<Open<'r, 's, 'p, 'd>> {
        Open::new(self.reader, self.reader.info.unit_holding(r.at)?.0)
    }

    /// What `r`'s thing is called.
    fn name(&self, r: &Record) -> String {
        let unit = || self.open(r).map(|o| unit_name(&o)).unwrap_or_default();
        match r.kind {
            Kind::Unit => unit(),
            Kind::Rest => format!("code of no function in {}", unit()),
            Kind::Inline => format!("{} (inlined)", name(self.reader.info, r.at)),
            Kind::Other => {
                let label = self.open(r).and_then(|o| {
                    let mut f = Facts::default();
                    // (Its label is what an entry in another is called.)
                    f.path.push(0);
                    let i = number(&o, r)?;
                    o.tell(i, &[], &mut f);
                    f.all.first().map(|a| a.0.clone())
                });
                label.unwrap_or_default()
            }
            // (A string literal's, say.)
            Kind::Variable if self.is_unnamed(r) => {
                let facts = self.facts(r);
                let said = facts.all.first().map_or(&[][..], |f| &f.1);
                let said: Vec<&str> = said.iter().map(|s| s.2.as_str()).collect();
                format!("unnamed variable ({})", said.join(", "))
            }
            _ => name(self.reader.info, r.at),
        }
    }

    fn is_unnamed(&self, r: &Record) -> bool {
        const NAMES: [u16; 5] = [
            DW_AT_NAME,
            DW_AT_LINKAGE_NAME,
            DW_AT_MIPS_LINKAGE_NAME,
            DW_AT_SPECIFICATION,
            DW_AT_ABSTRACT_ORIGIN,
        ];
        self.open(r)
            .and_then(|o| Some(o.attrs(number(&o, r)?)))
            .is_some_and(|a| !a.iter().any(|a| NAMES.contains(&a.name)))
    }

    fn facts(&self, r: &Record) -> Facts {
        let mut f = Facts::default();
        if let Some(open) = self.open(r)
            && let Some(i) = number(&open, r)
        {
            let frame = if open.tag(i) == DW_TAG_SUBPROGRAM {
                open.code(i).1
            } else {
                Vec::new()
            };
            open.tell(i, &frame, &mut f);
            if r.kind == Kind::Unit {
                f.all.push((
                    "code".into(),
                    vec![(DW_AT_HIGH_PC, r.first.1, format!("{:#x}", r.first.1))],
                ));
            }
        }
        f
    }
}

/// How `r`'s lines differ from `s`'s.
fn lines_apart(
    a: &Teller<'_, '_, '_, '_>,
    r: &Record,
    b: &Teller<'_, '_, '_, '_>,
    s: &Record,
) -> String {
    let read =
        |t: &Teller<'_, '_, '_, '_>, r: &Record| t.open(r).map(|o| rows(&o, r)).unwrap_or_default();
    let (x, y) = (read(a, r), read(b, s));
    let counts = if x.len() == y.len() {
        format!("{} rows", x.len())
    } else {
        format!("{} | {} rows", x.len(), y.len())
    };
    // (Told as they were compared: by how far each line is from the
    // file's first.)
    let base = |rows: &[(u64, String, u64)], file: &str| {
        rows.iter().find(|r| r.1 == file).map_or(0, |r| r.2)
    };
    let alike = |p: &(u64, String, u64), q: &(u64, String, u64)| {
        (p.0, &p.1) == (q.0, &q.1)
            && p.2.wrapping_sub(base(&x, &p.1)) == q.2.wrapping_sub(base(&y, &q.1))
    };
    let n = x.iter().zip(&y).position(|(p, q)| !alike(p, q));
    let shown = |r: Option<&(u64, String, u64)>| {
        r.map_or_else(
            || "none".to_owned(),
            |(at, file, line)| format!("+{at:#x} {file}:{line}"),
        )
    };
    match n.or_else(|| (x.len() != y.len()).then_some(x.len().min(y.len()))) {
        Some(n) => format!("{counts}; first {} | {}", shown(x.get(n)), shown(y.get(n))),
        None => format!("{counts}; in columns, or what else is said of a row"),
    }
}

/// Says how `d` differs, after its name.
fn said(a: &Teller<'_, '_, '_, '_>, b: &Teller<'_, '_, '_, '_>, d: &Difference) -> String {
    let (x, y, what) = match d {
        Difference::OnlyInA(r) => return only(r, "a"),
        Difference::OnlyInB(r) => return only(r, "b"),
        Difference::Changed(x, y) => (x, y, ""),
        Difference::AlsoInA(x, y) => (x, y, "one more description in a: "),
        Difference::AlsoInB(x, y) => (x, y, "one more description in b: "),
    };
    if matches!(x.kind, Kind::Lines | Kind::Rest) {
        return format!("{what}{}", lines_apart(a, x, b, y));
    }
    let mut facts = told_apart(&a.facts(x), &b.facts(y));
    let more = facts.len().saturating_sub(FACTS);
    facts.truncate(FACTS);
    if more > 0 {
        facts.push(format!("and {more} more"));
    }
    format!("{what}{}", facts.join("; "))
}

fn only(r: &Record, side: &str) -> String {
    let declared = if r.declared { "declared " } else { "" };
    format!("{declared}only in {side}")
}

/// Puts how `c` compares in `p`.
pub(super) fn report(
    a: &Read<'_, '_, '_>,
    b: &Read<'_, '_, '_>,
    c: &Compared,
    key: &str,
    p: &mut Part,
    o: &Options,
) {
    let (ta, tb) = (Teller::of(a), Teller::of(b));
    p.note(format!(
        "{} in a, {} in b: {} the same, {} differ{}",
        c.in_a,
        c.in_b,
        c.same,
        c.differ.len(),
        if c.moved.is_empty() {
            String::new()
        } else {
            let what = match key {
                "modules" => "compiled in another directory",
                "lines" => "at other lines, all moved alike",
                _ => "elsewhere in the source",
            };
            format!(", {} {what}", c.moved.len())
        }
    ));
    let mut named: Vec<(String, &Difference)> = turbonop_par::map_balanced(&c.differ, 64, |d| {
        let (in_b, r) = d.named();
        if in_b { tb.name(&r) } else { ta.name(&r) }
    })
    .into_iter()
    .zip(&c.differ)
    .collect();
    named.sort_by(|x, y| {
        let at = |d: &Difference| {
            let (in_b, r) = d.named();
            (r.kind, in_b, r.at.0)
        };
        (x.0.as_str(), at(x.1)).cmp(&(y.0.as_str(), at(y.1)))
    });
    let shown = &named[..named.len().min(o.rows)];
    let lines = turbonop_par::map_balanced(shown, 1, |(name, d)| {
        format!("{name}: {}", said(&ta, &tb, d))
    });
    for l in lines {
        p.add(l);
    }
    for _ in shown.len()..named.len() {
        p.add_with(String::new);
    }
    if key == "lines" {
        moved_lines(&ta, c, p);
    }
    unread(a, "a", key, p);
    unread(b, "b", key, p);
    let unnamed = |r: &Read<'_, '_, '_>| r.reader.unnamed.load(Ordering::Relaxed);
    if key == "symbols" && (unnamed(a) > 0 || unnamed(b) > 0) {
        p.note(format!(
            "addresses of what only one image names, or neither, not compared: {} | {}",
            unnamed(a),
            unnamed(b)
        ));
    }
}

/// Functions whose lines are the same but for how far down they are: by
/// file, and how far.
fn moved_lines(a: &Teller<'_, '_, '_, '_>, c: &Compared, p: &mut Part) {
    let mut groups: BTreeMap<(u64, i64), (usize, Record)> = BTreeMap::new();
    for (x, y) in &c.moved {
        if x.kind != Kind::Lines {
            continue;
        }
        let by = y.first.1.wrapping_sub(x.first.1).cast_signed();
        groups.entry((x.first.0, by)).or_insert((0, *x)).0 += 1;
    }
    let mut said: Vec<(String, i64, usize)> = groups
        .into_iter()
        .map(|((_, by), (n, r))| {
            let file = a
                .open(&r)
                .and_then(|o| rows(&o, &r).into_iter().next())
                .map(|r| r.1)
                .unwrap_or_default();
            (file, by, n)
        })
        .collect();
    said.sort();
    for (file, by, n) in said {
        p.add(match by {
            0 => format!("{file}: {n} functions, in what is inlined into them"),
            _ => format!("{file}: {n} functions, by {by:+} lines"),
        });
    }
}

/// That `n` units of the image `side` aren't here.
pub(super) fn missing(n: usize, side: &str) -> String {
    format!("{n} units of {side} whose entries are in .dwo files that weren't found")
}

/// Says what of `r`, the image `side`, wasn't compared, or not wholly.
fn unread(r: &Read<'_, '_, '_>, side: &str, key: &str, p: &mut Part) {
    if r.missing > 0 {
        p.note(format!("not compared: {}", missing(r.missing, side)));
    }
    if r.reader.was_cut() {
        p.note(format!(
            "not wholly compared: {side}'s DWARF is damaged, or too tangled to be read whole"
        ));
    }
    if key != "symbols" {
        return;
    }
    if r.discarded > 0 {
        p.note(format!(
            "{} functions the linker discarded, described in {side}, aren't compared",
            r.discarded
        ));
    }
    let macros = |n: &str| n.contains("debug_macro") || n.contains("debug_macinfo");
    if r.reader.side.sections.iter().any(|s| macros(&s.name)) {
        p.note(format!("{side}'s macros aren't compared"));
    }
}
