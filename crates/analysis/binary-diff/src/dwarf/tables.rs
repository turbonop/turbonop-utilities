//! What an image's DWARF says beside its units' entries and lines: macros
//! (`.debug_macro`, `.debug_macinfo`), the source files its line tables
//! list and their MD5 sums, and the indexes, which name what the entries
//! are and where.
//!
//! Each says something of a name: a macro's is its definition, a file's
//! its sum, an index's what the entry it leads to is, and in which unit.
//! An address in an index is told by what is there, as it is elsewhere in
//! the comparison, and an offset by the entry at it.

use std::borrow::Cow;
use std::cmp::Ordering;

use turbonop_debuginfo::dwarf_backend::UnitNumber;
use turbonop_dwarf::accelerators::{apple_names, public_names};
use turbonop_dwarf::consts::*;
use turbonop_dwarf::macros::MacroEntry;
use turbonop_dwarf::names::name_indexes;
use turbonop_dwarf::{Sections, UnitSection, aranges, spelling};

use super::entries::{Reader, mix};
use super::kinds::{hex, listed, spelled, without_build_hash};
use super::lines::{Lines, relative};
use crate::{Options, Part};

/// The parts made here.
pub(super) const PARTS: [&str; 3] = ["macros", "sources", "indexes"];

pub(super) fn title(part: &str) -> &'static str {
    match part {
        "macros" => "Macros (DWARF)",
        "sources" => "Source files (DWARF)",
        _ => "Indexes (DWARF)",
    }
}

/// The indexes, as [`Said::table`] numbers them.
const INDEXES: [&str; 10] = [
    ".debug_aranges",
    ".debug_names",
    ".debug_pubnames",
    ".debug_pubtypes",
    ".debug_gnu_pubnames",
    ".debug_gnu_pubtypes",
    "__apple_names",
    "__apple_types",
    "__apple_namespac",
    "__apple_objc",
];

/// What is said of a macro that is undefined: no definition is this.
const UNDEFINED: &[u8] = b"\0";

/// How many units, or lists of macros, are read before what they say alike
/// is kept once.
const AT_ONCE: usize = 256;

/// Something said of a name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Said<'r> {
    /// Which index says it (0 for the rest).
    table: usize,
    name: Cow<'r, [u8]>,
    says: Cow<'r, [u8]>,
    /// Where the source has it, as a hash.
    position: u64,
}

/// What each of `count` things says, in order, each thing said once.
fn gathered<'r>(count: usize, says: impl Fn(usize) -> Vec<Said<'r>> + Sync) -> Vec<Said<'r>> {
    let mut all: Vec<Said<'r>> = Vec::new();
    for start in (0..count).step_by(AT_ONCE) {
        let some = turbonop_par::map_range(AT_ONCE.min(count - start), 1, |i| says(start + i));
        all.extend(some.into_iter().flatten());
        turbonop_par::sort_by(&mut all, Ord::cmp);
        all.dedup();
    }
    all
}

/// An offset a unit's own entry gives, by the first of `names` it has.
fn root_offset(reader: &Reader<'_, '_, '_>, unit: UnitNumber, names: &[u16]) -> Option<u64> {
    let (unit, abbrevs) = reader.info.open_unit(unit)?;
    let root = unit.entry(abbrevs, unit.dies)?;
    let found = names.iter().find_map(|&n| root.attr(n))?;
    unit.uint(&found.value)
}

/// A list of macros: where it is, and a unit that has it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct List {
    /// The file it is in, as units say which they are of.
    source: u32,
    macinfo: bool,
    offset: u64,
    /// The file that is open where it starts, as a hash: that of what
    /// imports it.
    file: u64,
    unit: UnitNumber,
}

/// What the macros of `list` say, and the lists it imports.
fn macros_of<'r>(reader: &'r Reader<'_, '_, '_>, list: List) -> (Vec<Said<'r>>, Vec<List>) {
    let (mut said, mut imports) = (Vec::new(), Vec::new());
    let Some((unit, _)) = reader.info.open_unit(list.unit) else {
        return (said, imports);
    };
    let Some(macros) = reader.info.macros_at(&unit, list.offset, list.macinfo) else {
        return (said, imports);
    };
    let files = Lines::files_of(reader, list.unit);
    let mut open: Vec<u64> = vec![list.file];
    for entry in macros {
        if !reader.take(1) {
            break;
        }
        let (line, name, says) = match entry {
            MacroEntry::Define { line, text } => {
                let end = text.iter().position(|b| matches!(b, b' ' | b'('));
                let (name, rest) = text.split_at(end.unwrap_or(text.len()));
                (line, name, rest.strip_prefix(b" ").unwrap_or(rest))
            }
            MacroEntry::Undefine { line, name } => (line, name, UNDEFINED),
            MacroEntry::StartFile { file, .. } => {
                open.push(files.as_ref().map_or(0, |f| f.file(file)));
                continue;
            }
            MacroEntry::EndFile => {
                open.pop();
                continue;
            }
            MacroEntry::Import(offset) => {
                imports.push(List {
                    offset,
                    file: open.last().copied().unwrap_or(0),
                    ..list
                });
                continue;
            }
            MacroEntry::Other => continue,
        };
        said.push(Said {
            table: 0,
            name: Cow::Borrowed(name),
            says: Cow::Borrowed(says),
            position: mix(&[open.last().copied().unwrap_or(0), line]),
        });
    }
    (said, imports)
}

/// Every macro defined or undefined; none if no unit has any recorded.
fn macros<'r>(reader: &'r Reader<'_, '_, '_>) -> Option<Vec<Said<'r>>> {
    let units = reader.info.units();
    let mut lists: Vec<List> = turbonop_par::map_range(units.len(), 64, |i| {
        let (unit, _) = reader.info.open_unit(i)?;
        let list = |offset, macinfo| List {
            source: unit.source,
            macinfo,
            offset,
            file: 0,
            unit: i,
        };
        root_offset(reader, i, &[DW_AT_MACROS, DW_AT_GNU_MACROS])
            .map(|offset| list(offset, false))
            .or_else(|| Some(list(root_offset(reader, i, &[DW_AT_MACRO_INFO])?, true)))
    })
    .into_iter()
    .flatten()
    .collect();
    if lists.is_empty() {
        return None;
    }
    let mut seen = turbonop_hash::Set::default();
    let mut all = Vec::new();
    // (Units share what they import, and it may import more.)
    while !lists.is_empty() {
        lists.sort_unstable();
        lists.retain(|l| seen.insert((l.source, l.macinfo, l.offset)));
        let imports = std::sync::Mutex::new(Vec::new());
        all.extend(gathered(lists.len(), |i| {
            let (said, more) = macros_of(reader, lists[i]);
            imports
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(more);
            said
        }));
        lists = imports
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    turbonop_par::sort_by(&mut all, Ord::cmp);
    all.dedup();
    Some(all)
}

/// Every source file the units' line tables list, and its MD5 sum where
/// the table has it; none if there are no line tables.
fn sources<'r>(reader: &'r Reader<'_, '_, '_>) -> Option<Vec<Said<'r>>> {
    let units = reader.info.units();
    let mut tables: Vec<(u32, u64, UnitNumber)> = turbonop_par::map_range(units.len(), 64, |i| {
        // (A type unit's table is its compile unit's, and a split unit's
        // its skeleton's, which say what its paths are relative to.)
        if units[i].compiland.is_none() || units[i].split {
            return None;
        }
        let source = reader.info.open_unit(i)?.0.source;
        Some((source, root_offset(reader, i, &[DW_AT_STMT_LIST])?, i))
    })
    .into_iter()
    .flatten()
    .collect();
    tables.sort_unstable();
    tables.dedup_by_key(|t| (t.0, t.1));
    if tables.is_empty() {
        return None;
    }
    Some(gathered(tables.len(), |i| {
        let Some(files) = Lines::files_of(reader, tables[i].2) else {
            return Vec::new();
        };
        files
            .all()
            .map(|(path, sum)| Said {
                table: 0,
                name: Cow::Owned(path.into_bytes()),
                says: Cow::Owned(sum.map_or_else(String::new, |s| hex(&s)).into_bytes()),
                position: 0,
            })
            .collect()
    }))
}

/// Where an index says an entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum At {
    /// So far into the unit.
    Unit(u64),
    /// At this offset of `.debug_info`.
    Section(u64),
}

/// A name in an index.
struct Indexed<'r> {
    unit: Option<UnitNumber>,
    at: At,
    table: usize,
    name: &'r [u8],
    /// The entry's tag, if the index says it.
    tag: Option<u16>,
    /// Whether it is static, if the index says so.
    is_static: Option<bool>,
}

/// Which indexes the file has.
fn present(s: &Sections<'_>) -> [bool; INDEXES.len()] {
    [
        s.aranges,
        s.names,
        s.pubnames,
        s.pubtypes,
        s.gnu_pubnames,
        s.gnu_pubtypes,
        s.apple_names,
        s.apple_types,
        s.apple_namespaces,
        s.apple_objc,
    ]
    .map(|section| !section.is_empty())
}

/// What the indexes `wanted` say.
fn indexes<'r>(
    reader: &'r Reader<'_, '_, '_>,
    s: &Sections<'r>,
    wanted: [bool; INDEXES.len()],
) -> Vec<Said<'r>> {
    let info = reader.info;
    // (An index leads to a skeleton, and into the split unit it names.)
    let mut split = turbonop_hash::Map::default();
    for u in info.units().iter().filter(|u| u.split) {
        if let Some(skeleton) = reader.skeleton(u.number) {
            split.insert(skeleton, u.number);
        }
    }
    let unit_at = |offset: u64| {
        let number = info.own_unit_at(offset)?;
        Some(split.get(&number).copied().unwrap_or(number))
    };
    let mut all: Vec<Indexed<'r>> = Vec::new();
    if wanted[1] {
        for index in name_indexes(s) {
            for name in index.names {
                all.extend(name.entries.iter().map(|e| Indexed {
                    unit: e.unit.and_then(unit_at),
                    at: At::Unit(match (e.die_offset, e.unit) {
                        (Some(entry), Some(unit)) => entry.saturating_sub(unit),
                        _ => 0,
                    }),
                    table: 1,
                    name: name.name,
                    tag: Some(e.tag),
                    is_static: None,
                }));
            }
        }
    }
    for (table, data) in [
        (2, s.pubnames),
        (3, s.pubtypes),
        (4, s.gnu_pubnames),
        (5, s.gnu_pubtypes),
    ] {
        if !wanted[table] {
            continue;
        }
        let names = public_names(data, s.endian, table >= 4);
        all.extend(names.into_iter().map(|n| Indexed {
            unit: unit_at(n.unit),
            at: At::Unit(n.entry),
            table,
            name: n.name,
            tag: None,
            is_static: n.flags.map(|f| f & 0x80 != 0),
        }));
    }
    for (table, data) in [
        (6, s.apple_names),
        (7, s.apple_types),
        (8, s.apple_namespaces),
        (9, s.apple_objc),
    ] {
        if !wanted[table] {
            continue;
        }
        let names = apple_names(data, s.str, s.endian);
        all.extend(names.into_iter().map(|(name, entry)| Indexed {
            unit: info.unit_holding(info.own_entry(entry)).map(|u| u.0),
            at: At::Section(entry),
            table,
            name,
            tag: None,
            is_static: None,
        }));
    }
    all.sort_unstable_by_key(|x| (x.unit, x.at));
    // (A unit's are read together, a few thousand at a time.)
    let groups: Vec<&[Indexed<'r>]> = all
        .chunk_by(|x, y| x.unit == y.unit)
        .flat_map(|g| g.chunks(4096))
        .collect();
    let mut said = gathered(groups.len(), |i| {
        let unit = groups[i].first().and_then(|x| x.unit);
        let unit = unit.and_then(|n| Some((n, info.open_unit(n)?)));
        let name = unit.as_ref().map(|u| unit_name(reader, u.0));
        let one = |x: &Indexed<'r>| {
            let entry = unit.as_ref().and_then(|(_, (unit, abbrevs))| {
                let offset = match x.at {
                    At::Unit(at) => unit.offset.checked_add(at)?,
                    At::Section(at) => at,
                };
                unit.entry(abbrevs, offset)
            });
            let tag = x.tag.or(entry.as_ref().map(|e| e.tag));
            let what = tag.map_or_else(String::new, |tag| {
                spelled(spelling::tag(tag.into()), "DW_TAG_", tag.into())
            });
            let what = match x.is_static {
                Some(true) => format!("static {what}"),
                _ => what,
            };
            let says = match (&name, entry) {
                (Some(name), Some(_)) => format!("{what} in {name}"),
                (Some(name), None) => format!("no entry of {name}"),
                (None, _) => format!("{what} in a unit that isn't here"),
            };
            Said {
                table: x.table,
                name: Cow::Borrowed(x.name),
                says: Cow::Owned(says.into_bytes()),
                position: 0,
            }
        };
        groups[i].iter().map(one).collect()
    });
    if wanted[0] {
        said.extend(ranges(reader, s, &unit_at));
        turbonop_par::sort_by(&mut said, Ord::cmp);
        said.dedup();
    }
    said
}

/// What `.debug_aranges` says: of each unit, the code it has.
fn ranges<'r>(
    reader: &'r Reader<'_, '_, '_>,
    s: &Sections<'r>,
    unit_at: &(impl Fn(u64) -> Option<UnitNumber> + Sync),
) -> Vec<Said<'r>> {
    let all = aranges(s.aranges, s.endian);
    let groups: Vec<_> = all
        .chunk_by(|x, y| x.info_offset == y.info_offset)
        .collect();
    gathered(groups.len(), |i| {
        let Some(number) = groups[i].first().and_then(|x| unit_at(x.info_offset)) else {
            return Vec::new();
        };
        let Some((unit, _)) = reader.info.open_unit(number) else {
            return Vec::new();
        };
        let name = unit_name(reader, number);
        let one = |x: &turbonop_dwarf::ArangeEntry| {
            // (None: code the linker discarded.)
            let there = reader.info.code_address(&unit, x.address)?;
            let place = match reader.side.named(there) {
                Some(Some(_)) => format!("{}, ", reader.side.describe(there)),
                _ => String::new(),
            };
            (x.length > 0).then(|| Said {
                table: 0,
                name: Cow::Owned(name.clone().into_bytes()),
                says: Cow::Owned(format!("{place}{:#x} bytes", x.length).into_bytes()),
                position: 0,
            })
        };
        groups[i].iter().filter_map(one).collect()
    })
}

/// A unit's name, as the comparison of units has it.
fn unit_name(reader: &Reader<'_, '_, '_>, number: UnitNumber) -> String {
    let named = reader.info.open_unit(number).and_then(|(unit, abbrevs)| {
        let root = unit.entry(abbrevs, unit.dies)?;
        let text = |name| {
            let found = unit.string(&root.attr(name)?.value)?;
            Some(String::from_utf8_lossy(found.bytes).into_owned())
        };
        let (name, dir) = (text(DW_AT_NAME), text(DW_AT_COMP_DIR));
        let is_type = matches!(unit.unit_type, DW_UT_TYPE | DW_UT_SPLIT_TYPE)
            || unit.section == UnitSection::Types;
        Some(match name {
            None if is_type => "a type unit".to_owned(),
            name => without_build_hash(relative(
                &name.unwrap_or_default(),
                &dir.unwrap_or_default(),
            ))
            .into_owned(),
        })
    });
    named.unwrap_or_default()
}

/// Compares part `key`, one of [`PARTS`].
pub(super) fn compare(
    a: &Reader<'_, '_, '_>,
    b: &Reader<'_, '_, '_>,
    key: &'static str,
    o: &Options,
) -> Part {
    let mut p = Part::new(key, title(key), o.rows);
    let one_lacks = |a: bool| {
        let which = if a { "b" } else { "a" };
        Some(format!("only {which}'s DWARF records any"))
    };
    let (x, y) = match key {
        "macros" => (macros(a), macros(b)),
        "sources" => (sources(a), sources(b)),
        _ => {
            let (sa, sb) = (a.info.sections(), b.info.sections());
            let (ha, hb) = (present(&sa), present(&sb));
            let both: [bool; INDEXES.len()] = std::array::from_fn(|i| ha[i] && hb[i]);
            let alone: Vec<String> = (0..INDEXES.len())
                .filter(|&i| ha[i] != hb[i])
                .map(|i| format!("only {} has {}", if ha[i] { "a" } else { "b" }, INDEXES[i]))
                .collect();
            if !both.contains(&true) && !alone.is_empty() {
                p.not_compared = Some(alone.join("; "));
                return p;
            }
            for line in alone {
                p.note(format!("{line}, which isn't compared"));
            }
            if both.contains(&true) {
                (Some(indexes(a, &sa, both)), Some(indexes(b, &sb, both)))
            } else {
                (None, None)
            }
        }
    };
    match (x, y) {
        (None, None) => p.note("neither's DWARF has any"),
        (None, Some(_)) => p.not_compared = one_lacks(true),
        (Some(_), None) => p.not_compared = one_lacks(false),
        (Some(mut x), Some(mut y)) => {
            if key == "sources" {
                without_lone_sums(&mut x, &mut y, &mut p);
            }
            report(&x, &y, key, &mut p);
        }
    }
    for (was_cut, side) in [(a.was_cut(), "a"), (b.was_cut(), "b")] {
        if was_cut {
            p.note(format!(
                "not wholly compared: {side}'s DWARF is damaged, or too tangled to be read whole"
            ));
        }
    }
    p
}

/// Takes files' sums away where only one image has any: the other says
/// nothing of them.
fn without_lone_sums(x: &mut Vec<Said<'_>>, y: &mut Vec<Said<'_>>, p: &mut Part) {
    let has = |v: &[Said<'_>]| v.iter().any(|s| !s.says.is_empty());
    let which = match (has(x), has(y)) {
        (true, false) => "a",
        (false, true) => "b",
        _ => return,
    };
    p.note(format!(
        "only {which}'s DWARF has the files' MD5 sums, which aren't compared"
    ));
    without_sums(x);
    without_sums(y);
}

fn without_sums(files: &mut Vec<Said<'_>>) {
    for s in files.iter_mut() {
        s.says = Cow::Borrowed(b"");
    }
    files.dedup();
}

/// Puts how what `a` and `b` say compares in `p`.
fn report(a: &[Said<'_>], b: &[Said<'_>], key: &str, p: &mut Part) {
    let of_one = |x: &Said<'_>, y: &Said<'_>| (x.table, &x.name) == (y.table, &y.name);
    let mut left = a.chunk_by(of_one).peekable();
    let mut right = b.chunk_by(of_one).peekable();
    let (mut in_a, mut in_b, mut same, mut moved) = (0usize, 0usize, 0usize, 0usize);
    loop {
        let order = match (left.peek(), right.peek()) {
            (None, None) => break,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some(x), Some(y)) => (x[0].table, &x[0].name).cmp(&(y[0].table, &y[0].name)),
        };
        let x = if order.is_le() { left.next() } else { None };
        let y = if order.is_ge() { right.next() } else { None };
        in_a += usize::from(x.is_some());
        in_b += usize::from(y.is_some());
        match (x, y) {
            (Some(x), Some(y)) if x == y => same += 1,
            (Some(x), Some(y)) => {
                let (only_x, only_y) = (lacking(x, y), lacking(y, x));
                if only_x.is_empty() && only_y.is_empty() {
                    moved += 1;
                    continue;
                }
                p.add_with(|| {
                    let name = named(&x[0], key);
                    match (only_x.is_empty(), only_y.is_empty()) {
                        (false, true) => format!("{name}: in a also {}", shown(&only_x, key)),
                        (true, false) => format!("{name}: in b also {}", shown(&only_y, key)),
                        _ => format!("{name}: {} | {}", shown(&only_x, key), shown(&only_y, key)),
                    }
                });
            }
            (Some(x), None) => p.add_with(|| format!("{}: only in a", named(&x[0], key))),
            (None, Some(y)) => p.add_with(|| format!("{}: only in b", named(&y[0], key))),
            (None, None) => break,
        }
    }
    let elsewhere = match moved {
        0 => String::new(),
        n => format!(", {n} elsewhere in the source"),
    };
    p.note(format!(
        "{in_a} in a, {in_b} in b: {same} the same, {} differ{elsewhere}",
        p.differences
    ));
}

/// What `x` says that `y` doesn't, each once: both sorted by it.
fn lacking<'v>(x: &'v [Said<'_>], y: &[Said<'_>]) -> Vec<&'v [u8]> {
    let mut out: Vec<&[u8]> = Vec::new();
    let mut j = 0;
    for s in x {
        while y.get(j).is_some_and(|o| o.says < s.says) {
            j += 1;
        }
        let is_said = y.get(j).is_some_and(|o| o.says == s.says);
        if !is_said && out.last() != Some(&&*s.says) {
            out.push(&s.says);
        }
    }
    out
}

fn named(s: &Said<'_>, key: &str) -> String {
    let name = String::from_utf8_lossy(&s.name);
    match key {
        "indexes" => format!("{}: {name}", INDEXES[s.table]),
        _ => name.into_owned(),
    }
}

fn shown(says: &[&[u8]], key: &str) -> String {
    listed(says.iter().map(|&s| match (key, s) {
        ("macros", UNDEFINED) => "undefined".to_owned(),
        ("macros", b"") => "defined as nothing".to_owned(),
        ("sources", b"") => "no MD5 sum".to_owned(),
        ("sources", sum) => format!("MD5 {}", String::from_utf8_lossy(sum)),
        (_, s) => String::from_utf8_lossy(s).into_owned(),
    }))
}
