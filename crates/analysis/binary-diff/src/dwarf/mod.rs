//! Two images' DWARF compared by what it says: its units, types,
//! functions and variables, and lines, whichever unit has each, in what
//! order, at what offset, in what form, and in which file (the image, a
//! debug file apart from it, `.dwo`s, a debug map's objects).
//!
//! Each unit is read once, on every core ([`records`]), into one record
//! for each thing it describes: a key (what it is: its name, in its
//! scopes), and two hashes, of what is said of it and of where the source
//! has it ([`entries`]). A thing that many units describe alike has one
//! record, so what is kept grows with the program, not with its debug
//! information. The two images' records are then compared by their keys,
//! and only what differs and is to be shown is read again, for its text
//! ([`details`]).
//!
//! What only says where something is isn't compared: offsets, indices into
//! tables, and addresses, which are told by what is there, or by how far
//! into their function they are. Macros, source files' MD5 sums, and the
//! indexes (`.debug_names`, `.debug_aranges`, `.debug_pubnames`, Apple's
//! tables) are parts of their own, by what they say ([`tables`]).

mod details;
mod entries;
mod kinds;
mod lines;
mod tables;
#[cfg(test)]
mod tests;

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use turbonop_debuginfo::TypeRef;
use turbonop_debuginfo::dwarf_backend::{CodeRanges, DwarfInfo, UnitSummary};
use turbonop_dwarf::consts::*;

use crate::side::Side;
use crate::{Options, Part};
use entries::{Digest, Open, Reader, mix};

/// The parts of the comparison: named as a PDB's are.
/// The last three are [`tables`]'s.
pub(crate) const PARTS: [&str; 7] = [
    "modules", "types", "symbols", "lines", "macros", "sources", "indexes",
];

/// What a record is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Kind {
    Unit,
    Type,
    /// A function's code (or its declaration alone).
    Function,
    /// What a function inlined says, wherever it is.
    Inline,
    Variable,
    /// An imported name, a common block...
    Other,
    /// A function's lines.
    Lines,
    /// The lines of code that no function has.
    Rest,
}

impl Kind {
    fn part(self) -> &'static str {
        match self {
            Kind::Unit => "modules",
            Kind::Type => "types",
            Kind::Function | Kind::Inline | Kind::Variable | Kind::Other => "symbols",
            Kind::Lines | Kind::Rest => "lines",
        }
    }
}

/// What a unit says of one thing.
#[derive(Clone, Copy, Debug)]
struct Record {
    kind: Kind,
    /// What it is, alike in both images.
    key: u64,
    /// What is said of it.
    content: u64,
    /// Where the source has it.
    position: u64,
    /// The first entry that says so.
    at: TypeRef,
    /// Whether it is only declared.
    declared: bool,
    /// Lines': the file and line of the first; code no function has:
    /// where it is, as the unit says it, and its size.
    first: (u64, u64),
}

type Same = (Kind, u64, u64, u64);

impl Record {
    fn same(&self) -> Same {
        (self.kind, self.key, self.content, self.position)
    }
}

/// An image's DWARF, read.
struct Read<'s, 'p, 'd> {
    reader: Reader<'s, 'p, 'd>,
    /// Sorted by what they are of, then what they say.
    records: Vec<Record>,
    /// How many functions' code the linker discarded.
    discarded: u64,
    /// How many units are in files that weren't found.
    missing: usize,
}

/// The functions `reader`'s units say the image has, and the rest.
fn records(open: &Open<'_, '_, '_, '_>, discarded: &AtomicU64) -> Vec<Record> {
    let info = open.reader.info;
    let mut out = Vec::new();
    let is_type_unit = matches!(open.unit.unit_type, DW_UT_TYPE | DW_UT_SPLIT_TYPE);
    let skeleton = is_skeleton(open);
    let mut functions: Vec<(u32, u64, CodeRanges)> = Vec::new();
    for i in open.compared() {
        let tag = open.tag(i);
        let attrs = open.attrs(i);
        let has = |name: u16| attrs.iter().any(|a| a.name == name);
        let (mut frame, mut declared) = (Vec::new(), has(DW_AT_DECLARATION));
        let kind = match tag {
            DW_TAG_SUBPROGRAM if has(DW_AT_INLINE) => Kind::Inline,
            DW_TAG_SUBPROGRAM => {
                let (there, said) = open.code(i);
                let code = has(DW_AT_LOW_PC) || has(DW_AT_RANGES);
                if code && there.is_empty() {
                    discarded.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                declared = !code;
                frame = said;
                Kind::Function
            }
            DW_TAG_VARIABLE | DW_TAG_CONSTANT | DW_TAG_MEMBER => Kind::Variable,
            t if kinds::is_type(t) => Kind::Type,
            _ => Kind::Other,
        };
        let key = open.identity(i);
        let mut d = Digest::new();
        open.tell(i, &frame, &mut d);
        let (content, position) = d.finish();
        out.push(Record {
            kind,
            key,
            content,
            position,
            at: open.entry(i),
            declared,
            first: (0, 0),
        });
        if kind == Kind::Function && !frame.is_empty() {
            functions.push((i, key, frame));
        }
    }
    if is_type_unit || skeleton {
        return deduplicated(out);
    }
    let name = details::unit_name(open);
    let key = mix(&[
        1,
        entries::hash(kinds::without_build_hash(&name).as_bytes()),
    ]);
    let mut d = Digest::new();
    open.tell(0, &[], &mut d);
    let (content, position) = d.finish();
    let size = details::code_size(open, functions.iter().map(|f| f.0));
    out.push(Record {
        kind: Kind::Unit,
        key,
        content: mix(&[content, size]),
        position,
        at: open.entry(0),
        declared: false,
        first: (0, size),
    });
    if let Some(lines) = open.lines() {
        let mut rows = lines.rows(open);
        for (i, key, frame) in &functions {
            if let Some(t) = rows.function(open, frame) {
                out.push(Record {
                    kind: Kind::Lines,
                    key: *key,
                    content: mix(&[t.content, t.rows as u64]),
                    position: t.position,
                    at: open.entry(*i),
                    declared: false,
                    first: (t.file, t.line),
                });
            }
        }
        for (address, size) in rows.rest() {
            let Some(t) = rows.function(open, &[(address, size)]) else {
                continue;
            };
            let there = info.code_address(&open.unit, address);
            // (An object's, that the image doesn't have.)
            let Some(there) = there else { continue };
            let place = match open.reader.side.named(there) {
                Some(Some(_)) => entries::hash(open.reader.side.describe(there).as_bytes()),
                _ => 0,
            };
            out.push(Record {
                kind: Kind::Rest,
                key: mix(&[key, place]),
                content: t.content,
                position: t.position,
                at: open.entry(0),
                declared: false,
                first: (address, size),
            });
        }
    }
    deduplicated(out)
}

/// Whether the unit's entries are in a file of their own, and it only
/// names it.
fn is_skeleton(open: &Open<'_, '_, '_, '_>) -> bool {
    let named = [DW_AT_DWO_NAME, DW_AT_GNU_DWO_NAME];
    !open.unit.split
        && (open.tag(0) == DW_TAG_SKELETON_UNIT
            || open.attrs(0).iter().any(|a| named.contains(&a.name)))
}

/// Each thing said, once: the first entry that says it.
fn deduplicated(mut v: Vec<Record>) -> Vec<Record> {
    v.sort_unstable_by_key(|r| (r.same(), r.at.0));
    v.dedup_by_key(|r| r.same());
    v
}

/// What the entries that other units refer to are. (They may refer to
/// others' in turn: what each is, by what they were in the round before,
/// until nothing changes. A name is what it is at once; only a chain of
/// unnamed types, each in another unit, takes a round for each.)
fn elsewhere(reader: &mut Reader<'_, '_, '_>, units: &[UnitSummary]) {
    const ROUNDS: usize = 6;
    let size = |i: usize| units[i].size;
    let mut wanted: Vec<(usize, u64)> = turbonop_par::map_costed(units.len(), size, |i| {
        Open::new(reader, i).map_or_else(Vec::new, |o| o.refers_elsewhere())
    })
    .into_iter()
    .flatten()
    .filter_map(|e| reader.info.unit_holding(e))
    .collect();
    wanted.sort_unstable();
    wanted.dedup();
    let groups: Vec<&[(usize, u64)]> = wanted.chunk_by(|a, b| a.0 == b.0).collect();
    for _ in 0..ROUNDS {
        let cost = |i: usize| groups[i].first().map_or(0, |g| size(g.0));
        let known: turbonop_hash::Map<u64, u64> =
            turbonop_par::map_costed(groups.len(), cost, |i| {
                let group = groups[i];
                let Some(open) = group.first().and_then(|g| Open::new(reader, g.0)) else {
                    return Vec::new();
                };
                group
                    .iter()
                    .filter_map(|&(_, offset)| {
                        let n = open.at(offset)?;
                        Some((open.entry(n).0, open.identity(n)))
                    })
                    .collect()
            })
            .into_iter()
            .flatten()
            .collect();
        let settled = known == reader.elsewhere;
        reader.elsewhere = known;
        if settled {
            break;
        }
    }
}

/// How many maps records are gathered in, each by one thread at a time.
const SHARDS: usize = 64;

impl<'s, 'p, 'd> Read<'s, 'p, 'd> {
    fn new(info: &'s DwarfInfo<'d>, side: &'s Side<'p, 'd>) -> Self {
        let mut reader = Reader::new(info, side);
        let units = info.units();
        elsewhere(&mut reader, &units);
        let discarded = AtomicU64::new(0);
        let shards: Vec<Mutex<turbonop_hash::Map<Same, Record>>> =
            (0..SHARDS).map(|_| Mutex::default()).collect();
        let skeletons: Vec<Option<u32>> = turbonop_par::map_costed(
            units.len(),
            |i| units[i].size,
            |i| {
                let open = Open::new(&reader, i)?;
                let all = records(&open, &discarded);
                let mut sorted: Vec<Vec<Record>> = vec![Vec::new(); SHARDS];
                for r in all {
                    sorted[usize::try_from(r.key >> 58).unwrap_or(0) % SHARDS].push(r);
                }
                for (shard, records) in shards.iter().zip(sorted) {
                    if records.is_empty() {
                        continue;
                    }
                    let mut map = shard
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    for r in records {
                        map.entry(r.same())
                            .and_modify(|had| {
                                if r.at.0 < had.at.0 {
                                    *had = r;
                                }
                            })
                            .or_insert(r);
                    }
                }
                is_skeleton(&open).then_some(units[i].compiland).flatten()
            },
        );
        let found: turbonop_hash::Set<u32> = units
            .iter()
            .filter(|u| u.split)
            .filter_map(|u| u.compiland)
            .collect();
        let missing = skeletons
            .into_iter()
            .flatten()
            .filter(|c| !found.contains(c))
            .count();
        let mut records: Vec<Record> = shards
            .into_iter()
            .flat_map(|m| {
                m.into_inner()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .into_values()
            })
            .collect();
        turbonop_par::sort_by(&mut records, |a, b| a.same().cmp(&b.same()));
        Read {
            reader,
            records,
            discarded: discarded.into_inner(),
            missing,
        }
    }
}

impl Read<'_, '_, '_> {
    /// Why there is nothing of what part `key` compares, if that says
    /// nothing of the program, the image `side`: its DWARF doesn't record
    /// it (line tables alone have no types), or is in files not found.
    fn lacks(&self, key: &str, side: &str) -> Option<String> {
        if self.records.iter().any(|r| r.kind.part() == key) {
            return None;
        }
        if self.missing > 0 {
            return Some(details::missing(self.missing, side));
        }
        let recorded = self.reader.info.recorded();
        let recorded = match key {
            "types" => recorded.types,
            "symbols" => recorded.functions,
            "lines" => recorded.lines,
            _ => true,
        };
        (!recorded).then(|| format!("{side}'s DWARF records none"))
    }
}

/// How one thing differs.
#[derive(Clone, Copy)]
enum Difference {
    OnlyInA(Record),
    OnlyInB(Record),
    /// Described otherwise.
    Changed(Record, Record),
    /// Described as in the other image, and in one more way.
    AlsoInA(Record, Record),
    AlsoInB(Record, Record),
}

impl Difference {
    /// The record of `a`, or else `b`, that names it.
    fn named(&self) -> (bool, Record) {
        match *self {
            Difference::OnlyInA(r) | Difference::Changed(r, _) | Difference::AlsoInA(r, _) => {
                (false, r)
            }
            Difference::OnlyInB(r) | Difference::AlsoInB(_, r) => (true, r),
        }
    }
}

/// How the things of some kinds compare.
#[derive(Default)]
struct Compared {
    in_a: usize,
    in_b: usize,
    same: usize,
    /// Said alike, but elsewhere in the source.
    moved: Vec<(Record, Record)>,
    differ: Vec<Difference>,
}

/// Compares the records of the kinds `wanted` says, by what they are of.
fn joined(a: &[Record], b: &[Record], wanted: impl Fn(Kind) -> bool) -> Compared {
    let mut out = Compared::default();
    let same_thing = |x: &Record, y: &Record| (x.kind, x.key) == (y.kind, y.key);
    let mut left = a
        .chunk_by(same_thing)
        .filter(|g| wanted(g[0].kind))
        .peekable();
    let mut right = b
        .chunk_by(same_thing)
        .filter(|g| wanted(g[0].kind))
        .peekable();
    loop {
        let order = match (left.peek(), right.peek()) {
            (None, None) => break,
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(x), Some(y)) => (x[0].kind, x[0].key).cmp(&(y[0].kind, y[0].key)),
        };
        let x = if order.is_le() { left.next() } else { None };
        let y = if order.is_ge() { right.next() } else { None };
        out.in_a += usize::from(x.is_some());
        out.in_b += usize::from(y.is_some());
        match (x, y) {
            (Some(x), Some(y)) => match compared(x, y) {
                Some(d) => out.differ.push(d),
                None => {
                    let positions = |g: &[Record]| -> Vec<u64> {
                        let mut v: Vec<u64> = g
                            .iter()
                            .filter(|r| !r.declared)
                            .map(|r| r.position)
                            .collect();
                        v.sort_unstable();
                        v
                    };
                    if positions(x) == positions(y) {
                        out.same += 1;
                    } else {
                        out.moved.push((x[0], y[0]));
                    }
                }
            },
            (Some(x), None) => out.differ.push(Difference::OnlyInA(x[0])),
            (None, Some(y)) => out.differ.push(Difference::OnlyInB(y[0])),
            (None, None) => break,
        }
    }
    out
}

/// How what `x` says of a thing differs from what `y` does.
fn compared(x: &[Record], y: &[Record]) -> Option<Difference> {
    // (Which units declare what others define says nothing of it.)
    let defined = |g: &[Record]| g.iter().any(|r| !r.declared);
    let whole = defined(x) && defined(y);
    let counts = |r: &&Record| !(whole && r.declared);
    // (Sorted by what they say: a damaged file can have a great many.)
    let first_lacking = |from: &[Record], other: &[Record]| {
        let mut j = 0;
        from.iter()
            .filter(counts)
            .find(|r| {
                while other.get(j).is_some_and(|o| o.content < r.content) {
                    j += 1;
                }
                other.get(j).is_none_or(|o| o.content != r.content)
            })
            .copied()
    };
    let first = |g: &[Record]| g.iter().find(counts).copied();
    match (first_lacking(x, y), first_lacking(y, x)) {
        (None, None) => None,
        (Some(p), Some(q)) => Some(Difference::Changed(p, q)),
        (Some(p), None) => Some(Difference::AlsoInA(p, first(y)?)),
        (None, Some(q)) => Some(Difference::AlsoInB(first(x)?, q)),
    }
}

/// The name of a type, function, or variable.
fn name_of(info: &DwarfInfo<'_>, entry: TypeRef) -> String {
    details::name(info, entry)
}

fn title(part: &str) -> &'static str {
    match part {
        "modules" => "Units (DWARF)",
        "types" => "Types (DWARF)",
        "symbols" => "Functions and variables (DWARF)",
        "lines" => "Lines (DWARF)",
        part => tables::title(part),
    }
}

/// Compares the DWARF of `a` and `b`: the parts of [`PARTS`] asked for.
/// None if neither has any.
pub(crate) fn compare(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Vec<Part> {
    let wanted: Vec<&'static str> = PARTS.into_iter().filter(|p| o.wants(p)).collect();
    let (da, db) = match (a.dwarf, b.dwarf) {
        (Some(x), Some(y)) => (x, y),
        (None, None) => return Vec::new(),
        (x, _) => {
            let which = if x.is_some() { "a" } else { "b" };
            return wanted
                .into_iter()
                .map(|key| {
                    let mut p = Part::new(key, title(key), o.rows);
                    p.not_compared = Some(format!("only {which} has DWARF"));
                    p
                })
                .collect();
        }
    };
    if wanted.is_empty() {
        return Vec::new();
    }
    let (entries, tables): (Vec<&'static str>, Vec<_>) =
        wanted.iter().partition(|p| !tables::PARTS.contains(p));
    let mut done = compare_entries(a, b, (da, db), &entries, o);
    if !tables.is_empty() {
        let (ra, rb) = (Reader::new(da, a), Reader::new(db, b));
        done.extend(tables.iter().map(|key| tables::compare(&ra, &rb, key, o)));
    }
    done
}

/// Compares what the units' entries and lines say: the parts `wanted`.
fn compare_entries<'x, 'y>(
    a: &Side<'_, 'x>,
    b: &Side<'_, 'y>,
    (da, db): (&DwarfInfo<'x>, &DwarfInfo<'y>),
    wanted: &[&'static str],
    o: &Options,
) -> Vec<Part> {
    if wanted.is_empty() {
        return Vec::new();
    }
    let (ra, rb) = (Read::new(da, a), Read::new(db, b));
    wanted
        .iter()
        .map(|&key| {
            let mut p = Part::new(key, title(key), o.rows);
            let lacking: Vec<String> = [ra.lacks(key, "a"), rb.lacks(key, "b")]
                .into_iter()
                .flatten()
                .collect();
            if lacking.is_empty() {
                let c = joined(&ra.records, &rb.records, |k| k.part() == key);
                details::report(&ra, &rb, &c, key, &mut p, o);
            } else {
                p.not_compared = Some(lacking.join("; "));
            }
            p
        })
        .collect()
}
