//! The checks of rebuilding functions' debug records for moved code
//! (`turbonop_codeview::rebuild`), on a COFF object's functions and a PDB
//! module's: shared by the rebuild example and the tests.
//!
//! - **Identity:** the identity map gives every function's records, its
//!   line table, and each `.debug$S` (or PDB module's symbols) back byte for
//!   byte; so does the identity cut into pieces.
//! - **Re-encoding:** each inline site's annotations, read into entries and
//!   encoded again in their compiler's style, give its bytes again
//!   (counted, by style).
//! - **Moved:** for random permutations of each function's pieces (cut at
//!   line-table and annotation boundaries, def-ranges' and blocks' ends,
//!   and random points), with jumps inserted after some, the rebuilt
//!   records answer at each byte's new offset what the original answers at
//!   its old offset (an inserted byte: at the byte before it, or, for
//!   variables, at the byte its jump goes to): the source line and its
//!   columns, the line entries that start there, the inline frames and each
//!   one's line, each variable's locations, and the lexical blocks, which
//!   may be more where a block widened (and was reported). The decoding is
//!   a debugger's, from the records; the inline sites' through
//!   `annotations::decode`, not the rebuild's own reader.

// Offsets in objects and records are 32-bit.
#![allow(clippy::cast_possible_truncation)]

use std::collections::{BTreeMap, HashMap};
use turbonop_codeview::annotations;
use turbonop_codeview::c13::{self, Lines};
use turbonop_codeview::lines::subsection;
use turbonop_codeview::rebuild::{
    self, CodeMap, FunctionContext, Inserted, Piece, RebuiltFunction, RebuiltRecord,
};
use turbonop_codeview::symbol_refs::{self, Field};
use turbonop_codeview::symbols::{SymbolRecord, kind as sk};

/// Up to this many examples of each failure are kept.
pub const EXAMPLES: usize = 5;

/// What the checks found.
#[derive(Default)]
pub struct Stats {
    pub objects: u64,
    pub pdbs: u64,
    pub modules: u64,
    /// `.debug$S` sections (and PDB modules' symbols) rebuilt with identity
    /// maps, and how many came back byte for byte.
    pub sections: u64,
    pub sections_identical: u64,
    pub functions: u64,
    pub functions_with_lines: u64,
    /// Functions whose records and line table came back byte for byte
    /// with the identity map, and with it cut into pieces.
    pub identity_exact: u64,
    pub pieces_exact: u64,
    /// Inline sites re-encoded in their style: (the same bytes, in all),
    /// by style.
    pub reencoded: BTreeMap<&'static str, (u64, u64)>,
    /// Functions moved and checked, permutations, and bytes checked.
    pub moved_functions: u64,
    pub permutations: u64,
    pub bytes_checked: u64,
    pub widenings: u64,
    /// Def-range records split into more than one.
    pub def_range_splits: u64,
    /// Functions not moved, by why.
    pub not_moved: BTreeMap<String, u64>,
    pub failures: BTreeMap<String, (u64, Vec<String>)>,
}

impl Stats {
    pub fn fail(&mut self, class: impl Into<String>, example: impl FnOnce() -> String) {
        let e = self.failures.entry(class.into()).or_default();
        e.0 += 1;
        if e.1.len() < EXAMPLES {
            e.1.push(example());
        }
    }

    pub fn merge(&mut self, o: Stats) {
        self.objects += o.objects;
        self.pdbs += o.pdbs;
        self.modules += o.modules;
        self.sections += o.sections;
        self.sections_identical += o.sections_identical;
        self.functions += o.functions;
        self.functions_with_lines += o.functions_with_lines;
        self.identity_exact += o.identity_exact;
        self.pieces_exact += o.pieces_exact;
        for (k, (a, b)) in o.reencoded {
            let e = self.reencoded.entry(k).or_default();
            e.0 += a;
            e.1 += b;
        }
        self.moved_functions += o.moved_functions;
        self.permutations += o.permutations;
        self.bytes_checked += o.bytes_checked;
        self.widenings += o.widenings;
        self.def_range_splits += o.def_range_splits;
        for (k, v) in o.not_moved {
            *self.not_moved.entry(k).or_default() += v;
        }
        for (k, (n, ex)) in o.failures {
            let e = self.failures.entry(k).or_default();
            e.0 += n;
            for x in ex {
                if e.1.len() < EXAMPLES {
                    e.1.push(x);
                }
            }
        }
    }
}

/// A small, seeded random number generator (xorshift64*).
pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A value below `n` (0 for 0).
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

/// A function to check: its records (procedure through its end), its line
/// table, and which of its records' address fields are in its code.
pub struct Function<'a> {
    pub name: String,
    pub records: Vec<SymbolRecord<'a>>,
    /// Its line table, read, and its bytes.
    pub lines: Option<(Lines, &'a [u8])>,
    /// Each record's address fields in the function's code: their offset
    /// parts' offsets in its body.
    pub code_fields: Vec<Vec<u32>>,
    /// Inlinees' files.
    pub inlinee_files: &'a HashMap<u32, u32>,
}

struct Context<'f> {
    code_fields: &'f [Vec<u32>],
    inlinee_files: &'f HashMap<u32, u32>,
}

impl FunctionContext for Context<'_> {
    fn in_code(&self, record: usize, field: Field) -> bool {
        self.code_fields
            .get(record)
            .is_some_and(|f| f.contains(&field.offset()))
    }

    fn inlinee_file(&self, inlinee: u32) -> Option<u32> {
        self.inlinee_files.get(&inlinee).copied()
    }
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    turbonop_core::u32_le_at(b, at)
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    turbonop_core::u16_le_at(b, at)
}

fn is_procedure(kind: u16) -> bool {
    matches!(
        kind,
        sk::S_GPROC32
            | sk::S_LPROC32
            | sk::S_GPROC32_ID
            | sk::S_LPROC32_ID
            | sk::S_LPROC32_DPC
            | sk::S_LPROC32_DPC_ID
    )
}

/// Where a def-range kind's range starts, for those followed by gaps.
fn def_range_header(kind: u16) -> Option<usize> {
    match kind {
        sk::S_DEFRANGE | sk::S_DEFRANGE_REGISTER | sk::S_DEFRANGE_FRAMEPOINTER_REL => Some(4),
        sk::S_DEFRANGE_SUBFIELD
        | sk::S_DEFRANGE_SUBFIELD_REGISTER
        | sk::S_DEFRANGE_REGISTER_REL => Some(8),
        sk::S_DEFRANGE_REGISTER_REL_INDIR => Some(12),
        _ => None,
    }
}

/// A line entry's value: file, line flags, columns.
type LineValue = (u32, u32, (u16, u16));

/// A variable's locations: each a key (the def-range's kind and fields)
/// and its code.
type Locations = Vec<(Vec<u8>, Vec<(u32, u32)>)>;

/// An inline frame: its site, and its line and file there.
type Frame = (usize, Option<(i32, Option<u32>)>);

/// A record as read: its kind, its body, the offsets of its address
/// fields in the code, and the original record it comes from.
type View<'r> = (u16, &'r [u8], &'r [u32], usize);

/// An inline site: its parent site, its code, and its line entries.
struct Site {
    parent: Option<usize>,
    ranges: Vec<(u32, u32)>,
    lines: Vec<(u32, i32, Option<u32>)>,
}

/// A function's debug information, as a debugger reads it (offsets from
/// the function's start).
#[derive(Default)]
struct Decoded {
    len: u32,
    /// Line entries, by offset (stable).
    lines: Vec<(u32, LineValue)>,
    sites: Vec<Site>,
    /// Each lexical block's code (in the function's code: others are
    /// `None`).
    blocks: Vec<Option<(u32, u32)>>,
    /// Each S_LOCAL's locations: a key (the def-range's kind and fields)
    /// and its code.
    variables: Vec<Locations>,
    /// Points in the code: (the record they come from, field offset) → offset.
    points: BTreeMap<(usize, u32), u32>,
    /// The variables whose locations hold over the whole function.
    whole_variables: Vec<(usize, Vec<u8>)>,
    /// The procedure's debug start and end.
    debug_range: (u32, u32),
}

/// Reads a function's records: `records` with, for each, the offset parts
/// of its address fields in the code.
fn decode(
    records: &[View<'_>],
    lines: Option<&Lines>,
    inlinee_files: &HashMap<u32, u32>,
) -> Option<Decoded> {
    let (_, procedure, _, _) = records.first()?;
    let len = u32_at(procedure, 12)?;
    let base = u32_at(procedure, 28)?;
    let mut d = Decoded {
        len,
        debug_range: (u32_at(procedure, 16)?, u32_at(procedure, 20)?),
        ..Decoded::default()
    };
    if let Some(l) = lines {
        for b in &l.blocks {
            for (i, &(o, line)) in b.lines.iter().enumerate() {
                let columns = b.columns.get(i).copied().unwrap_or_default();
                d.lines.push((o, (b.file, line, columns)));
            }
        }
        d.lines.sort_by_key(|e| e.0);
    }
    // The open scopes: each an inline site's index, or none.
    let mut scopes: Vec<Option<usize>> = Vec::new();
    for &(kind, body, code, source) in records {
        if sk::closes_scope(kind) {
            scopes.pop();
            continue;
        }
        let in_code = |at: usize| code.contains(&(at as u32));
        let relative = |v: u32| v.wrapping_sub(base);
        match kind {
            sk::S_INLINESITE | sk::S_INLINESITE2 => {
                let at = if kind == sk::S_INLINESITE { 12 } else { 16 };
                let site = annotations::decode(body.get(at..)?);
                // Until the annotations change it, the file is the inlinee's.
                let own = inlinee_files.get(&u32_at(body, 8)?).copied();
                d.sites.push(Site {
                    parent: scopes.iter().rev().find_map(|s| *s),
                    ranges: site.ranges.iter().map(|&(o, l)| (o, o + l)).collect(),
                    lines: site
                        .lines
                        .iter()
                        .map(|&(at, line, file)| (at, line, file.or(own)))
                        .collect(),
                });
            }
            sk::S_BLOCK32 => {
                d.blocks.push(in_code(12).then(|| {
                    let start = relative(u32_at(body, 12).unwrap_or(0));
                    (start, start + u32_at(body, 8).unwrap_or(0))
                }));
            }
            sk::S_LOCAL => d.variables.push(Vec::new()),
            sk::S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE => {
                let n = d.variables.len();
                if let Some(v) = d.variables.last_mut() {
                    let mut key = kind.to_le_bytes().to_vec();
                    key.extend_from_slice(body);
                    d.whole_variables.push((n - 1, key.clone()));
                    v.push((key, vec![(0, len)]));
                }
            }
            k if def_range_header(k).is_some() => {
                let h = def_range_header(k)?;
                if !in_code(h) {
                    continue;
                }
                let start = relative(u32_at(body, h)?);
                let end = start + u32::from(u16_at(body, h + 6)?);
                let mut gaps: Vec<(u32, u32)> = body
                    .get(h + 8..)?
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|g| {
                        let at = start + u32::from(u16::from_le_bytes([g[0], g[1]]));
                        (at, at + u32::from(u16::from_le_bytes([g[2], g[3]])))
                    })
                    .collect();
                gaps.sort_unstable();
                let mut code_ranges = Vec::new();
                let mut at = start;
                for (s, e) in gaps {
                    if s > at {
                        code_ranges.push((at, s.min(end)));
                    }
                    at = at.max(e);
                }
                if at < end {
                    code_ranges.push((at, end));
                }
                if let Some(v) = d.variables.last_mut() {
                    let mut key = kind.to_le_bytes().to_vec();
                    key.extend_from_slice(&body[..h]);
                    v.push((key, code_ranges));
                }
            }
            _ => {
                for &at in code {
                    d.points
                        .insert((source, at), relative(u32_at(body, at as usize)?));
                }
            }
        }
        if sk::opens_scope(kind) {
            let site =
                matches!(kind, sk::S_INLINESITE | sk::S_INLINESITE2).then(|| d.sites.len() - 1);
            scopes.push(site);
        }
    }
    d.whole_variables.sort();
    d.whole_variables.dedup();
    Some(d)
}

/// What a debugger finds at a byte.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Answer {
    /// The line entry that has the byte.
    line: Option<LineValue>,
    /// The inline frames, outermost first: each site's index and its line
    /// and file there.
    frames: Vec<Frame>,
    /// The lexical blocks that hold the byte.
    blocks: Vec<usize>,
    /// Each variable's locations there.
    variables: Vec<(usize, Vec<u8>)>,
}

fn contains(ranges: &[(u32, u32)], at: u32) -> bool {
    let i = ranges.partition_point(|r| r.1 <= at);
    ranges.get(i).is_some_and(|r| r.0 <= at)
}

/// What a debugger finds at each byte of the function.
fn answers(d: &Decoded) -> Vec<Answer> {
    let n = d.len as usize;
    let mut out = vec![Answer::default(); n];
    // Lines: the last entry at or before the byte.
    let mut k = 0;
    for (at, a) in out.iter_mut().enumerate() {
        while d.lines.get(k).is_some_and(|e| e.0 as usize <= at) {
            k += 1;
        }
        // (The hidden line is no line.)
        a.line = k
            .checked_sub(1)
            .map(|i| d.lines[i].1)
            .filter(|&v| !hidden(v));
    }
    // Inline frames: from the function, each level's first site that has
    // the byte.
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); d.sites.len() + 1];
    for (i, s) in d.sites.iter().enumerate() {
        children[s.parent.map_or(0, |p| p + 1)].push(i);
    }
    let mut sorted_ranges: Vec<Vec<(u32, u32)>> = d
        .sites
        .iter()
        .map(|s| {
            let mut r = s.ranges.clone();
            r.sort_unstable();
            r
        })
        .collect();
    sorted_ranges.iter_mut().for_each(Vec::dedup);
    for (at, a) in out.iter_mut().enumerate() {
        let at = at as u32;
        let mut level = 0;
        while let Some(&s) = children[level]
            .iter()
            .find(|&&s| contains(&sorted_ranges[s], at))
        {
            let site = &d.sites[s];
            let i = site.lines.partition_point(|l| l.0 <= at);
            let line = i.checked_sub(1).map(|i| (site.lines[i].1, site.lines[i].2));
            a.frames.push((s, line));
            level = s + 1;
        }
    }
    for (b, range) in d.blocks.iter().enumerate() {
        if let Some((s, e)) = *range {
            for a in out
                .get_mut(s as usize..(e as usize).min(n))
                .unwrap_or(&mut [])
            {
                a.blocks.push(b);
            }
        }
    }
    for (v, locations) in d.variables.iter().enumerate() {
        for (key, ranges) in locations {
            for &(s, e) in ranges {
                for a in out
                    .get_mut(s as usize..(e as usize).min(n))
                    .unwrap_or(&mut [])
                {
                    a.variables.push((v, key.clone()));
                }
            }
        }
    }
    for a in &mut out {
        a.variables.sort();
        a.variables.dedup();
    }
    out
}

/// The line entries starting at each offset.
fn groups(d: &Decoded) -> BTreeMap<u32, Vec<LineValue>> {
    let mut out: BTreeMap<u32, Vec<LineValue>> = BTreeMap::new();
    for &(at, v) in &d.lines {
        out.entry(at).or_default().push(v);
    }
    out
}

/// A function's records as (kind, body, the offsets of its address
/// fields in the code).
fn view<'r>(records: &'r [SymbolRecord<'_>], code: &'r [Vec<u32>]) -> Vec<View<'r>> {
    records
        .iter()
        .zip(code)
        .enumerate()
        .map(|(i, (r, c))| (r.kind, r.data, c.as_slice(), i))
        .collect()
}

fn rebuilt_view<'r>(rebuilt: &'r RebuiltFunction<'_>, code: &'r [Vec<u32>]) -> Vec<View<'r>> {
    rebuilt
        .records
        .iter()
        .map(|r: &RebuiltRecord<'_>| {
            let c = code.get(r.source).map_or(&[][..], Vec::as_slice);
            (r.kind, &r.body[..], c, r.source)
        })
        .collect()
}

/// The points to cut a function at: its line entries', inline sites',
/// def-ranges', blocks', and points' offsets, and some at random.
fn cuts(d: &Decoded, random: &mut Random) -> Vec<u32> {
    let mut cuts: Vec<u32> = d.lines.iter().map(|e| e.0).collect();
    for s in &d.sites {
        cuts.extend(s.ranges.iter().flat_map(|r| [r.0, r.1]));
        cuts.extend(s.lines.iter().map(|l| l.0));
    }
    for v in &d.variables {
        for (_, ranges) in v {
            cuts.extend(ranges.iter().flat_map(|r| [r.0, r.1]));
        }
    }
    cuts.extend(d.blocks.iter().flatten().flat_map(|r| [r.0, r.1]));
    cuts.extend(d.points.values().copied());
    for _ in 0..(d.len / 16).clamp(1, 16) {
        cuts.push(random.below(u64::from(d.len)) as u32);
    }
    cuts.retain(|&c| c > 0 && c < d.len);
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

/// A random map of a function of `len` bytes cut at `cuts`: its pieces
/// after the first shuffled, and 0 to 5 bytes inserted after some.
fn random_map(len: u32, cuts: &[u32], random: &mut Random) -> Option<CodeMap> {
    let mut bounds = vec![0];
    bounds.extend_from_slice(cuts);
    bounds.push(len);
    let mut pieces: Vec<(u32, u32)> = bounds.windows(2).map(|w| (w[0], w[1] - w[0])).collect();
    // Fisher-Yates on all but the entry.
    for i in (2..pieces.len()).rev() {
        let j = 1 + random.below(i as u64) as usize;
        pieces.swap(i, j);
    }
    let mut at = 0u32;
    let mut out = Vec::with_capacity(pieces.len());
    for (old, n) in pieces {
        out.push(Piece {
            old_start: old,
            new_start: at,
            len: n,
        });
        at += n;
        if random.below(2) == 0 {
            at += random.below(6) as u32;
        }
    }
    CodeMap::new(len, at, out).ok()
}

/// A function's records and line table, rebuilt by `map`.
fn rebuild<'a>(
    f: &Function<'a>,
    map: &CodeMap,
) -> Result<(RebuiltFunction<'a>, Option<Lines>), rebuild::Error> {
    let context = Context {
        code_fields: &f.code_fields,
        inlinee_files: f.inlinee_files,
    };
    let records = rebuild::rebuild_function(&f.records, map, &context)?;
    let lines = match &f.lines {
        Some((l, _)) => Some(rebuild::rebuild_lines(l, map)?),
        None => None,
    };
    Ok((records, lines))
}

/// Whether a rebuilt function is its original, byte for byte.
fn same_bytes(f: &Function<'_>, records: &RebuiltFunction<'_>, lines: Option<&Lines>) -> bool {
    let same_records = records.records.len() == f.records.len()
        && records
            .records
            .iter()
            .zip(&f.records)
            .all(|(n, o)| n.kind == o.kind && &n.body[..] == o.data);
    let same_lines = match (&f.lines, lines) {
        (Some((_, bytes)), Some(l)) => {
            let mut b = Vec::new();
            l.write(&mut b);
            b == *bytes
        }
        (None, None) => true,
        _ => false,
    };
    same_records && same_lines
}

/// Checks one function: identity, re-encoding, and `permutations` random
/// moves.
pub fn check_function(f: &Function<'_>, permutations: usize, random: &mut Random, st: &mut Stats) {
    st.functions += 1;
    st.functions_with_lines += u64::from(f.lines.is_some());
    let Some(len) = f.records.first().and_then(|p| u32_at(p.data, 12)) else {
        st.fail("procedure too short", || f.name.clone());
        return;
    };
    // The identity.
    let identity = CodeMap::identity(len);
    match rebuild(f, &identity) {
        Ok((records, lines)) if same_bytes(f, &records, lines.as_ref()) => st.identity_exact += 1,
        Ok(_) => st.fail("identity: different bytes", || f.name.clone()),
        Err(e) => st.fail(format!("identity: {e}"), || f.name.clone()),
    }
    // Inline sites re-encoded.
    for r in &f.records {
        let at = match r.kind {
            sk::S_INLINESITE => 12,
            sk::S_INLINESITE2 => 16,
            _ => continue,
        };
        let (Some(bytes), Some(inlinee)) = (r.data.get(at..), u32_at(r.data, 8)) else {
            continue;
        };
        let Ok(entries) = annotations::entries(bytes) else {
            continue;
        };
        let style = match entries.style() {
            annotations::Style::Msvc => "MSVC",
            annotations::Style::Llvm => "LLVM",
        };
        let coded = &entries.entries;
        let mut out = Vec::new();
        let ok = annotations::encode(
            coded,
            entries.style(),
            f.inlinee_files.get(&inlinee).copied(),
            &mut out,
        )
        .is_ok();
        // (Zeros after the annotations pad the record.)
        let e = st.reencoded.entry(style).or_default();
        e.1 += 1;
        if ok && bytes.starts_with(&out) && bytes[out.len()..].iter().all(|&b| b == 0) {
            e.0 += 1;
        } else if std::env::var_os("REBUILD_SHOW_ANNOTATIONS").is_some() {
            eprintln!("{}: {bytes:02X?}\n    {out:02X?}", f.name);
        }
    }
    let code_ok = f.code_fields.len() == f.records.len();
    let old_view = view(&f.records, &f.code_fields);
    let Some(old) = code_ok
        .then(|| decode(&old_view, f.lines.as_ref().map(|l| &l.0), f.inlinee_files))
        .flatten()
    else {
        st.fail("the original doesn't decode", || f.name.clone());
        return;
    };
    let mut cut = cuts(&old, random);
    // The identity, in pieces.
    if len > 0 {
        let mut bounds = vec![0];
        bounds.extend_from_slice(&cut);
        bounds.push(len);
        let pieces = bounds
            .windows(2)
            .map(|w| Piece {
                old_start: w[0],
                new_start: w[0],
                len: w[1] - w[0],
            })
            .collect();
        match CodeMap::new(len, len, pieces).map(|m| rebuild(f, &m)) {
            Ok(Ok((records, lines))) if same_bytes(f, &records, lines.as_ref()) => {
                st.pieces_exact += 1;
            }
            Ok(Ok(_)) => st.fail("identity in pieces: different bytes", || f.name.clone()),
            Ok(Err(e)) => st.fail(format!("identity in pieces: {e}"), || f.name.clone()),
            Err(e) => st.fail(format!("identity in pieces: {e}"), || f.name.clone()),
        }
    }
    if len < 2 || permutations == 0 {
        return;
    }
    // Too many pieces make a slow check and no better one.
    while cut.len() > 400 {
        cut = cut.iter().copied().step_by(2).collect();
    }
    let old_answers = answers(&old);
    let old_groups = groups(&old);
    let mut moved = false;
    for _ in 0..permutations {
        let Some(map) = random_map(len, &cut, random) else {
            st.fail("a random map isn't a map", || f.name.clone());
            return;
        };
        let (records, lines) = match rebuild(f, &map) {
            Ok(x) => x,
            Err(e @ (rebuild::Error::Unsupported { .. } | rebuild::Error::Length { .. })) => {
                let reason = match &e {
                    rebuild::Error::Unsupported { kind, reason, .. } => {
                        format!("{}: {reason}", sk::name(*kind))
                    }
                    e => format!("{e}"),
                };
                *st.not_moved.entry(reason).or_default() += 1;
                return;
            }
            Err(e) => {
                st.fail(format!("moved: {e}"), || f.name.clone());
                return;
            }
        };
        moved = true;
        st.permutations += 1;
        st.widenings += records.widenings.len() as u64;
        st.def_range_splits += records
            .records
            .windows(2)
            .filter(|w| w[0].source == w[1].source && def_range_header(w[0].kind).is_some())
            .count() as u64;
        check_moved(
            f,
            &map,
            &records,
            lines.as_ref(),
            &old,
            &old_answers,
            &old_groups,
            st,
        );
    }
    st.moved_functions += u64::from(moved);
}

#[allow(clippy::too_many_arguments)]
fn check_moved(
    f: &Function<'_>,
    map: &CodeMap,
    records: &RebuiltFunction<'_>,
    lines: Option<&Lines>,
    old: &Decoded,
    old_answers: &[Answer],
    old_groups: &BTreeMap<u32, Vec<LineValue>>,
    st: &mut Stats,
) {
    let name = || f.name.clone();
    // Every record changed well-formed (one kept as it was may be of a
    // kind whose layout isn't known); annotations whole.
    for r in &records.records {
        let kept = f
            .records
            .get(r.source)
            .is_some_and(|o| o.kind == r.kind && o.data == &*r.body);
        if !kept && symbol_refs::fields(r.kind, &r.body, |_| {}).is_err() {
            st.fail(format!("moved: {} malformed", sk::name(r.kind)), name);
            return;
        }
        let at = match r.kind {
            sk::S_INLINESITE => 12,
            sk::S_INLINESITE2 => 16,
            _ => continue,
        };
        if r.body
            .get(at..)
            .is_none_or(|a| annotations::entries(a).is_err())
        {
            st.fail("moved: annotations don't read back", name);
            return;
        }
    }
    let new_view = rebuilt_view(records, &f.code_fields);
    let Some(new) = decode(&new_view, lines, f.inlinee_files) else {
        st.fail("moved: doesn't decode", name);
        return;
    };
    if new.len != map.new_len() {
        st.fail("moved: the procedure's length", name);
    }
    let debug = |o: u32| map.new_point(o).unwrap_or(o);
    if new.debug_range != (debug(old.debug_range.0), debug(old.debug_range.1)) {
        st.fail("moved: the debug start or end", name);
    }
    for (k, &o) in &old.points {
        if new.points.get(k) != Some(&map.new_point(o).unwrap_or(u32::MAX)) {
            st.fail("moved: a point in the code", name);
        }
    }
    let widened: Vec<usize> = records
        .widenings
        .iter()
        .filter_map(|w| {
            // The block's ordinal.
            let block = f.records[..w.record]
                .iter()
                .filter(|r| r.kind == sk::S_BLOCK32)
                .count();
            (f.records.get(w.record)?.kind == sk::S_BLOCK32).then_some(block)
        })
        .collect();
    let new_answers = answers(&new);
    let new_groups = groups(&new);
    st.bytes_checked += u64::from(map.new_len());
    for (n, a) in new_answers.iter().enumerate() {
        let n = n as u32;
        let (Some(before), continuing) = (
            map.old_byte(n, Inserted::Preceding),
            map.old_byte(n, Inserted::Continuing),
        ) else {
            st.fail("moved: a byte from nowhere", name);
            return;
        };
        let inserted = continuing != Some(before);
        let o = &old_answers[before as usize];
        let at = || format!("{} at new {n:#x} (old {before:#x})", f.name);
        let group = new_groups.get(&n);
        // An inserted byte starts no entry; a moved one starts what it
        // started, or, where a piece starts within a run, the entry that
        // has the code again (or, for code of no line after other code,
        // the hidden line).
        let old_group = old_groups.get(&before).filter(|_| !inserted);
        let groups_ok = match (group, old_group) {
            (None, None) => true,
            (Some(g), Some(og)) => g == og,
            (Some(g), None) if !inserted && g.len() == 1 => {
                Some(g[0]) == o.line || (hidden(g[0]) && o.line.is_none())
            }
            _ => false,
        };
        let blocks_ok = o.blocks.iter().all(|b| a.blocks.contains(b))
            && a.blocks
                .iter()
                .all(|b| o.blocks.contains(b) || widened.contains(b));
        // (After the function's end, only what holds over all of it.)
        let variables = continuing.map_or(&old.whole_variables[..], |c| {
            &old_answers[c as usize].variables[..]
        });
        let failure = if a.line != o.line {
            "line"
        } else if !groups_ok {
            "line entries starting there"
        } else if a.frames != o.frames {
            "inline frames"
        } else if !blocks_ok {
            "lexical blocks"
        } else if a.variables != variables {
            "variables"
        } else {
            continue;
        };
        if std::env::var_os("REBUILD_DEBUG").is_some() {
            eprintln!("{} {failure}: {:?}", at(), map.pieces());
            eprintln!("  want {o:?} {old_group:?} {variables:?}");
            eprintln!("  got  {a:?} {group:?}");
        }
        st.fail(format!("moved: {failure}"), at);
        return;
    }
}

// --- COFF objects ---

/// Checks each function of each `.debug$S` of the COFF object `data`, and
/// each section rebuilt whole.
pub fn check_object(data: &[u8], name: &str, permutations: usize, seed: u64, st: &mut Stats) {
    use turbonop_coff_object::ObjectFile;
    let Ok(object) = ObjectFile::parse(data) else {
        return;
    };
    st.objects += 1;
    let Some(types) = turbonop_coff::relocation::Types::of(object.machine()) else {
        return;
    };
    let mut random = Random::new(seed ^ fnv(name.as_bytes()));
    // Inlinees' files: clang lists them once, in the object's first
    // `.debug$S`.
    let mut inlinee_files: HashMap<u32, u32> = HashMap::new();
    for section in object.sections() {
        let at = section.pointer_to_raw_data.get() as usize;
        let size = section.size_of_raw_data.get() as usize;
        if object.section_name(section) != b".debug$S" {
            continue;
        }
        let Some(Ok(subsections)) = data.get(at..at + size).map(c13::section_subsections) else {
            continue;
        };
        for s in subsections {
            if s.kind == subsection::DEBUG_S_INLINEELINES
                && let Ok(l) = c13::InlineeLines::parse(s.data)
            {
                for e in l.entries {
                    inlinee_files.entry(e.inlinee).or_insert(e.file);
                }
            }
        }
    }
    for (si, section) in object.sections().iter().enumerate() {
        if object.section_name(section) != b".debug$S" {
            continue;
        }
        let at = section.pointer_to_raw_data.get() as usize;
        let size = section.size_of_raw_data.get() as usize;
        let Some(bytes) = data.get(at..at + size) else {
            continue;
        };
        let Ok(subsections) = c13::section_subsections(bytes) else {
            continue;
        };
        // SECREL relocations: the symbol each field is against.
        let secrel: HashMap<u32, u32> = object
            .relocations(section)
            .iter()
            .filter(|r| r.kind.get() == types.secrel())
            .map(|r| (r.virtual_address.get(), r.symbol_table_index.get()))
            .collect();
        let where_ = |what: &str| format!("{name} section {} {what}", si + 1);
        let mut lines_by_symbol: HashMap<u32, (u32, &[u8])> = HashMap::new();
        let mut procedures: Vec<(u32, usize, &[u8])> = Vec::new();
        let mut pos = 4u32;
        for s in &subsections {
            let data_at = pos + 8;
            match s.kind {
                subsection::DEBUG_S_LINES => {
                    if let Some(&sym) = secrel.get(&data_at) {
                        lines_by_symbol.insert(sym, (pos, s.data));
                    }
                }
                subsection::DEBUG_S_SYMBOLS => procedures.push((data_at, 0, s.data)),
                _ => {}
            }
            let len = s.data.len() as u32;
            pos = data_at + len + (len.wrapping_neg() & 3);
        }
        // The functions: each procedure's records, by its symbol.
        let mut moved = Vec::new();
        let mut maps = Vec::new();
        let mut in_code_at: HashMap<u32, bool> = HashMap::new();
        for &(data_at, _, sub) in &procedures {
            let Ok(records) = c13::symbol_records(sub) else {
                continue;
            };
            for (i, r) in records.iter().enumerate() {
                if !is_procedure(r.kind) {
                    continue;
                }
                let Some(end) = rebuild::function_end(&records, i) else {
                    st.fail("a procedure without its end", || where_(""));
                    continue;
                };
                let record_at = |r: &SymbolRecord<'_>| data_at + r.offset + 4;
                let symbol = secrel.get(&(record_at(r) + 28)).copied();
                let function = &records[i..end];
                let code_fields: Vec<Vec<u32>> = function
                    .iter()
                    .map(|fr| {
                        let mut v = Vec::new();
                        let _ = symbol_refs::fields(fr.kind, fr.data, |f| {
                            if let Field::Address { offset, .. } = f {
                                let s = secrel.get(&(record_at(fr) + offset)).copied();
                                if s.is_some() && s == symbol {
                                    v.push(offset);
                                }
                            }
                        });
                        v
                    })
                    .collect();
                for (fr, fields) in function.iter().zip(&code_fields) {
                    let _ = symbol_refs::fields(fr.kind, fr.data, |f| {
                        if let Field::Address { offset, .. } = f {
                            in_code_at.insert(record_at(fr) + offset, fields.contains(&offset));
                        }
                    });
                }
                let lines = symbol.and_then(|s| lines_by_symbol.get(&s));
                let parsed = lines.and_then(|&(_, b)| Lines::parse(b).ok().map(|l| (l, b)));
                let fname = where_(&format!(
                    "{}",
                    String::from_utf8_lossy(r.name().unwrap_or(b"?"))
                ));
                let f = Function {
                    name: fname,
                    records: function.to_vec(),
                    lines: parsed,
                    code_fields,
                    inlinee_files: &inlinee_files,
                };
                check_function(&f, permutations, &mut random, st);
                let len = u32_at(r.data, 12).unwrap_or(0);
                moved.push((record_at(r) - 4, lines.map(|l| l.0), len));
            }
        }
        // The section rebuilt whole: with identity maps, the same bytes; with
        // random ones, every relocation on a field that moved.
        st.sections += 1;
        for m in &moved {
            maps.push(CodeMap::identity(m.2));
        }
        let functions = |maps| moved_functions(&moved, maps);
        let in_code = |at: u32| in_code_at.get(&at).copied().unwrap_or(false);
        match rebuild::rebuild_debug_s(bytes, &functions(&maps), in_code, |i| {
            inlinee_files.get(&i).copied()
        }) {
            Ok(r) if r.bytes == bytes => st.sections_identical += 1,
            Ok(_) => st.fail("section: identity gives other bytes", || where_("")),
            Err(e) => st.fail(format!("section: identity: {e}"), || where_("")),
        }
        if permutations == 0 {
            continue;
        }
        let maps: Vec<CodeMap> = moved
            .iter()
            .map(|m| {
                let cut: Vec<u32> = (0..4)
                    .map(|_| random.below(u64::from(m.2)) as u32)
                    .filter(|&c| c > 0)
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect();
                random_map(m.2, &cut, &mut random).unwrap_or_else(|| CodeMap::identity(m.2))
            })
            .collect();
        match rebuild::rebuild_debug_s(bytes, &functions(&maps), in_code, |i| {
            inlinee_files.get(&i).copied()
        }) {
            Ok(r) => {
                let moves: HashMap<u32, Vec<u32>> =
                    r.field_moves.iter().fold(HashMap::new(), |mut m, f| {
                        m.entry(f.old).or_default().push(f.new);
                        m
                    });
                for reloc in object.relocations(section) {
                    if !moves.contains_key(&reloc.virtual_address.get()) {
                        st.fail("section: a relocation on no field", || {
                            where_(&format!("at {:#x}", reloc.virtual_address.get()))
                        });
                    }
                }
                if c13::section_subsections(&r.bytes).map(|subs| {
                    subs.iter()
                        .all(|s| c13::fields(s.kind, s.data, |_| {}).is_ok())
                }) != Ok(true)
                {
                    st.fail("section: moved doesn't read", || where_(""));
                }
            }
            Err(rebuild::Error::Unsupported { .. } | rebuild::Error::Length { .. }) => {}
            Err(e) => st.fail(format!("section: moved: {e}"), || where_("")),
        }
    }
}

// --- PDBs ---

/// Checks each function of each module of the PDB `data`, and each
/// module's symbols rebuilt whole.
pub fn check_pdb(data: &[u8], name: &str, permutations: usize, seed: u64, st: &mut Stats) {
    let Ok(pdb) = turbonop_pdb::Pdb::parse(data) else {
        return;
    };
    let Ok(dbi) = pdb.dbi() else {
        return;
    };
    st.pdbs += 1;
    let mut random = Random::new(seed ^ fnv(name.as_bytes()));
    for module in dbi.modules() {
        let Ok(Some(stream)) = pdb.module_stream(module) else {
            continue;
        };
        st.modules += 1;
        let symbols = stream.symbol_bytes();
        let Ok(records) = c13::symbol_records(symbols) else {
            st.fail("module symbols don't read", || name.to_string());
            continue;
        };
        let mut inlinee_files: HashMap<u32, u32> = HashMap::new();
        // Line tables by their code: functions folded together (/OPT:ICF)
        // share an address, so the length tells them apart.
        let mut lines_at: HashMap<(u16, u32, u32), &[u8]> = HashMap::new();
        for (kind, body) in stream.subsections() {
            match kind {
                subsection::DEBUG_S_INLINEELINES => {
                    if let Ok(l) = c13::InlineeLines::parse(body) {
                        for e in l.entries {
                            inlinee_files.entry(e.inlinee).or_insert(e.file);
                        }
                    }
                }
                subsection::DEBUG_S_LINES => {
                    if let (Some(o), Some(s), Some(n)) =
                        (u32_at(body, 0), u16_at(body, 4), u32_at(body, 8))
                    {
                        lines_at.insert((s, o, n), body);
                    }
                }
                _ => {}
            }
        }
        let module_name = String::from_utf8_lossy(module.name).into_owned();
        let mut moved = Vec::new();
        let mut in_code_at: HashMap<u32, bool> = HashMap::new();
        for (i, r) in records.iter().enumerate() {
            if !is_procedure(r.kind) {
                continue;
            }
            let Some(end) = rebuild::function_end(&records, i) else {
                continue;
            };
            let (Some(len), Some(offset), Some(segment)) =
                (u32_at(r.data, 12), u32_at(r.data, 28), u16_at(r.data, 32))
            else {
                continue;
            };
            let function = &records[i..end];
            // In the code: in its section, from its start to its end.
            let code_fields: Vec<Vec<u32>> = function
                .iter()
                .map(|fr| {
                    let mut v = Vec::new();
                    let _ = symbol_refs::fields(fr.kind, fr.data, |f| {
                        if let Field::Address { offset: o, section } = f {
                            let value = u32_at(fr.data, o as usize);
                            let s = u16_at(fr.data, section as usize);
                            if s == Some(segment)
                                && value.is_some_and(|v| v >= offset && v - offset <= len)
                            {
                                v.push(o);
                            }
                        }
                    });
                    v
                })
                .collect();
            for (fr, fields) in function.iter().zip(&code_fields) {
                let _ = symbol_refs::fields(fr.kind, fr.data, |f| {
                    if let Field::Address { offset: o, .. } = f {
                        in_code_at.insert(fr.offset + 4 + o, fields.contains(&o));
                    }
                });
            }
            let lines = lines_at
                .get(&(segment, offset, len))
                .and_then(|b| Lines::parse(b).ok().map(|l| (l, *b)));
            let f = Function {
                name: format!(
                    "{name} {module_name} {}",
                    String::from_utf8_lossy(r.name().unwrap_or(b"?"))
                ),
                records: function.to_vec(),
                lines,
                code_fields,
                inlinee_files: &inlinee_files,
            };
            check_function(&f, permutations, &mut random, st);
            moved.push((r.offset, len));
        }
        // The module's symbols rebuilt whole, with identity maps.
        st.sections += 1;
        let maps: Vec<CodeMap> = moved.iter().map(|m| CodeMap::identity(m.1)).collect();
        let functions: Vec<rebuild::MovedFunction<'_>> = moved
            .iter()
            .zip(&maps)
            .map(|(m, map)| rebuild::MovedFunction {
                procedure: m.0,
                lines: None,
                map,
            })
            .collect();
        let rebuilt = rebuild::rebuild_symbols(
            symbols,
            4,
            4,
            &functions,
            |at| in_code_at.get(&at).copied().unwrap_or(false),
            |i| inlinee_files.get(&i).copied(),
        );
        match rebuilt {
            Ok(r) if r.bytes == symbols => st.sections_identical += 1,
            Ok(_) => st.fail("module: identity gives other bytes", || {
                format!("{name} {module_name}")
            }),
            Err(e) => st.fail(format!("module: identity: {e}"), || {
                format!("{name} {module_name}")
            }),
        }
    }
}

/// Prints the counts and the failures.
pub fn report(st: &Stats) {
    println!(
        "{} objects, {} PDBs ({} modules); {} sections or modules' symbols, {} rebuilt the same by identity maps",
        st.objects, st.pdbs, st.modules, st.sections, st.sections_identical
    );
    println!(
        "{} functions ({} with lines): the identity gives {} back byte for byte; in pieces, {}",
        st.functions, st.functions_with_lines, st.identity_exact, st.pieces_exact
    );
    for (style, (same, all)) in &st.reencoded {
        println!("inline sites re-encoded ({style}): {same} of {all} the same bytes");
    }
    println!(
        "moved: {} functions, {} permutations, {} bytes checked; {} blocks widened, {} def-ranges split",
        st.moved_functions, st.permutations, st.bytes_checked, st.widenings, st.def_range_splits
    );
    for (why, n) in &st.not_moved {
        println!("not moved: {n} functions: {why}");
    }
    for (class, (n, examples)) in &st.failures {
        println!("FAILED {n}: {class}");
        for e in examples {
            println!("    {e}");
        }
    }
}

/// FNV-1a: a name's seed.
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xCBF2_9CE4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3)
    })
}

/// Functions (procedure, lines, length) with their maps.
fn moved_functions<'m>(
    moved: &[(u32, Option<u32>, u32)],
    maps: &'m [CodeMap],
) -> Vec<rebuild::MovedFunction<'m>> {
    moved
        .iter()
        .zip(maps)
        .map(|(m, map)| rebuild::MovedFunction {
            procedure: m.0,
            lines: m.1,
            map,
        })
        .collect()
}

/// Whether a line entry is of the hidden line (code of no source line).
fn hidden(v: LineValue) -> bool {
    v.1 & 0x00FF_FFFF == rebuild::HIDDEN_LINE
}
