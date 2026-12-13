//! Merging CodeView type and id records from many sources (objects'
//! `.debug$T`, and type server PDBs for `/Zi`) into one TPI and one IPI,
//! on every core.
//!
//! The approach is lld's GHASH: each record's hash covers its bytes and,
//! in place of each index it holds, the hash of the record that index
//! names, so that two records are the same exactly when their hashes are
//! (128 bits: a collision is far less likely than a cosmic ray). Each
//! source hashes its records in order (a record only refers to earlier
//! ones) and the sources hash in parallel. The hashes are then binned by
//! shard; each shard, on its own thread, keeps a hash's first occurrence
//! in (source, record) order; the winners, sorted into that order, are
//! numbered from 0x1000; and the records are rewritten with their indices
//! renumbered, in parallel, into the streams' buffers.

use turbonop_codeview::type_refs::{self, Ref};

/// Id records' kinds (they go in the IPI).
pub fn is_id_kind(kind: u16) -> bool {
    (0x1601..=0x1607).contains(&kind)
}

/// Kinds that are dropped: they describe how types were stored, not types
/// (`LF_ENDPRECOMP`, `LF_TYPESERVER2`, `LF_TYPESERVER`, `LF_PRECOMP`).
fn is_dropped_kind(kind: u16) -> bool {
    matches!(kind, 0x0014 | 0x1515 | 0x1501 | 0x1509)
}

/// Where type records come from.
pub enum Source<'a> {
    /// An object's records (whole records: length, kind, body), in one
    /// index space from 0x1000 (for `/Yu`, the precompiled header's first).
    Object(ObjectRecords<'a>),
    /// A `/Yu` object's records as [`Source::Object`]'s, its precompiled
    /// header's (the first `n` of `head`) not copied: one list for all the
    /// header's users, then its own (`own`).
    Prefixed {
        head: std::sync::Arc<[&'a [u8]]>,
        n: usize,
        own: ObjectRecords<'a>,
    },
    /// A type server's (a PDB's) TPI and IPI records.
    Pdb {
        /// TPI records.
        types: Records<'a>,
        /// IPI records.
        ids: Records<'a>,
        /// Its `/names` (what its `LF_UDT_MOD_SRC_LINE` records name).
        names: Option<turbonop_pdb::StringTable<'a>>,
    },
    /// A PDB whose records are written already (an incremental link's last
    /// one, appended to): how many types and ids, known by their hashes
    /// alone ([`Prehashed::from_hashes`]). Numbered first, its records
    /// keep their indices; none of them is emitted (see
    /// [`Merged::known`]).
    Known { types: u32, ids: u32 },
}

/// A PDB's type or id records, whole: slices, or packed (the PDB's file
/// and where each record is: 4 bytes a record rather than 16).
pub enum Records<'a> {
    Slices(Vec<&'a [u8]>),
    Packed {
        file: &'a [u8],
        records: turbonop_pdb::tpi::PackedRecords,
    },
}

impl Records<'_> {
    /// How many records.
    pub fn len(&self) -> usize {
        match self {
            Records::Slices(v) => v.len(),
            Records::Packed { records, .. } => records.len(),
        }
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Record `i`, whole.
    pub fn get(&self, i: usize) -> Option<&[u8]> {
        match self {
            Records::Slices(v) => v.get(i).copied(),
            Records::Packed { file, records } => records.get(file, i),
        }
    }

    /// The records, in order.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.len()).map_while(|i| self.get(i))
    }
}

/// An object's type records, whole: slices, or packed (its `.debug$T`
/// section's bytes and where each record starts: 4 bytes a record rather
/// than 16; a link's objects have tens of millions).
#[derive(Clone, Debug)]
pub enum ObjectRecords<'a> {
    Slices(Vec<&'a [u8]>),
    /// `hashes`: clang's of them (its `.debug$H`'s, 8 bytes a record;
    /// empty if it has none: see [`ObjectRecords::with_global_hashes`]);
    /// `flags`, with them, each record's ([`ID`], [`DROPPED`]).
    Packed {
        data: &'a [u8],
        starts: Vec<u32>,
        hashes: &'a [u8],
        flags: Vec<u8>,
    },
}

impl Default for ObjectRecords<'_> {
    fn default() -> Self {
        ObjectRecords::Slices(Vec::new())
    }
}

impl<'a> ObjectRecords<'a> {
    /// A `.debug$T` (or `.debug$P`) section's records (`data`, its
    /// signature first: 4), packed: those that fit, in order; none if the
    /// signature isn't 4.
    pub fn of_section(data: &'a [u8]) -> ObjectRecords<'a> {
        let signed =
            data.len() >= 4 && u32::from_le_bytes([data[0], data[1], data[2], data[3]]) == 4;
        // Each record's start, in turn, while they fit.
        let starts = || {
            let mut at = if signed { 4usize } else { data.len() };
            std::iter::from_fn(move || {
                let len = usize::from(u16::from_le_bytes([*data.get(at)?, *data.get(at + 1)?]));
                let end = at + 2 + len;
                if at + 4 > data.len() || len < 2 || end > data.len() {
                    return None;
                }
                Some(crate::n32(std::mem::replace(&mut at, end)))
            })
        };
        // (Counted first: one allocation, of the size, not one doubling
        // after another; the second pass reads what the first brought in.)
        let mut out = Vec::with_capacity(starts().count());
        out.extend(starts());
        ObjectRecords::Packed {
            data,
            starts: out,
            hashes: &[],
            flags: Vec::new(),
        }
    }

    /// The records with clang's hashes of them: `section`, the object's
    /// `.debug$H`, if it is BLAKE3's and has one for each record (else
    /// they're hashed as others are: the same hashes).
    #[must_use]
    ///
    /// (Each record's flags found now, as its kind is read where its start
    /// was just found, while the section is in the cache: not read again
    /// by the merge, which then reads none of the records to hash them.)
    pub fn with_global_hashes(mut self, section: &'a [u8]) -> ObjectRecords<'a> {
        if let ObjectRecords::Packed {
            data,
            starts,
            hashes,
            flags,
        } = &mut self
            && let Some(h) = crate::ghash::of_section(section)
            && h.len() == starts.len() * 8
        {
            *hashes = h;
            *flags = starts
                .iter()
                .map(|&at| {
                    let at = at as usize;
                    flags_of(u16::from_le_bytes([data[at + 2], data[at + 3]]))
                })
                .collect();
        }
        self
    }

    /// Whether the records came with clang's hashes
    /// ([`ObjectRecords::with_global_hashes`]).
    pub fn has_global_hashes(&self) -> bool {
        self.global_hashes().is_some()
    }

    /// Clang's hashes of the records ([`ObjectRecords::with_global_hashes`]),
    /// and their flags, if they came with them.
    fn global_hashes(&self) -> Option<(&'a [u8], &[u8])> {
        match self {
            ObjectRecords::Packed { hashes, flags, .. } if !hashes.is_empty() => {
                Some((hashes, flags))
            }
            _ => None,
        }
    }

    /// The records but the first (an `LF_PRECOMP`, say), as they are: packed
    /// ones still packed, with their hashes and flags, not listed again.
    #[must_use]
    pub fn skip_first(mut self) -> ObjectRecords<'a> {
        match &mut self {
            ObjectRecords::Slices(v) => {
                if !v.is_empty() {
                    v.remove(0);
                }
            }
            ObjectRecords::Packed {
                starts,
                hashes,
                flags,
                ..
            } => {
                if !starts.is_empty() {
                    starts.remove(0);
                    if !hashes.is_empty() {
                        *hashes = &hashes[8..];
                        flags.remove(0);
                    }
                }
            }
        }
        self
    }

    /// How many records.
    pub fn len(&self) -> usize {
        match self {
            ObjectRecords::Slices(v) => v.len(),
            ObjectRecords::Packed { starts, .. } => starts.len(),
        }
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Record `i`, whole.
    #[inline]
    pub fn get(&self, i: usize) -> Option<&'a [u8]> {
        match self {
            ObjectRecords::Slices(v) => v.get(i).copied(),
            ObjectRecords::Packed { data, starts, .. } => {
                let at = *starts.get(i)? as usize;
                let len = usize::from(u16::from_le_bytes([*data.get(at)?, *data.get(at + 1)?])) + 2;
                data.get(at..at + len)
            }
        }
    }

    /// The records, in order.
    pub fn iter(&self) -> ObjectRecordsIter<'_, 'a> {
        match self {
            ObjectRecords::Slices(v) => ObjectRecordsIter::Slices(v.iter()),
            ObjectRecords::Packed { data, starts, .. } => ObjectRecordsIter::Packed {
                data,
                starts: starts.iter(),
            },
        }
    }
}

/// [`ObjectRecords::iter`]'s iterator.
pub enum ObjectRecordsIter<'s, 'a> {
    Slices(std::slice::Iter<'s, &'a [u8]>),
    Packed {
        data: &'a [u8],
        starts: std::slice::Iter<'s, u32>,
    },
}

impl<'a> Iterator for ObjectRecordsIter<'_, 'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<&'a [u8]> {
        match self {
            ObjectRecordsIter::Slices(i) => i.next().copied(),
            ObjectRecordsIter::Packed { data, starts } => {
                let at = *starts.next()? as usize;
                // (Each start found where a whole record was: it fits.)
                let len = usize::from(u16::from_le_bytes([data[at], data[at + 1]])) + 2;
                Some(&data[at..at + len])
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            ObjectRecordsIter::Slices(i) => i.size_hint(),
            ObjectRecordsIter::Packed { starts, .. } => starts.size_hint(),
        }
    }

    fn nth(&mut self, n: usize) -> Option<&'a [u8]> {
        match self {
            ObjectRecordsIter::Slices(i) => i.nth(n).copied(),
            ObjectRecordsIter::Packed { starts, .. } => {
                if n > 0 {
                    starts.nth(n - 1)?;
                }
                self.next()
            }
        }
    }
}

impl ExactSizeIterator for ObjectRecordsIter<'_, '_> {}

impl<'a> FromIterator<&'a [u8]> for ObjectRecords<'a> {
    fn from_iter<I: IntoIterator<Item = &'a [u8]>>(records: I) -> Self {
        ObjectRecords::Slices(records.into_iter().collect())
    }
}

impl<'a> From<Vec<&'a [u8]>> for ObjectRecords<'a> {
    fn from(records: Vec<&'a [u8]>) -> Self {
        ObjectRecords::Slices(records)
    }
}

impl<'a> FromIterator<&'a [u8]> for Records<'a> {
    fn from_iter<I: IntoIterator<Item = &'a [u8]>>(records: I) -> Self {
        Records::Slices(records.into_iter().collect())
    }
}

/// A source's new indices.
#[derive(Clone, Debug, Default)]
pub struct IndexMap {
    /// For an object, every record's (but its [`IndexMap::prefix`]'s); for
    /// a PDB, its TPI records'.
    pub types: Vec<u32>,
    /// For a PDB, its IPI records' (empty for an object).
    pub ids: Vec<u32>,
    /// For an object, whether each record is an id (its new index the
    /// IPI's).
    pub is_id: Vec<bool>,
    /// Why the source's records couldn't be merged, if they couldn't (its
    /// symbols' indices are then all 0, `T_NOTYPE`).
    pub error: Option<String>,
    /// For an object whose first records are a precompiled header's merged
    /// once ([`Prehashed::with_shared_prefix`]): their indices, one list
    /// for all the header's users; `types` and `is_id` the rest's.
    pub prefix: Option<std::sync::Arc<Prefix>>,
}

/// A shared prefix's records' new indices (see [`IndexMap::prefix`]).
#[derive(Clone, Debug, Default)]
pub struct Prefix {
    pub types: Vec<u32>,
    pub is_id: Vec<bool>,
    /// The source whose first records they are (by place).
    pub from: usize,
}

impl IndexMap {
    /// The new index of `ti` (an index into the source's types, or its ids
    /// if `id`, for a PDB source).
    pub fn map(&self, ti: u32, id: bool) -> u32 {
        if ti < 0x1000 {
            return ti;
        }
        let local = (ti - 0x1000) as usize;
        if let Some(p) = &self.prefix {
            return match p.types.get(local) {
                Some(&v) => v,
                None => self.types.get(local - p.types.len()).copied().unwrap_or(0),
            };
        }
        let table = if id && !self.ids.is_empty() {
            &self.ids
        } else {
            &self.types
        };
        table.get(local).copied().unwrap_or(0)
    }

    /// An object's record `local`'s new index and whether it's an id.
    fn index_at(&self, local: usize) -> Option<(bool, u32)> {
        match &self.prefix {
            Some(p) if local < p.types.len() => Some((p.is_id[local], p.types[local])),
            Some(p) => {
                let i = local - p.types.len();
                Some((*self.is_id.get(i)?, *self.types.get(i)?))
            }
            None => Some((*self.is_id.get(local)?, *self.types.get(local)?)),
        }
    }
}

/// A merged stream: records (each 4-byte aligned), each one's offset, and
/// each one's TPI hash.
#[derive(Debug, Default)]
pub struct Stream {
    /// The records.
    pub records: Vec<u8>,
    /// Each record's offset.
    pub offsets: Vec<u32>,
    /// Each record's hash ([`crate::streams::type_hash`]).
    pub hashes: Vec<u32>,
    /// Each record's source (the first that has it).
    pub sources: Vec<u32>,
}

/// The merge's result.
#[derive(Debug, Default)]
pub struct Merged {
    /// The TPI's records.
    pub types: Stream,
    /// The IPI's records.
    pub ids: Stream,
    /// Each source's new indices.
    pub maps: Vec<IndexMap>,
    /// The kept UDTs' source lines (one each), for the linker to write as
    /// `LF_UDT_MOD_SRC_LINE`: the UDT, its file's name (where it is in
    /// [`Merged::src_names`]), its line, and the source.
    pub src_lines: Vec<(u32, std::ops::Range<u32>, u32, u32)>,
    /// The source lines' file names, one after another (not a copy of each
    /// on its own: two million on chrome.dll).
    pub src_names: Vec<u8>,
    /// Each kept type's and id's hash, in order (the TPI's, the IPI's): a
    /// next merge's [`Prehashed::from_hashes`] for this one's PDB (empty if not
    /// kept: [`prepare_inputs_keeping`]).
    pub hashes: [Vec<u128>; 2],
    /// How many of the types and ids (first) a [`Source::Known`] has: not
    /// in `types` and `ids`, which hold the records after them.
    pub known: [u32; 2],
    /// The types' tags' names, by hash.
    pub tags: TypeTags,
}

/// Each merged type's tag name's hash ([`name_hash`]; the name up to its
/// NUL): where it is in `hashes` (`u32::MAX` for a type that isn't a tag,
/// or whose name has no end). Found as the records are made, so that they
/// needn't be read again (they may not be held: [`RecordsOut`]); hashes,
/// not the names (chrome.dll's tags' names take 845 MB).
#[derive(Debug, Default)]
pub struct TypeTags {
    pub at: Vec<u32>,
    pub hashes: Vec<u128>,
}

impl TypeTags {
    /// Type `i`'s (counted from the merge's first) tag name's hash, if it
    /// is a tag.
    pub fn of(&self, i: usize) -> Option<u128> {
        match self.at.get(i) {
            Some(&at) if at != u32::MAX => self.hashes.get(at as usize).copied(),
            _ => None,
        }
    }

    /// The table, from runs of (type, hash), each in order.
    fn from_runs(n: usize, mut runs: Vec<Vec<(u32, u128)>>) -> TypeTags {
        runs.retain(|r| !r.is_empty());
        runs.sort_unstable_by_key(|r| r[0].0);
        let mut at = vec![u32::MAX; n];
        let mut hashes = Vec::with_capacity(runs.iter().map(Vec::len).sum());
        for (i, h) in runs.into_iter().flatten() {
            at[i as usize] = crate::n32(hashes.len());
            hashes.push(h);
        }
        TypeTags { at, hashes }
    }
}

/// A record's tag name's hash, if it is a tag with a name.
fn tag_hash(record: &[u8]) -> Option<u128> {
    let (_, rest) = crate::streams::tag_props_and_rest(record)?;
    Some(name_hash(&rest[..rest.iter().position(|&b| b == 0)?]))
}

/// Where a merge's type records (the TPI's) go as they are made, not held
/// ([`Prepared::finish_claiming_into`]): a PDB's file, say.
pub trait RecordsOut: Sync {
    /// The records: `len` bytes, each at its offset in `offsets`;
    /// `fill(from, dst)` makes those at `from` (an offset among them, any)
    /// into `dst` (no further than `len`), on any thread.
    fn records(&self, len: usize, offsets: &[u32], fill: &(dyn Fn(usize, &mut [u8]) + Sync));
}

/// The hash a merge keys records by: one for all of its sources. Records
/// alike hash alike either way: the merge's order, and its output, are
/// the same.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TypeHash {
    /// Ours: 128 bits, two lanes of folded multiplies; fast to make.
    #[default]
    Folded,
    /// Clang's global type hashes ([`crate::ghash`]; 64 bits, widened):
    /// an object's `.debug$H` taken as it is, not made again. BLAKE3's,
    /// slower to make than ours: for links whose records mostly come with
    /// them.
    Global,
}

impl TypeHash {
    /// The hash for a merge whose objects' records are `with` those that
    /// came with clang's hashes and `without` the others: clang's where at
    /// least three in four did (each of the rest made, at BLAKE3's cost).
    pub fn for_records(with: usize, without: usize) -> TypeHash {
        if with > 0 && with >= without.saturating_mul(3) {
            TypeHash::Global
        } else {
            TypeHash::Folded
        }
    }
}

/// A 128-bit hash, two lanes of folded multiplies.
#[derive(Clone, Copy)]
struct Hasher {
    a: u64,
    b: u64,
}

const K: [u64; 4] = [
    0x9E37_79B9_7F4A_7C15,
    0xC2B2_AE3D_27D4_EB4F,
    0x1656_67B1_9E37_79F9,
    0xD6E8_FEB8_6659_FD93,
];

fn fold(x: u64, y: u64) -> u64 {
    let p = u128::from(x) * u128::from(y);
    crate::lo(p) ^ crate::hi(p)
}

impl Hasher {
    fn new(kind: u16, len: usize) -> Hasher {
        let s = u64::from(kind) | ((len as u64) << 16);
        Hasher {
            a: fold(s ^ K[0], K[1]),
            b: fold(s ^ K[2], K[3]),
        }
    }

    fn word(&mut self, w: u64) {
        self.a = fold(self.a ^ w, K[1]);
        self.b = fold(self.b ^ w.rotate_left(29), K[3]);
    }

    fn bytes(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks::<8>();
        for w in words {
            self.word(u64::from_le_bytes(*w));
        }
        if !rest.is_empty() {
            let mut last = [0u8; 8];
            last[..rest.len()].copy_from_slice(rest);
            self.word(u64::from_le_bytes(last) ^ (rest.len() as u64) << 59);
        }
    }

    fn finish(self) -> u128 {
        let a = fold(self.a ^ K[2], self.b ^ K[0]);
        let b = fold(self.b ^ K[1], self.a ^ K[3]);
        (u128::from(a) << 64) | u128::from(b)
    }
}

/// A name's 128-bit hash (its bytes', as the merge hashes a record's): two
/// names alike hash alike, and two that differ, as unlikely to hash alike
/// as two records the merge takes for one.
pub fn name_hash(name: &[u8]) -> u128 {
    let mut h = Hasher::new(0, name.len());
    h.bytes(name);
    h.finish()
}

/// A record's hash as the merge keeps it: clang's (its global type
/// hash, [`crate::ghash`]: the low half, so that a `.debug$H`'s are taken
/// as they are), and a mix of it (the high half, the tables' hash and
/// shard: clang's are BLAKE3's, but evenly spread whatever made them).
fn widened(global: u64) -> u128 {
    let p = u128::from(global ^ 0x9E37_79B9_7F4A_7C15) * u128::from(0xC2B2_AE3D_27D4_EB4F_u64);
    (u128::from(crate::lo(p) ^ crate::hi(p)) << 64) | u128::from(global)
}

/// One record's hash, of `kind`: its kind, its bytes, and in place of
/// each index its target's hash (`hash_of`: the hash of a non-simple
/// index's record).
fn record_hash(
    record: &[u8],
    refs: &mut Vec<Ref>,
    hash_of: impl Fn(u32, bool) -> Option<u128>,
    kind: TypeHash,
) -> Result<u128, String> {
    match kind {
        TypeHash::Folded => folded_hash(record, refs, hash_of),
        TypeHash::Global => global_hash(record, refs, hash_of),
    }
}

/// One record's [`TypeHash::Global`] hash ([`widened`] clang's).
fn global_hash(
    record: &[u8],
    refs: &mut Vec<Ref>,
    hash_of: impl Fn(u32, bool) -> Option<u128>,
) -> Result<u128, String> {
    let global = crate::ghash::record(record, refs, |ti, id| hash_of(ti, id).map(crate::lo))?;
    global.map(widened).ok_or_else(|| {
        let kind = u16::from_le_bytes([record[2], record[3]]);
        format!("a type record (kind {kind:#06x}) refers to a record not before it")
    })
}

/// One record's [`TypeHash::Folded`] hash: its kind, its bytes, and in place of each index
/// its target's hash (`hash_of`: the hash of a non-simple index's record).
fn folded_hash(
    record: &[u8],
    refs: &mut Vec<Ref>,
    hash_of: impl Fn(u32, bool) -> Option<u128>,
) -> Result<u128, String> {
    if record.len() < 4 {
        return Err("a truncated type record".into());
    }
    let kind = u16::from_le_bytes([record[2], record[3]]);
    let body = &record[4..];
    refs.clear();
    type_refs::refs(kind, body, refs).map_err(|e| e.to_string())?;
    let mut h = Hasher::new(kind, body.len());
    let mut at = 0usize;
    for r in refs.iter() {
        let o = r.offset as usize;
        h.bytes(&body[at..o]);
        let ti = u32::from_le_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]);
        if ti < 0x1000 {
            h.word(u64::from(ti) | (1 << 63));
        } else {
            let t = hash_of(ti, r.id).ok_or_else(|| {
                format!("a type record (kind {kind:#06x}) refers to {ti:#x}, not an earlier record")
            })?;
            h.word(crate::hi(t));
            h.word(crate::lo(t));
        }
        at = o + 4;
    }
    h.bytes(&body[at..]);
    Ok(h.finish())
}

/// A table of records' hashes, and each one's flags ([`ID`], [`DROPPED`]),
/// apart (a hash and its flags together would take 32 bytes, padded).
#[derive(Default)]
struct HashedTable {
    /// Each record's hash and flags, but the first `skipped`'s.
    hashes: Vec<u128>,
    flags: Vec<u8>,
    /// How many first records have neither here: another source's (see
    /// [`Prehashed::with_shared_prefix`]).
    skipped: usize,
}

/// The record is an id (it goes in the IPI).
const ID: u8 = 1;
/// The record is dropped (it describes how types were stored).
const DROPPED: u8 = 2;

impl HashedTable {
    fn with_capacity(n: usize) -> HashedTable {
        HashedTable {
            hashes: Vec::with_capacity(n),
            flags: Vec::with_capacity(n),
            skipped: 0,
        }
    }

    fn push(&mut self, hash: u128, flags: u8) {
        self.hashes.push(hash);
        self.flags.push(flags);
    }

    /// `records`' hashes and flags added, at once.
    fn extend_from(&mut self, records: &[(u128, u8)]) {
        self.hashes.extend(records.iter().map(|r| r.0));
        self.flags.extend(records.iter().map(|r| r.1));
    }

    fn len(&self) -> usize {
        self.skipped + self.flags.len()
    }

    /// Record `i`'s flags (0 for one skipped).
    fn flags_at(&self, i: usize) -> u8 {
        i.checked_sub(self.skipped)
            .and_then(|i| self.flags.get(i))
            .copied()
            .unwrap_or(0)
    }

    /// The hash of the record at `ti` (a type index), unless it is dropped.
    fn hash_of(&self, ti: u32) -> Option<u128> {
        let i = ((ti - 0x1000) as usize).checked_sub(self.skipped)?;
        let h = *self.hashes.get(i)?;
        (self.flags.get(i)? & DROPPED == 0).then_some(h)
    }
}

/// A source's records' hashes: its types (or every record, for an object)
/// and its ids.
type HashedSource = (HashedTable, HashedTable);

/// Record `i` of an object's source (a [`Source::Object`] or
/// [`Source::Prefixed`]); `None` for another source's.
fn object_record<'a>(source: &Source<'a>, i: usize) -> Option<&'a [u8]> {
    match source {
        Source::Object(r) => r.get(i),
        Source::Prefixed { head, n, own } => {
            if i < *n {
                head.get(i).copied()
            } else {
                own.get(i - n)
            }
        }
        _ => None,
    }
}

/// Each map whose source's first records are another's (a precompiled
/// header's users': see [`Prehashed::with_shared_prefix`]) given that
/// source's indices of them: one list for each header, made from its map
/// as it is now.
fn share_prefixes(maps: &mut [IndexMap], pre: &[Option<&Prehashed<'_>>]) {
    let mut made: turbonop_hash::Map<(usize, usize), std::sync::Arc<Prefix>> =
        turbonop_hash::Map::default();
    for s in 0..maps.len() {
        let Some((f, n)) = pre.get(s).copied().flatten().and_then(|p| p.prefix_from) else {
            continue;
        };
        let p = made
            .entry((f, n))
            .or_insert_with(|| {
                let from = &maps[f];
                let n = n.min(from.types.len()).min(from.is_id.len());
                std::sync::Arc::new(Prefix {
                    types: from.types[..n].to_vec(),
                    is_id: from.is_id[..n].to_vec(),
                    from: f,
                })
            })
            .clone();
        maps[s].prefix = Some(p);
    }
}

/// Hashes a source's records (or says why they can't be), by `kind`.
fn hash_source(source: &Source<'_>, kind: TypeHash) -> Result<HashedSource, String> {
    let mut refs = Vec::new();
    match source {
        Source::Prefixed { .. } => {
            Err("a precompiled header's user comes with its header's hashes".to_owned())
        }
        Source::Object(records) => {
            let mut out = HashedTable::with_capacity(records.len());
            match records.global_hashes().filter(|_| kind == TypeHash::Global) {
                Some((hashes, flags)) => {
                    take_object_hashes(records, hashes, flags, &mut out, &mut refs)?;
                }
                None => hash_object(records.iter(), &mut out, &mut refs, kind)?,
            }
            Ok((out, HashedTable::default()))
        }
        Source::Known { .. } => Err("a known PDB's records come with their hashes".to_owned()),
        Source::Pdb { types, ids, .. } => {
            let mut t = HashedTable::with_capacity(types.len());
            for r in types.iter() {
                let hash = record_hash(r, &mut refs, |ti, _| t.hash_of(ti), kind)?;
                t.push(hash, 0);
            }
            let mut d = HashedTable::with_capacity(ids.len());
            for r in ids.iter() {
                let hash = record_hash(
                    r,
                    &mut refs,
                    |ti, id| if id { d.hash_of(ti) } else { t.hash_of(ti) },
                    kind,
                )?;
                d.push(hash, ID);
            }
            Ok((t, d))
        }
    }
}

/// [`hash_source`], but an object's that came with clang's hashes, all
/// of them (none zero), not taken yet: its table's flags alone, and the
/// hashes (its `.debug$H`'s), for [`bin_run`] to take as it bins them.
fn hash_source_deferred<'a>(
    source: &Source<'a>,
    kind: TypeHash,
) -> (Result<HashedSource, String>, Option<&'a [u8]>) {
    if let Source::Object(records) = source
        && kind == TypeHash::Global
        && let Some((hashes, flags)) = records.global_hashes()
        && hashes
            .as_chunks::<8>()
            .0
            .iter()
            .zip(flags)
            .all(|(h, &f)| f & DROPPED != 0 || *h != [0; 8])
    {
        let table = HashedTable {
            hashes: Vec::new(),
            flags: flags.to_vec(),
            skipped: 0,
        };
        return (Ok((table, HashedTable::default())), Some(hashes));
    }
    (hash_source(source, kind), None)
}

/// An object's `records` hashed in order onto `out` (which may hold the
/// hashes of records before them: a precompiled header's), by `kind`.
fn hash_object<'r>(
    records: impl IntoIterator<Item = &'r [u8]>,
    out: &mut HashedTable,
    refs: &mut Vec<Ref>,
    hashing: TypeHash,
) -> Result<(), String> {
    for r in records {
        let kind = if r.len() >= 4 {
            u16::from_le_bytes([r[2], r[3]])
        } else {
            0
        };
        if is_dropped_kind(kind) {
            out.push(0, DROPPED);
            continue;
        }
        let hash = record_hash(r, refs, |ti, _| out.hash_of(ti), hashing)?;
        out.push(hash, if is_id_kind(kind) { ID } else { 0 });
    }
    Ok(())
}

/// [`hash_object`] for an object whose records came with clang's hashes
/// (`hashes`, one each) and their `flags`: taken, not made, no record
/// read (but one clang gave none, all zeros: made, as [`hash_object`]
/// would).
fn take_object_hashes(
    records: &ObjectRecords<'_>,
    hashes: &[u8],
    flags: &[u8],
    out: &mut HashedTable,
    refs: &mut Vec<Ref>,
) -> Result<(), String> {
    for (i, (global, &f)) in hashes.as_chunks::<8>().0.iter().zip(flags).enumerate() {
        let global = u64::from_le_bytes(*global);
        let hash = if f & DROPPED != 0 {
            0
        } else if global != 0 {
            widened(global)
        } else {
            let r = records.get(i).ok_or("a record past the end")?;
            global_hash(r, refs, |ti, _| out.hash_of(ti))?
        };
        out.push(hash, f);
    }
    Ok(())
}

/// A record's flags, by its kind ([`ID`], [`DROPPED`]).
fn flags_of(kind: u16) -> u8 {
    if is_dropped_kind(kind) {
        DROPPED
    } else if is_id_kind(kind) {
        ID
    } else {
        0
    }
}

/// The hashes and flags (see [`Prehashed::with_prefix`]) of an object's
/// `records`, hashed by `kind` as a merge hashes them: a precompiled
/// header's, to be kept for its users.
pub fn hash_records(records: &[&[u8]], kind: TypeHash) -> Result<Vec<(u128, u8)>, String> {
    let mut out = HashedTable::with_capacity(records.len());
    hash_object(records.iter().copied(), &mut out, &mut Vec::new(), kind)?;
    Ok(out.hashes.into_iter().zip(out.flags).collect())
}

const SHARDS: usize = 256;

/// What a [`Source::Known`]'s record reads as: a record of no kind, with
/// no references (it is written already, and never emitted).
const KNOWN_RECORD: &[u8] = &[2, 0, 0, 0];

/// A hasher for keys that are hashes already: their high 64 bits.
#[derive(Default)]
struct PassThrough(u64);

impl std::hash::Hasher for PassThrough {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }

    fn write_u128(&mut self, i: u128) {
        self.0 = crate::hi(i);
    }
}

/// A shard's map: a record's hash to its slot.
type HashMap = std::collections::HashMap<u128, u32, std::hash::BuildHasherDefault<PassThrough>>;

/// A shard's map of a merge's hashes to their slots ([`HashMap`]); a
/// merge by clang's hashes, by their halves that are clang's alone (the
/// other half is made from it: see [`widened`]): its entries half the
/// size, and so the misses.
enum ShardMap {
    Global(hashbrown::HashTable<(u64, u32)>),
    Wide(HashMap),
}

impl ShardMap {
    fn with_capacity(kind: TypeHash, n: usize) -> ShardMap {
        match kind {
            TypeHash::Global => ShardMap::Global(hashbrown::HashTable::with_capacity(n)),
            TypeHash::Folded => {
                ShardMap::Wide(HashMap::with_capacity_and_hasher(n, Default::default()))
            }
        }
    }

    /// `kept` emptied, with room for `n` (its room kept: no table made
    /// and given back for each shard), or a new one if it is none or of
    /// another kind.
    fn reused(kept: Option<ShardMap>, kind: TypeHash, n: usize) -> ShardMap {
        match (kept, kind) {
            (Some(ShardMap::Global(mut table)), TypeHash::Global) => {
                table.clear();
                table.reserve(n, |e| crate::hi(widened(e.0)));
                ShardMap::Global(table)
            }
            (Some(ShardMap::Wide(mut map)), TypeHash::Folded) => {
                map.clear();
                map.reserve(n);
                ShardMap::Wide(map)
            }
            _ => ShardMap::with_capacity(kind, n),
        }
    }

    /// `hash`'s slot: the one it has, or `new()`'s, if it has none.
    #[inline]
    fn slot(&mut self, hash: u128, new: impl FnOnce() -> u32) -> u32 {
        match self {
            ShardMap::Global(table) => {
                let global = crate::lo(hash);
                let mixed = |g: u64| crate::hi(widened(g));
                table
                    .entry(mixed(global), |e| e.0 == global, |e| mixed(e.0))
                    .or_insert_with(|| (global, new()))
                    .get()
                    .1
            }
            ShardMap::Wide(map) => *map.entry(hash).or_insert_with(new),
        }
    }
}

fn shard(h: u128) -> usize {
    (h as usize) % SHARDS
}

/// The record a winner is: (source, which table (0 types or object, 1
/// PDB ids), index).
type Place = (u32, u8, u32);

/// A winner: its place, its shard, its slot there.
type Winner = (Place, u32, u32);

thread_local! {
    /// Each thread's winner places for [`number`]'s groups, one after
    /// another: its room kept from group to group, given back after.
    static ATS: std::cell::RefCell<Vec<(u32, u32)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// A run of sources' records by shard (one source's, or a batch's), by
/// shard and then by source, one after another: each one's hash (its low
/// half, and its high half unless every one's is [`widened`]'s of its low
/// (clang's, as [`TypeHash::Global`] merges have them): 8 bytes a record,
/// not 16), and its
/// table (the top bit: 0 types or object, 1 PDB ids) and index, apart (so
/// that a shard reads its hashes in order); and where each (shard, source)
/// starts (one more: the end). A shard's records, source after source, are
/// one run: read in order.
#[derive(Clone, Default)]
struct Bins {
    low: Vec<u64>,
    /// Empty if each hash is [`widened`]'s of its low half.
    high: Vec<u64>,
    entries: Vec<u32>,
    starts: Vec<u32>,
    /// How many sources.
    sources: usize,
}

impl Bins {
    /// Shard `k`'s bin of the run's source `j`: its hashes and entries.
    fn get(&self, k: usize, j: usize) -> (BinHashes<'_>, &[u32]) {
        let at = k * self.sources + j;
        match (self.starts.get(at), self.starts.get(at + 1)) {
            (Some(&a), Some(&b)) => {
                let (a, b) = (a as usize, b as usize);
                (
                    BinHashes {
                        low: &self.low[a..b],
                        high: self.high.get(a..b).unwrap_or_default(),
                    },
                    &self.entries[a..b],
                )
            }
            _ => (BinHashes::default(), &[]),
        }
    }

    /// Its hashes freed (the entries kept: see [`number`]).
    fn free_hashes(&mut self) {
        self.low = Vec::new();
        self.high = Vec::new();
    }

    /// Shard `k`'s bin of the run's source `j`: its entries alone (its
    /// hashes may be freed: see [`number`]).
    fn entries_of(&self, k: usize, j: usize) -> &[u32] {
        let at = k * self.sources + j;
        match (self.starts.get(at), self.starts.get(at + 1)) {
            (Some(&a), Some(&b)) => &self.entries[a as usize..b as usize],
            _ => &[],
        }
    }
}

/// A bin's hashes ([`Bins::get`]): low halves, and high halves unless
/// each is [`widened`]'s of its low.
#[derive(Clone, Copy, Default)]
struct BinHashes<'b> {
    low: &'b [u64],
    high: &'b [u64],
}

impl BinHashes<'_> {
    /// Hash `i`.
    #[inline]
    fn at(&self, i: usize) -> u128 {
        match self.high.get(i) {
            Some(&h) => u128::from(h) << 64 | u128::from(self.low[i]),
            None => widened(self.low[i]),
        }
    }
}

/// A source's records hashed and binned (or why they can't be).
fn hash_and_bin(src: &Source<'_>, kind: TypeHash) -> (Result<HashedSource, String>, Bins) {
    let mut h = hash_source(src, kind);
    let bins = match &mut h {
        Ok(hashed) => bin(hashed, &NO_FIXED, 0),
        Err(_) => Bins::default(),
    };
    (h, bins)
}

/// A source's records' hashes, binned by shard (the table's hashes moved
/// into the bins: only the flags stay).
/// No records' indices fixed ([`Prehashed::fixed`]).
const NO_FIXED: [Vec<u32>; 2] = [Vec::new(), Vec::new()];

/// `h`'s records binned by shard (but those dropped, those whose index is
/// `fixed`: the types' and the ids', a nonzero index each; and the first
/// `skip` of the first table, another source's: see
/// [`Prehashed::with_shared_prefix`]).
fn bin(h: &mut HashedSource, fixed: &[Vec<u32>; 2], skip: usize) -> Bins {
    bin_run(&mut [Some((h, fixed, skip, None))])
}

/// A source of a run to bin ([`bin_run`]): its hashes, its fixed indices,
/// how many first records skipped, and its first table's hashes, if they
/// are clang's, not made (its `.debug$H`'s: [`widened`] as they are
/// binned, not copied to the table first).
type RunSource<'r> = (
    &'r mut HashedSource,
    &'r [Vec<u32>; 2],
    usize,
    Option<&'r [u8]>,
);

/// A run of sources' records binned by shard, as [`bin`] bins one's (a
/// source that is `None`: none).
fn bin_run(run: &mut [Option<RunSource<'_>>]) -> Bins {
    // (Sorted by shard and source, counted first: each record binned in one
    // place, with two allocations for all the shards and sources.)
    fn binned<'l>(
        list: &'l HashedTable,
        fixed: &'l [u32],
        skip: usize,
        global: Option<&'l [u8]>,
    ) -> impl Iterator<Item = (usize, u128)> + 'l {
        // (A table whose first records aren't hashed here: those
        // skipped, its hashes the rest's.)
        let from = list.skipped;
        let global = global.map(|g| g.as_chunks::<8>().0);
        list.flags
            .iter()
            .enumerate()
            .map(move |(j, &f)| {
                let hash = match global {
                    Some(g) => widened(u64::from_le_bytes(g[j])),
                    None => list.hashes[j],
                };
                (from + j, hash, f)
            })
            .filter(move |&(i, _, f)| {
                i >= skip && f & DROPPED == 0 && fixed.get(i).is_none_or(|&v| v == 0)
            })
            .map(|(i, hash, _)| (i, hash))
    }
    let m = run.len();
    // Each source's tables: (table, its list, its fixed indices, how many
    // first records skipped, its hashes if clang's).
    #[allow(clippy::type_complexity)]
    fn lists<'r>(
        run: &'r [Option<RunSource<'_>>],
        j: usize,
    ) -> impl Iterator<Item = (u32, &'r HashedTable, &'r [u32], usize, Option<&'r [u8]>)> {
        // (Its two, or none: not listed apart.)
        run[j].iter().flat_map(|(h, fixed, skip, global)| {
            [
                (0, &h.0, &fixed[0][..], *skip, *global),
                (1, &h.1, &fixed[1][..], 0, None),
            ]
        })
    }
    let mut starts = vec![0u32; SHARDS * m + 1];
    // (Whether every hash is clang's, widened: then only their low halves
    // kept. A run's sources hashed by one kind of merge are all of them,
    // or none.)
    let mut all_widened = true;
    for j in 0..m {
        for (_, list, fixed, skip, global) in lists(run, j) {
            let known_widened = global.is_some();
            for (_, hash) in binned(list, fixed, skip, global) {
                starts[shard(hash) * m + j + 1] += 1;
                all_widened &= known_widened || widened(crate::lo(hash)) == hash;
            }
        }
    }
    for x in 0..SHARDS * m {
        starts[x + 1] += starts[x];
    }
    let n = starts[SHARDS * m] as usize;
    let mut low = vec![0u64; n];
    let mut high = if all_widened {
        Vec::new()
    } else {
        vec![0u64; n]
    };
    let mut entries = vec![0u32; n];
    let mut at = starts.clone();
    for j in 0..m {
        for (t, list, fixed, skip, global) in lists(run, j) {
            for (i, hash) in binned(list, fixed, skip, global) {
                assert!(i < 1 << 31, "fewer than 2 billion records in a source");
                let x = shard(hash) * m + j;
                let o = at[x] as usize;
                at[x] += 1;
                low[o] = crate::lo(hash);
                if !all_widened {
                    high[o] = crate::hi(hash);
                }
                entries[o] = t << 31 | crate::n32(i);
            }
        }
    }
    // (The bins have the hashes now: only the flags stay.)
    for (h, _, _, _) in run.iter_mut().flatten() {
        h.0.hashes = Vec::new();
        h.1.hashes = Vec::new();
    }
    Bins {
        low,
        high,
        entries,
        starts,
        sources: m,
    }
}

/// A source with its records hashed already: for a source that takes part
/// in many merges unchanged (a warm link server's type servers), hashed
/// once. It depends on the source's records only.
pub struct Prehashed<'a> {
    source: Source<'a>,
    hashed: Result<HashedSource, String>,
    bins: Bins,
    /// A known source's records' indices by hash ([`Prehashed::known`]).
    table: Option<Box<dyn KnownIndices + 'a>>,
    /// The first records' indices, fixed (the types', the ids'; 0 for
    /// none): the known source's they were, not looked up again
    /// ([`Prehashed::pdb_with_prefix`]).
    fixed: [Vec<u32>; 2],
    /// Its first records another source's (by place among the sources),
    /// how many: their indices that source's, not binned again (see
    /// [`Prehashed::with_shared_prefix`]).
    prefix_from: Option<(usize, usize)>,
}

/// A known source's records' indices, by their hashes: an incremental
/// link's last PDB's, kept from one link to the next.
pub trait KnownIndices: Sync + Send {
    /// The index (from 0x1000, in the TPI's or the IPI's space) of the
    /// record whose hash is `hash`, if it is known.
    fn index_of(&self, hash: u128) -> Option<u32>;
}

impl<'a> Prehashed<'a> {
    /// `source`, its records hashed by `kind` (the merges' it takes part
    /// in).
    pub fn new(source: Source<'a>, kind: TypeHash) -> Prehashed<'a> {
        let (hashed, bins) = hash_and_bin(&source, kind);
        Prehashed {
            source,
            hashed,
            bins,
            table: None,
            fixed: NO_FIXED,
            prefix_from: None,
        }
    }

    /// An object's `records` (as [`Source::Object`]'s) whose first ones'
    /// hashes and flags are `prefix` ([`hash_records`]: a precompiled
    /// header's, kept): only the rest hashed. `fixed`: the first records'
    /// indices (0 for none) in the merge's known source, which they map to
    /// without being looked up (the caller's to prove they're that
    /// source's: a precompiled header's records as the last link numbered
    /// them, in the PDB it updates). Hashed by `kind`, `prefix`'s.
    pub fn with_prefix(
        records: impl Into<ObjectRecords<'a>>,
        prefix: &[(u128, u8)],
        fixed: Vec<u32>,
        kind: TypeHash,
    ) -> Prehashed<'a> {
        let records = records.into();
        let fixed = [fixed, Vec::new()];
        let mut out = HashedTable::with_capacity(records.len());
        out.extend_from(&prefix[..prefix.len().min(records.len())]);
        let start = out.len();
        let hashed = hash_object(records.iter().skip(start), &mut out, &mut Vec::new(), kind)
            .map(|()| (out, HashedTable::default()));
        let mut hashed = hashed;
        let bins = match &mut hashed {
            Ok(h) => bin(h, &fixed, 0),
            Err(_) => Bins::default(),
        };
        Prehashed {
            source: Source::Object(records),
            hashed,
            bins,
            table: None,
            fixed,
            prefix_from: None,
        }
    }

    /// [`Prehashed::with_prefix`], its first records (`prefix`'s) another
    /// source's: the source at `from` among the merge's, whose first
    /// records they are (a precompiled header's, its records once for all
    /// its users). They aren't binned again: their indices are that
    /// source's. So that a link's indices are as if each user had its
    /// own, `from` comes right before the first of them. Hashed by `kind`,
    /// `prefix`'s.
    pub fn with_shared_prefix(
        head: std::sync::Arc<[&'a [u8]]>,
        own: impl Into<ObjectRecords<'a>>,
        prefix: &[(u128, u8)],
        from: usize,
        hashing: TypeHash,
    ) -> Prehashed<'a> {
        let own = own.into();
        // (Nothing of the prefix: its hashes are read from `prefix` as the
        // rest are hashed, not copied (thousands of users of one header
        // each copied its tens of thousands); its flags are its source's.)
        let n = prefix.len().min(head.len());
        let mut out = HashedTable {
            hashes: Vec::with_capacity(own.len()),
            flags: Vec::with_capacity(own.len()),
            skipped: n,
        };
        let mut refs = Vec::new();
        let hashed = (|| -> Result<(), String> {
            for r in own.iter() {
                let kind = if r.len() >= 4 {
                    u16::from_le_bytes([r[2], r[3]])
                } else {
                    0
                };
                if is_dropped_kind(kind) {
                    out.push(0, DROPPED);
                    continue;
                }
                let hash = record_hash(
                    r,
                    &mut refs,
                    |ti, _| {
                        let i = ti.checked_sub(0x1000)? as usize;
                        match prefix[..n].get(i) {
                            Some(&(h, f)) => (f & DROPPED == 0).then_some(h),
                            None => out.hash_of(ti),
                        }
                    },
                    hashing,
                )?;
                out.push(hash, if is_id_kind(kind) { ID } else { 0 });
            }
            Ok(())
        })();
        let mut hashed = hashed.map(|()| (out, HashedTable::default()));
        let bins = match &mut hashed {
            Ok(h) => bin(h, &NO_FIXED, n),
            Err(_) => Bins::default(),
        };
        Prehashed {
            source: Source::Prefixed { head, n, own },
            hashed,
            bins,
            table: None,
            fixed: NO_FIXED,
            prefix_from: Some((from, n)),
        }
    }

    /// A PDB `source` (a type server) whose first types' and ids' hashes are
    /// `types` and `ids` (kept from a link before: its records then, the
    /// same now), the rest hashed on from them; and all their hashes, to be
    /// kept for the next. `fixed`: the first records' indices (types', ids';
    /// 0 for none) in the merge's known source, which they map to without
    /// being looked up (the caller's to prove they're that source's). `None`
    /// if `source` isn't a PDB's. Hashed by `kind`, `types`' and `ids`'.
    #[allow(clippy::type_complexity)]
    pub fn pdb_with_prefix(
        source: Source<'a>,
        types: &[u128],
        ids: &[u128],
        fixed: [Vec<u32>; 2],
        kind: TypeHash,
    ) -> Option<(Prehashed<'a>, Result<[Vec<u128>; 2], String>)> {
        let Source::Pdb {
            types: tr, ids: dr, ..
        } = &source
        else {
            return None;
        };
        let mut refs = Vec::new();
        let hashed = (|| -> Result<HashedSource, String> {
            let mut t = HashedTable::with_capacity(tr.len());
            for &h in types.iter().take(tr.len()) {
                t.push(h, 0);
            }
            for r in tr.iter().skip(t.len()) {
                let hash = record_hash(r, &mut refs, |ti, _| t.hash_of(ti), kind)?;
                t.push(hash, 0);
            }
            let mut d = HashedTable::with_capacity(dr.len());
            for &h in ids.iter().take(dr.len()) {
                d.push(h, ID);
            }
            for r in dr.iter().skip(d.len()) {
                let hash = record_hash(
                    r,
                    &mut refs,
                    |ti, id| if id { d.hash_of(ti) } else { t.hash_of(ti) },
                    kind,
                )?;
                d.push(hash, ID);
            }
            Ok((t, d))
        })();
        let all = hashed
            .as_ref()
            .map(|(t, d)| [t.hashes.clone(), d.hashes.clone()])
            .map_err(Clone::clone);
        let mut hashed = hashed;
        let bins = match &mut hashed {
            Ok(h) => bin(h, &fixed, 0),
            Err(_) => Bins::default(),
        };
        Some((
            Prehashed {
                source,
                hashed,
                bins,
                table: None,
                fixed,
                prefix_from: None,
            },
            all,
        ))
    }

    /// A known PDB's records (`types` and `ids` of them), by their indices'
    /// table (`table`): the first source of a merge, numbered first, each
    /// record its index. Unlike [`Prehashed::from_hashes`], its hashes
    /// aren't binned and its records aren't winners: another source's
    /// record is looked up in the table first, and the merge's winners
    /// (and its [`Merged::hashes`]) are the records after the known ones.
    pub fn known(types: u32, ids: u32, table: Box<dyn KnownIndices + 'a>) -> Prehashed<'a> {
        Prehashed {
            source: Source::Known { types, ids },
            hashed: Ok((HashedTable::default(), HashedTable::default())),
            bins: Bins::default(),
            table: Some(table),
            fixed: NO_FIXED,
            prefix_from: None,
        }
    }

    /// A PDB `source`, its records' hashes known (`types`, `ids`: a
    /// [`Merged::hashes`] of the merge that wrote it), not hashed again.
    /// `None` if their counts aren't its records'.
    pub fn from_hashes(
        source: Source<'a>,
        types: Vec<u128>,
        ids: Vec<u128>,
    ) -> Option<Prehashed<'a>> {
        let (t, d) = match &source {
            Source::Pdb {
                types: t, ids: d, ..
            } => (t.len(), d.len()),
            Source::Known { types: t, ids: d } => (*t as usize, *d as usize),
            Source::Object(_) | Source::Prefixed { .. } => return None,
        };
        if t != types.len() || d != ids.len() {
            return None;
        }
        let (n, m) = (types.len(), ids.len());
        let mut hashed: HashedSource = (
            HashedTable {
                hashes: types,
                flags: vec![0; n],
                skipped: 0,
            },
            HashedTable {
                hashes: ids,
                flags: vec![ID; m],
                skipped: 0,
            },
        );
        let bins = bin(&mut hashed, &NO_FIXED, 0);
        Some(Prehashed {
            source,
            hashed: Ok(hashed),
            bins,
            table: None,
            fixed: NO_FIXED,
            prefix_from: None,
        })
    }

    /// The source.
    pub fn source(&self) -> &Source<'a> {
        &self.source
    }
}

/// A merge's input: a source, or one hashed already ([`Prehashed`]).
pub enum SourceOrPrehashed<'a> {
    Source(Source<'a>),
    Prehashed(std::sync::Arc<Prehashed<'a>>),
}

impl<'a> SourceOrPrehashed<'a> {
    /// The source.
    pub fn source(&self) -> &Source<'a> {
        match self {
            SourceOrPrehashed::Source(s) => s,
            SourceOrPrehashed::Prehashed(p) => &p.source,
        }
    }

    /// Its hashes, if it has them already.
    fn prehashed(&self) -> Option<&Prehashed<'a>> {
        match self {
            SourceOrPrehashed::Source(_) => None,
            SourceOrPrehashed::Prehashed(p) => Some(p),
        }
    }
}

/// A bin entry's table and index.
fn bin_entry(e: u32) -> (u8, u32) {
    (u8::from(e >> 31 != 0), e & 0x7FFF_FFFF)
}

/// A shard's winners in (source, record) order, the slot each of its bin
/// entries found (every source's, in source order), and where each group
/// of sources' entries start among those (see `number`'s groups).
struct Shard {
    winners: Vec<Place>,
    /// Each winner's hash.
    hashes: Vec<u128>,
    /// Each bin entry's slot (then its new index), in the bins' order.
    slots: Vec<u32>,
    /// Where each group's slots start.
    starts: Vec<usize>,
}

/// One part of the tag keys' definitions ([`find_definitions`]): each key's,
/// found by its hash ([`key_hash`]) and its first definition's record.
struct Definitions {
    table: hashbrown::HashTable<Definition>,
}

/// A tag key's definitions (winners' indices, in order), and whether a
/// forward reference has reached them yet.
struct Definition {
    /// The key's hash.
    hash: u64,
    /// Its first definition (whose record has the key).
    first: u32,
    walked: std::sync::atomic::AtomicBool,
    /// Its definitions after the first, in order (most keys have one: no
    /// list made for them).
    more: Vec<u32>,
}

impl Definition {
    /// Its definitions, in order.
    fn list(&self) -> impl Iterator<Item = u32> + '_ {
        std::iter::once(self.first).chain(self.more.iter().copied())
    }
}

/// How many parts [`Definitions`] are made in, each on its own core.
const DEFINITION_SHARDS: usize = 64;

/// A tag key's hash (`class`, `key`).
fn key_hash(class: u16, key: &[u8]) -> u64 {
    let h = key
        .iter()
        .fold(u64::from(class) ^ 0x9E37_79B9_7F4A_7C15, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3)
        });
    // (Mixed: a table reads its low bits (its buckets) and its top seven
    // (their tags), the parts bits from the middle.)
    (h ^ (h >> 29)).wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ (h >> 32)
}

/// The part of the [`Definitions`] a tag key (by its [`key_hash`]) is in.
fn definition_shard(hash: u64) -> usize {
    // (Not by its low bits: those are the part's table's buckets, which
    // would then be one in DEFINITION_SHARDS.)
    usize::try_from((hash >> 32) % DEFINITION_SHARDS as u64).unwrap_or(0)
}

/// Merges `sources`' records. `roots` gives what the image refers to (the
/// symbols' types and ids, each source's indices mapped by the maps it is
/// given) in parts, as it finds them: types and ids, duplicates and all.
pub fn merge(
    sources: &[Source<'_>],
    roots: impl FnOnce(&[IndexMap]) -> Vec<(Vec<u32>, Vec<u32>)>,
) -> Merged {
    prepare(sources).finish(roots)
}

/// The merge's first part, which needs only the sources: their records
/// numbered (each source's map) and the first occurrences in order. A
/// linker can do it while it lays out the image; [`Prepared::finish`] then
/// takes what the image refers to.
pub struct Prepared<'s, 'a> {
    sources: Held<'s, 'a>,
    ty: Vec<Winner>,
    id: Vec<Winner>,
    maps: Vec<IndexMap>,
    /// Each winner's hash (types', ids').
    hashes: [Vec<u128>; 2],
    /// How many types and ids a known table ([`Prehashed::known`]) has:
    /// numbered first, the winners after them.
    base: [u32; 2],
    /// The forward references' definitions, if found ahead
    /// ([`Prepared::find_definitions`]).
    definitions: Option<Vec<Definitions>>,
}

/// The sources a [`Prepared`] merge has: lent it, or its own.
enum Held<'s, 'a> {
    Lent(&'s [Source<'a>]),
    Own(Vec<SourceOrPrehashed<'a>>),
}

impl<'a> Held<'_, 'a> {
    /// The sources, in order.
    fn get(&self) -> Vec<&Source<'a>> {
        match self {
            Held::Lent(s) => s.iter().collect(),
            Held::Own(v) => v.iter().map(SourceOrPrehashed::source).collect(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Held::Lent(s) => s.len(),
            Held::Own(v) => v.len(),
        }
    }
}

/// The merge's first part ([`Prepared`]), of sources it is lent (their
/// records hashed by [`TypeHash::Folded`]).
pub fn prepare<'s, 'a>(sources: &'s [Source<'a>]) -> Prepared<'s, 'a> {
    prepare_hashed_by(sources, TypeHash::Folded)
}

/// [`prepare`], the records hashed by `kind`.
pub fn prepare_hashed_by<'s, 'a>(sources: &'s [Source<'a>], kind: TypeHash) -> Prepared<'s, 'a> {
    let refs: Vec<&Source<'a>> = sources.iter().collect();
    let (ty, id, maps, hashes, base) = number(
        &refs,
        &vec![None; sources.len()],
        (0..sources.len()).map(|_| None).collect(),
        kind,
        true,
    );
    Prepared {
        sources: Held::Lent(sources),
        ty,
        id,
        maps,
        hashes,
        base,
        definitions: None,
    }
}

/// The merge's first part ([`Prepared`]), of sources it keeps (and frees
/// with it).
pub fn prepare_owned<'a>(sources: Vec<Source<'a>>) -> Prepared<'a, 'a> {
    prepare_inputs(
        sources.into_iter().map(SourceOrPrehashed::Source).collect(),
        TypeHash::Folded,
    )
}

/// The merge's first part ([`Prepared`]), of inputs it keeps (and frees
/// with it): those hashed already aren't hashed again (by `kind`, as the
/// rest are hashed: the caller's to see).
pub fn prepare_inputs<'a>(inputs: Vec<SourceOrPrehashed<'a>>, kind: TypeHash) -> Prepared<'a, 'a> {
    prepare_inputs_keeping(inputs, kind, true)
}

/// [`prepare_inputs`]; `hashes_kept`: whether the merge's records' hashes
/// are wanted ([`Merged::hashes`], for a next merge): if not, none are
/// made or held (0.4 GB on chrome.dll, from numbering to the finish).
pub fn prepare_inputs_keeping<'a>(
    mut inputs: Vec<SourceOrPrehashed<'a>>,
    kind: TypeHash,
    hashes_kept: bool,
) -> Prepared<'a, 'a> {
    // (The bins of the hashed sources this merge alone has: taken, and
    // freed shard by shard as they're numbered. Those another holds too,
    // to merge again, lent.)
    let taken: Vec<Option<Bins>> = inputs
        .iter_mut()
        .map(|x| match x {
            SourceOrPrehashed::Prehashed(p) => {
                std::sync::Arc::get_mut(p).map(|p| std::mem::take(&mut p.bins))
            }
            SourceOrPrehashed::Source(_) => None,
        })
        .collect();
    let refs: Vec<&Source<'_>> = inputs.iter().map(SourceOrPrehashed::source).collect();
    let pre: Vec<Option<&Prehashed<'_>>> =
        inputs.iter().map(SourceOrPrehashed::prehashed).collect();
    let (ty, id, maps, hashes, base) = number(&refs, &pre, taken, kind, hashes_kept);
    Prepared {
        sources: Held::Own(inputs),
        ty,
        id,
        maps,
        hashes,
        base,
        definitions: None,
    }
}

/// A shard slot that is a known record's (its index from 0x1000 in the
/// low bits), not a winner's.
const KNOWN_SLOT: u32 = 1 << 31;

/// The sources' records numbered: the winners (types and ids) in order,
/// and each source's map, and how many known records (types, ids) are
/// numbered before the winners. Sources with hashes (`pre`) aren't hashed
/// again; a known table ([`Prehashed::known`]) must be the first source.
#[allow(clippy::type_complexity)]
fn number(
    sources: &[&Source<'_>],
    pre: &[Option<&Prehashed<'_>>],
    taken: Vec<Option<Bins>>,
    kind: TypeHash,
    hashes_kept: bool,
) -> (
    Vec<Winner>,
    Vec<Winner>,
    Vec<IndexMap>,
    [Vec<u128>; 2],
    [u32; 2],
) {
    // (A known table: the first source's, its records numbered first.)
    let known_table: Option<&dyn KnownIndices> = pre
        .first()
        .copied()
        .flatten()
        .and_then(|p| p.table.as_deref());
    assert!(
        pre.iter().skip(1).flatten().all(|p| p.table.is_none()),
        "a known table is the first source"
    );
    let base = match (known_table, sources.first()) {
        (Some(_), Some(Source::Known { types, ids })) => [*types, *ids],
        _ => [0, 0],
    };
    let timing = crate::timing();
    let mut last = std::time::Instant::now();
    let mut lap = |what: &str| {
        if timing {
            eprintln!(
                "  merge: {what}: {:.1} ms",
                last.elapsed().as_secs_f64() * 1000.0
            );
        }
        last = std::time::Instant::now();
    };
    // 1. Every source's hashes, in parallel (those not hashed already).
    // (Each batch of sources' records binned by shard as they are hashed:
    // a shard then reads a batch's records of it in one run, not a few
    // from each source.)
    let order: Vec<usize> = (0..sources.len()).collect();
    let per = (sources.len() / 1024).clamp(1, 64);
    let batch_ids: Vec<usize> = (0..sources.len().div_ceil(per)).collect();
    let batches: Vec<(Vec<Option<Result<HashedSource, String>>>, Bins)> =
        turbonop_par::map_balanced(&batch_ids, 1, |&b| {
            let range = b * per..sources.len().min((b + 1) * per);
            let (mut hashed, globals): (Vec<Option<Result<HashedSource, String>>>, Vec<_>) = range
                .map(|s| match pre[s] {
                    None => {
                        let (h, global) = hash_source_deferred(sources[s], kind);
                        (Some(h), global)
                    }
                    Some(_) => (None, None),
                })
                .unzip();
            let none = NO_FIXED;
            let mut run: Vec<Option<RunSource<'_>>> = hashed
                .iter_mut()
                .zip(globals)
                .map(|(h, global)| match h {
                    Some(Ok(h)) => Some((h, &none, 0, global)),
                    _ => None,
                })
                .collect();
            let bins = bin_run(&mut run);
            (hashed, bins)
        });
    let (fresh, mut batch_bins): (Vec<Vec<Option<Result<HashedSource, String>>>>, Vec<Bins>) =
        batches.into_iter().unzip();
    let fresh: Vec<Option<Result<HashedSource, String>>> = fresh.into_iter().flatten().collect();
    let mut owned: Vec<Option<Bins>> = taken;
    let hashed: Vec<&Result<HashedSource, String>> = fresh
        .iter()
        .zip(pre)
        .map(|(f, p)| match (f, p) {
            (Some(h), _) => h,
            (None, Some(p)) => &p.hashed,
            (None, None) => unreachable!("a source not hashed is hashed here"),
        })
        .collect();
    // (Each source's bins, and its place among them: its batch's, or a
    // hashed source's own, taken, or lent by one another holds too.)
    let bins_of: Vec<(&Bins, usize)> = (0..sources.len())
        .map(|s| match (pre[s], &owned[s]) {
            (None, _) => (&batch_bins[s / per], s % per),
            (Some(_), Some(bins)) => (bins, 0),
            (Some(p), None) => (&p.bins, 0),
        })
        .collect();
    if timing {
        let records: usize = hashed
            .iter()
            .filter_map(|h| h.as_ref().ok())
            .map(|(a, b)| a.len() + b.len())
            .sum();
        eprintln!("  merge: {} sources, {records} records", sources.len());
    }
    lap("hash");
    // 2. Each source's records, by shard (records that are dropped, or of
    // a source that failed, take no part).
    let empty: HashedSource = (HashedTable::default(), HashedTable::default());
    let tables = |s: usize| -> &HashedSource { hashed[s].as_ref().unwrap_or(&empty) };
    let table = |s: usize, t: u8| -> &HashedTable {
        let (a, b) = tables(s);
        if t == 0 { a } else { b }
    };
    // The sources in groups that share bins, one after another (a batch's,
    // but those hashed already, each alone; with their places in order).
    // Steps 3 to 5 work a group at a time: each shard's part of a group is
    // one run of its bins' entries, its slots and its winners, and a
    // group's own lists, written in turn for every shard, stay in the
    // core's cache. (Source by source, each shard's part of each source
    // was a few misses: chrome.dll's 45,191 sources have 7.5 records in
    // each of 256 shards.)
    let groups: Vec<(usize, usize)> = {
        let mut groups: Vec<(usize, usize)> = Vec::new();
        for (s, &(bins, j)) in bins_of.iter().enumerate() {
            if let Some(last) = groups.last_mut() {
                let (first_bins, first_j) = bins_of[last.0];
                if std::ptr::eq(first_bins, bins) && first_j + (s - last.0) == j {
                    last.1 = s + 1;
                    continue;
                }
            }
            groups.push((s, s + 1));
        }
        groups
    };
    let numbered: Vec<(usize, usize, usize)> = groups
        .iter()
        .enumerate()
        .map(|(g, &(first, end))| (g, first, end))
        .collect();
    // 3. Each shard's first occurrences, in (source, record) order (the
    // keys are hashes already: see `ShardMap`), and the
    // slot each entry found (so that no hash is looked up again).
    let shard_of = |k: usize, kept: &mut Option<ShardMap>| -> Shard {
        let n: usize = bins_of.iter().map(|&(b, j)| b.get(k, j).1.len()).sum();
        // (Room for a quarter of them: the unique ones, as links' records
        // repeat (chrome.dll's: 24.1 of 87.3 million). A table's inserts
        // touch all its pages: one made for every record, four times the
        // faults; it grows, if they repeat less.)
        let mut map = ShardMap::reused(kept.take(), kind, n / 4);
        // (The winners: room for a little more than the unique quarter,
        // so that a shard with a few more than its share doesn't double.)
        let unique = n * 5 / 16;
        let mut winners: Vec<Place> = Vec::with_capacity(unique);
        // (Each winner's hash, only if they're kept: see the end.)
        let mut hashes: Vec<u128> = Vec::with_capacity(if hashes_kept { unique } else { 0 });
        let mut slots: Vec<u32> = Vec::with_capacity(n);
        let mut starts: Vec<usize> = Vec::with_capacity(groups.len());
        for &(first, end) in &groups {
            starts.push(slots.len());
            let (bins, j) = bins_of[first];
            for (n, s) in (first..end).enumerate() {
                let (bin_hashes, bin_entries) = bins.get(k, j + n);
                for (b, &e) in bin_entries.iter().enumerate() {
                    let hash = bin_hashes.at(b);
                    let (t, i) = bin_entry(e);
                    // (A known record: its index, never a winner.)
                    if let Some(known) = known_table.and_then(|k| k.index_of(hash)) {
                        slots.push(KNOWN_SLOT | (known - 0x1000));
                        continue;
                    }
                    let slot = map.slot(hash, || {
                        winners.push((u32::try_from(s).expect("few sources"), t, i));
                        if hashes_kept {
                            hashes.push(hash);
                        }
                        u32::try_from(winners.len() - 1).expect("small")
                    });
                    slots.push(slot);
                }
            }
        }
        *kept = Some(map);
        Shard {
            winners,
            hashes,
            slots,
            starts,
        }
    };
    // (Each thread's shards in turn, one map's room reused for them all:
    // not a table made and given back for each shard.)
    let shard_ids: Vec<usize> = (0..SHARDS).collect();
    let shards: Vec<Shard> = turbonop_par::map_chunks(&shard_ids, 1, |ks| {
        let mut kept = None;
        ks.iter().map(|&k| shard_of(k, &mut kept)).collect()
    });
    // (The bins' hashes done with: freed, the entries kept for the maps.
    // Not those a prehashed source holds: kept for its next merge.)
    for bins in batch_bins.iter_mut().chain(owned.iter_mut().flatten()) {
        bins.free_hashes();
    }
    let bins_of: Vec<(&Bins, usize)> = (0..sources.len())
        .map(|s| match (pre[s], &owned[s]) {
            (None, _) => (&batch_bins[s / per], s % per),
            (Some(_), Some(bins)) => (bins, 0),
            (Some(p), None) => (&p.bins, 0),
        })
        .collect();
    if timing {
        let winners: usize = shards.iter().map(|s| s.winners.len()).sum();
        eprintln!("  merge: {winners} records unique");
    }
    lap("shards");
    // 4. The winners in order, types and ids apart; their new indices.
    let is_id = |&(s, t, i): &Place| table(s as usize, t).flags_at(i as usize) & ID != 0;
    // (Where each group's winners start in each shard's, found in one pass
    // over each; one more: the end.)
    let group_starts: Vec<Vec<u32>> = turbonop_par::map_range(SHARDS, 1, |k| {
        let w = &shards[k].winners;
        let mut starts = Vec::with_capacity(groups.len() + 1);
        let mut i = 0usize;
        for first in groups
            .iter()
            .map(|&(first, _)| first)
            .chain([sources.len()])
        {
            while i < w.len() && (w[i].0 as usize) < first {
                i += 1;
            }
            starts.push(crate::n32(i));
        }
        starts
    });
    // Each shard's winners are in source order: each group gathers its
    // sources' own from every shard, in parallel, and puts each source's
    // in record order: each one placed by its record's index (no sort: one
    // source can hold millions).
    let per_source: Vec<(Vec<Winner>, Vec<Winner>)> =
        turbonop_par::map_balanced(&numbered, 1, |&(g, first, end)| {
            // Each record's winner (its shard and slot), by source, table
            // and index; u32::MAX for a record that isn't one.
            // (Not a skipped record's: another source's, never this one's
            // winner. A precompiled header's user's own records alone.)
            const NONE: (u32, u32) = (u32::MAX, 0);
            let skips: Vec<[usize; 2]> = (first..end)
                .map(|s| {
                    let (a, b) = tables(s);
                    [a.skipped, b.skipped]
                })
                .collect();
            // (All the group's lists in one, this thread's, its room kept
            // from group to group: each list where `at_of` says.)
            let mut at_of: Vec<[usize; 2]> = Vec::with_capacity(end - first);
            let mut total = 0usize;
            for (s, skip) in (first..end).zip(&skips) {
                let (a, b) = tables(s);
                at_of.push([total, total + a.len() - skip[0]]);
                total += a.len() - skip[0] + b.len() - skip[1];
            }
            let mut ats = ATS.with_borrow_mut(std::mem::take);
            ats.clear();
            ats.resize(total, NONE);
            for (k, sh) in shards.iter().enumerate() {
                let w = &sh.winners;
                let (from, to) = (group_starts[k][g] as usize, group_starts[k][g + 1] as usize);
                for (slot, p) in w[from..to].iter().enumerate() {
                    let n = p.0 as usize - first;
                    let t = usize::from(p.1);
                    ats[at_of[n][t] + p.2 as usize - skips[n][t]] =
                        (crate::n32(k), crate::n32(from + slot));
                }
            }
            let out = (first..end)
                .zip(&at_of)
                .zip(&skips)
                .map(|((s, at), skip)| {
                    let (a, b) = tables(s);
                    let lists = [
                        &ats[at[0]..at[0] + a.len() - skip[0]],
                        &ats[at[1]..at[1] + b.len() - skip[1]],
                    ];
                    let s32 = u32::try_from(s).expect("few sources");
                    // (Counted first: each list made at its size, not grown.)
                    let mut n_ids = 0usize;
                    let mut n = 0usize;
                    for (t, list) in lists.iter().enumerate() {
                        let first = skip[t];
                        let t = u8::try_from(t).expect("two tables");
                        for (i, &(k, _)) in list.iter().enumerate() {
                            if k != u32::MAX {
                                n += 1;
                                n_ids += usize::from(is_id(&(s32, t, crate::n32(first + i))));
                            }
                        }
                    }
                    let mut types: Vec<Winner> = Vec::with_capacity(n - n_ids);
                    let mut ids: Vec<Winner> = Vec::with_capacity(n_ids);
                    for (t, list) in lists.iter().enumerate() {
                        let first = skip[t];
                        let t = u8::try_from(t).expect("two tables");
                        for (i, &(k, slot)) in list.iter().enumerate() {
                            if k == u32::MAX {
                                continue;
                            }
                            let place: Place = (s32, t, crate::n32(first + i));
                            if is_id(&place) {
                                ids.push((place, k, slot));
                            } else {
                                types.push((place, k, slot));
                            }
                        }
                    }
                    (types, ids)
                })
                .collect::<Vec<_>>();
            ATS.with_borrow_mut(|kept| *kept = ats);
            out
        })
        .into_iter()
        .flatten()
        .collect();
    // (The threads' lists given back: the step is done.)
    turbonop_par::on_every_thread(|| ATS.with_borrow_mut(|kept| *kept = Vec::new()));
    // Each source's winners are numbered on from the sources' before it:
    // each source numbers its own, at once.
    use std::sync::atomic::{AtomicU32, Ordering};
    let new_index: Vec<Vec<AtomicU32>> = turbonop_par::map_range(SHARDS, 1, |k| {
        (0..shards[k].winners.len())
            .map(|_| AtomicU32::new(0))
            .collect()
    });
    let mut firsts: Vec<(u32, u32)> = Vec::with_capacity(per_source.len());
    let [mut types_before, mut ids_before] = base;
    for (t, i) in &per_source {
        firsts.push((types_before, ids_before));
        types_before += crate::n32(t.len());
        ids_before += crate::n32(i.len());
    }
    turbonop_par::map_balanced(&order, 1, |&s| {
        let (t, i) = &per_source[s];
        for (list, first) in [(t, firsts[s].0), (i, firsts[s].1)] {
            for (n, &(_, k, slot)) in list.iter().enumerate() {
                new_index[k as usize][slot as usize]
                    .store(0x1000 + first + crate::n32(n), Ordering::Relaxed);
            }
        }
    });
    let (ty, id): (Vec<Vec<Winner>>, Vec<Vec<Winner>>) = per_source.into_iter().unzip();
    let (ty, id) = turbonop_par::join(|| ty.concat(), || id.concat());
    // (Each shard's slots made the new indices they stand for, shard by
    // shard: each reads its own new indices alone, in cache, where each
    // source's map would read every shard's, a miss for each record.)
    let mut shards = shards;
    {
        let mut work: Vec<(usize, &mut Shard)> = shards.iter_mut().enumerate().collect();
        turbonop_par::for_each_chunk_mut(&mut work, 1, |part| {
            for (k, sh) in part.iter_mut() {
                let new = &new_index[*k];
                for slot in &mut sh.slots {
                    *slot = if *slot & KNOWN_SLOT != 0 {
                        0x1000 + (*slot & !KNOWN_SLOT)
                    } else {
                        new[*slot as usize].load(Ordering::Relaxed)
                    };
                }
            }
        });
    }
    lap("order");
    // 5. Each source's map, a group at a time in parallel: each record's
    // new index, from the slot its shard found for it (each shard's part of
    // a group: one run of its slots, one of the group's bin entries).
    let maps: Vec<IndexMap> = turbonop_par::map_balanced(&numbered, 1, |&(g, first, end)| {
        let mut out: Vec<IndexMap> = (first..end)
            .map(|s| match hashed[s] {
                Err(e) => IndexMap {
                    types: Vec::new(),
                    ids: Vec::new(),
                    is_id: Vec::new(),
                    error: Some(e.clone()),
                    prefix: None,
                },
                // (A shared prefix's records not here: see `prefix`, below.)
                Ok((a, b)) => IndexMap {
                    types: vec![0u32; a.len() - a.skipped],
                    ids: vec![0u32; b.len()],
                    is_id: if matches!(sources[s], Source::Object(_) | Source::Prefixed { .. }) {
                        a.flags.iter().map(|&f| f & ID != 0).collect()
                    } else {
                        Vec::new()
                    },
                    error: None,
                    prefix: None,
                },
            })
            .collect();
        let (bins, j) = bins_of[first];
        for (k, sh) in shards.iter().enumerate() {
            // (The group's sources' slots, one after another, as many for
            // each as its bin has entries.)
            let mut at = sh.starts[g];
            for (n, s) in (first..end).enumerate() {
                let entries = bins.entries_of(k, j + n);
                // (Each slot its new index now: see above.)
                let slots = &sh.slots[at..at + entries.len()];
                at += entries.len();
                let Ok((a, _)) = hashed[s] else {
                    continue;
                };
                let skip = a.skipped;
                let map = &mut out[n];
                for (&e, &v) in entries.iter().zip(slots) {
                    let (t, i) = bin_entry(e);
                    if t == 0 {
                        map.types[i as usize - skip] = v;
                    } else {
                        map.ids[i as usize] = v;
                    }
                }
            }
        }
        // (Fixed indices: their records weren't binned.)
        for (map, s) in out.iter_mut().zip(first..end) {
            if let Some(p) = pre[s] {
                for (list, fixed) in [(&mut map.types, &p.fixed[0]), (&mut map.ids, &p.fixed[1])] {
                    for (v, &f) in list.iter_mut().zip(fixed) {
                        if f != 0 {
                            *v = f;
                        }
                    }
                }
            }
        }
        out
    })
    .into_iter()
    .flatten()
    .collect();
    // (A shared prefix's indices: its source's, one list for all its users.)
    let mut maps = maps;
    share_prefixes(&mut maps, pre);
    // (The slots and bin entries done with: freed.)
    for sh in &mut shards {
        sh.slots = Vec::new();
        sh.starts = Vec::new();
    }
    drop(bins_of);
    drop(batch_bins);
    drop(hashed);
    drop(fresh);
    lap("maps");
    // (Each winner's hash, in order: a merge's record hashes, for the next,
    // if wanted.)
    let hashes = [&ty, &id].map(|list| {
        if !hashes_kept {
            return Vec::new();
        }
        turbonop_par::map(list, 1 << 14, |&(_, k, slot)| {
            shards[k as usize].hashes[slot as usize]
        })
    });
    drop(shards);
    (ty, id, maps, hashes, base)
}

/// What a merge's roots reach from: each record (a winner, types' and
/// ids' apart) claimed once, by whichever finding comes first
/// ([`Prepared::finish_claiming`]).
pub struct Claim {
    /// Each type winner's, each id winner's: whether it is claimed, a bit
    /// each (3 MB for chrome.dll's 24 million: in cache, where a byte each
    /// was a miss for most claims).
    seen: [Vec<std::sync::atomic::AtomicU64>; 2],
    /// How many type and id winners.
    counts: [usize; 2],
    /// How many types and ids a known table has (written already: never
    /// claimed).
    base: [u32; 2],
}

impl Claim {
    /// The record a merged index `ti` (an id's if `id`) names, if this is
    /// its first claim: (whether it is an id, its winner); `None` if
    /// claimed already, or not a merged record's.
    pub fn claim(&self, ti: u32, id: bool) -> Option<(bool, u32)> {
        let g = ti.checked_sub(0x1000 + self.base[usize::from(id)])?;
        self.claim_winner(id, g).then_some((id, g))
    }

    /// Whether winner `g` (of the ids if `id`) is claimed now, by this.
    fn claim_winner(&self, id: bool, g: u32) -> bool {
        use std::sync::atomic::Ordering;
        let k = usize::from(id);
        if g as usize >= self.counts[k] {
            return false;
        }
        let bit = 1u64 << (g % 64);
        // (Read first: most are claimed already, and a read leaves the
        // line shared where an update takes it.)
        self.seen[k].get(g as usize / 64).is_some_and(|w| {
            w.load(Ordering::Relaxed) & bit == 0 && w.fetch_or(bit, Ordering::Relaxed) & bit == 0
        })
    }

    /// Whether winner `g` (of the ids if `id`) is claimed.
    fn is_claimed(&self, id: bool, g: usize) -> bool {
        self.seen[usize::from(id)]
            .get(g / 64)
            .is_some_and(|w| w.load(std::sync::atomic::Ordering::Relaxed) & (1 << (g % 64)) != 0)
    }

    /// Nothing claimed yet, of `types` type and `ids` id winners.
    fn new(types: usize, ids: usize, base: [u32; 2]) -> Claim {
        let bits = |n: usize| {
            (0..n.div_ceil(64))
                .map(|_| std::sync::atomic::AtomicU64::new(0))
                .collect()
        };
        Claim {
            seen: [bits(types), bits(ids)],
            counts: [types, ids],
            base,
        }
    }
}

impl Prepared<'_, '_> {
    /// Each source's map (its records' indices before what nothing refers
    /// to is left out).
    pub fn maps(&self) -> &[IndexMap] {
        &self.maps
    }

    /// How many sources.
    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    /// The rest of the merge: `roots` gives what the image refers to (see
    /// [`merge`]).
    /// Finds what [`Prepared::finish`] needs first of the records alone (not
    /// of the roots): each forward reference's definitions. A link does it
    /// while it lays out the image, before it knows the roots.
    pub fn find_definitions(&mut self) {
        self.definitions = Some(find_definitions(&self.sources.get(), &self.ty));
    }

    pub fn finish(self, roots: impl FnOnce(&[IndexMap]) -> Vec<(Vec<u32>, Vec<u32>)>) -> Merged {
        self.finish_claiming(|maps, claim| {
            roots(maps)
                .iter()
                .map(|(types, ids)| {
                    let types = types.iter().filter_map(|&t| claim.claim(t, false));
                    let ids = ids.iter().filter_map(|&t| claim.claim(t, true));
                    types.chain(ids).collect()
                })
                .collect()
        })
    }

    /// [`Prepared::finish`], the roots claimed as they're found: `roots`
    /// gives each index it finds to `claim` ([`Claim::claim`]) and keeps
    /// only what that gives back (an index's first finding: the rest,
    /// millions in a link, need never be held).
    pub fn finish_claiming(
        self,
        roots: impl FnOnce(&[IndexMap], &Claim) -> Vec<Vec<(bool, u32)>>,
    ) -> Merged {
        self.finish_with(Some(roots), None)
    }

    /// [`Prepared::finish_claiming`], the types' records given to `out`
    /// as they are made, not held (the [`Merged`]'s `types.records` are
    /// empty; their offsets, hashes and sources are kept). (chrome.dll's
    /// are 2.2 GB, made while the link's memory is at its height.)
    pub fn finish_claiming_into(
        self,
        roots: impl FnOnce(&[IndexMap], &Claim) -> Vec<Vec<(bool, u32)>>,
        out: &dyn RecordsOut,
    ) -> Merged {
        self.finish_with(Some(roots), Some(out))
    }

    /// The rest of the merge, every record kept (but source lines, written
    /// apart): what [`Prepared::finish`] keeps with every map's records as
    /// roots, without walking them (an incremental link's, whose records
    /// keep their indices from one link to the next).
    pub fn finish_all(self) -> Merged {
        self.finish_with(
            None::<fn(&[IndexMap], &Claim) -> Vec<Vec<(bool, u32)>>>,
            None,
        )
    }

    fn finish_with(
        self,
        roots: Option<impl FnOnce(&[IndexMap], &Claim) -> Vec<Vec<(bool, u32)>>>,
        out: Option<&dyn RecordsOut>,
    ) -> Merged {
        let Prepared {
            sources: held,
            ty,
            id,
            maps,
            hashes,
            base,
            definitions,
        } = self;
        let sources = held.get();
        let timing = crate::timing();
        let mut last = std::time::Instant::now();
        let mut lap = |what: &str| {
            if timing {
                eprintln!(
                    "  merge: {what}: {:.1} ms",
                    last.elapsed().as_secs_f64() * 1000.0
                );
            }
            last = std::time::Instant::now();
        };
        // 6. What the image refers to: the roots (from the maps), and what
        // they name, through the sources' records.
        let record = |&(s, t, i): &Place| -> &[u8] {
            match &sources[s as usize] {
                Source::Object(_) | Source::Prefixed { .. } => {
                    object_record(sources[s as usize], i as usize).expect("a winner's record")
                }
                // (Written already: no references to follow, and never
                // emitted.)
                Source::Known { .. } => KNOWN_RECORD,
                Source::Pdb { types, ids, .. } => if t == 0 { types } else { ids }
                    .get(i as usize)
                    .expect("a winner's record"),
            }
        };
        // A source's local index (in its types, or ids if `id`) as a winner:
        // (whether it is an id, its index before pruning).
        let target = |s: usize, ti: u32, id: bool| -> Option<(bool, u32)> {
            if ti < 0x1000 {
                return None;
            }
            let m = &maps[s];
            let local = (ti - 0x1000) as usize;
            let (class, g) = if m.is_id.is_empty() && m.prefix.is_none() {
                (id, m.map(ti, id))
            } else {
                m.index_at(local)?
            };
            // (A known table's record: written already, never walked.)
            let b = base[usize::from(class)];
            (g >= 0x1000 + b).then(|| (class, g - 0x1000 - b))
        };
        use std::sync::atomic::Ordering;
        // (Each record kept if `reached`, but source lines: written apart.)
        // (A type's record is read only if it is a PDB's: an object's
        // records are types or ids by their kinds, and source lines are ids;
        // a PDB's TPI stream might hold one.)
        let kept =
            |list: &[(Place, u32, u32)], ids: bool, reached: &(dyn Fn(usize) -> bool + Sync)| {
                turbonop_par::map_range(list.len(), 4096, |g| {
                    let p = &list[g].0;
                    reached(g)
                        && (!ids && !matches!(sources[p.0 as usize], Source::Pdb { .. }) || {
                            let r = record(p);
                            !matches!(u16::from_le_bytes([r[2], r[3]]), 0x1606 | 0x1607)
                        })
                })
            };
        let (keep_t, keep_i) = if let Some(roots) = roots {
            // Each forward reference's definitions (by tag key, in order), found
            // while the roots are (the keys worked out in parallel). (Each key's
            // definitions with whether they have been reached yet: a key's list
            // is walked once, however many forward references name it.)
            // (Found ahead, while the image was laid out, if they were:
            // [`Prepared::find_definitions`].)
            // Everything the roots reach, by whichever thread is free (the result
            // is the same in any order): each record claimed once.
            let claims = Claim::new(ty.len(), id.len(), base);
            let claim = |(is_id, g): (bool, u32)| claims.claim_winner(is_id, g);
            let (defs, found) = match definitions {
                Some(defs) => (defs, roots(&maps, &claims)),
                None => {
                    turbonop_par::join(|| find_definitions(&sources, &ty), || roots(&maps, &claims))
                }
            };
            lap("reach: definitions");
            // (Each part's roots claimed as they were found: those claimed
            // first start the walk; the rest were duplicates, of which
            // there are millions.)
            let roots: Vec<(bool, u32)> = found.concat();
            drop(found);
            let parallel = ty.len() + id.len() >= 4096;
            // (Walked in batches, each step for a whole batch at once: a
            // record is found through misses one after another (its
            // winner, its start, its bytes), and a batch's are independent
            // of each other, so they overlap; one by one, each waited.)
            const BATCH: usize = 256;
            let batches: Vec<Vec<(bool, u32)>> = roots.chunks(BATCH).map(<[_]>::to_vec).collect();
            drop(roots);
            type Scratch<'r> = (Vec<type_refs::Ref>, Vec<(u32, &'r [u8])>, Vec<(bool, u32)>);
            let new_scratch = || -> Scratch<'_> { (Vec::new(), Vec::new(), Vec::new()) };
            turbonop_par::traverse(batches, parallel, new_scratch, |batch, more, scratch| {
                let (refs, recs, next) = scratch;
                recs.clear();
                recs.extend(batch.iter().map(|&(is_id, g)| {
                    let list = if is_id { &id } else { &ty };
                    let p = &list[g as usize].0;
                    (p.0, record(p))
                }));
                next.clear();
                for (&(is_id, _), &(s, r)) in batch.iter().zip(recs.iter()) {
                    let kind = u16::from_le_bytes([r[2], r[3]]);
                    // (Source lines are written apart, below.)
                    if matches!(kind, 0x1606 | 0x1607) {
                        continue;
                    }
                    refs.clear();
                    let _ = type_refs::refs(kind, &r[4..], refs);
                    for f in refs.iter() {
                        let o = 4 + f.offset as usize;
                        let ti = u32::from_le_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]]);
                        if let Some(x) = target(s as usize, ti, f.id)
                            && claim(x)
                        {
                            next.push(x);
                        }
                    }
                    if !is_id
                        && let Some((class, key)) = tag_key(r, true)
                        && let Some(d) = definitions_of(&defs, &sources, &ty, class, key)
                        && !d.walked.load(Ordering::Relaxed)
                        && !d.walked.swap(true, Ordering::Relaxed)
                    {
                        for d in d.list() {
                            if claim((false, d)) {
                                next.push((false, d));
                            }
                        }
                    }
                }
                more.extend(next.chunks(BATCH).map(<[_]>::to_vec));
            });
            drop(defs);
            // Kept: what was reached, but source lines (written apart).
            let keep_t = kept(&ty, false, &|g| claims.is_claimed(false, g));
            let keep_i = kept(&id, true, &|g| claims.is_claimed(true, g));
            drop(claims);
            lap("reach: walk");
            (keep_t, keep_i)
        } else {
            (kept(&ty, false, &|_| true), kept(&id, true, &|_| true))
        };
        // Source lines of kept UDTs, one each (the first source's): each
        // id's found in stretches on every core, then the first of each
        // UDT's kept, in order.
        const STRETCH: usize = 1 << 14;
        // (Each one: its UDT, its file's name, its line, its source.)
        type Found<'f> = Vec<(u32, &'f [u8], u32, u32)>;
        let found: Vec<Found<'_>> = turbonop_par::map_range(id.len().div_ceil(STRETCH), 1, |c| {
            let mut out = Vec::new();
            for (p, _, _) in &id[c * STRETCH..((c + 1) * STRETCH).min(id.len())] {
                let r = record(p);
                let kind = u16::from_le_bytes([r[2], r[3]]);
                if !matches!(kind, 0x1606 | 0x1607) || r.len() < 16 {
                    continue;
                }
                let u32_at = |o: usize| u32::from_le_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]]);
                let s = p.0 as usize;
                let Some((false, udt)) = target(s, u32_at(4), false) else {
                    continue;
                };
                if !keep_t[udt as usize] {
                    continue;
                }
                let file: &[u8] = if kind == 0x1606 {
                    // An LF_STRING_ID: the substring list, then the name.
                    let src = u32_at(8);
                    let string = match &sources[s] {
                        Source::Object(_) | Source::Prefixed { .. } => src
                            .checked_sub(0x1000)
                            .and_then(|i| object_record(sources[s], i as usize)),
                        Source::Pdb { ids, .. } => {
                            src.checked_sub(0x1000).and_then(|i| ids.get(i as usize))
                        }
                        Source::Known { .. } => None,
                    };
                    match string {
                        Some(x) if x.len() > 8 && u16::from_le_bytes([x[2], x[3]]) == 0x1605 => {
                            let n = &x[8..];
                            &n[..n.iter().position(|&b| b == 0).unwrap_or(n.len())]
                        }
                        _ => continue,
                    }
                } else {
                    match &sources[s] {
                        Source::Pdb {
                            names: Some(names), ..
                        } => names.get(u32_at(8)).unwrap_or_default(),
                        _ => continue,
                    }
                };
                out.push((udt, file, u32_at(12), p.0));
            }
            out
        });
        let mut lined = vec![false; ty.len()];
        let mut src_lines: Vec<(u32, std::ops::Range<u32>, u32, u32)> = Vec::new();
        let mut src_names: Vec<u8> = Vec::new();
        for (udt, file, line, source) in found.into_iter().flatten() {
            if !std::mem::replace(&mut lined[udt as usize], true) {
                // (A name the last line had too, as a source's UDTs' run
                // together, not added again.)
                let at = match src_lines.last() {
                    Some((_, r, _, _)) if &src_names[r.start as usize..r.end as usize] == file => {
                        r.clone()
                    }
                    _ => {
                        let start = crate::n32(src_names.len());
                        src_names.extend_from_slice(file);
                        start..crate::n32(src_names.len())
                    }
                };
                src_lines.push((udt, at, line, source));
            }
        }
        lap("reach: source lines");
        // Renumbered: the kept records, in order.
        let renumber = |keep: &[bool], base: u32| -> Vec<u32> {
            let mut n = 0x1000 + base;
            keep.iter()
                .map(|&k| {
                    if k {
                        n += 1;
                        n - 1
                    } else {
                        0
                    }
                })
                .collect()
        };
        let new_t = renumber(&keep_t, base[0]);
        let new_i = renumber(&keep_i, base[1]);
        // (A known table's records keep their indices.)
        let to_new = |table: &[u32], b: u32, g: u32| -> u32 {
            if g < 0x1000 + b {
                g
            } else {
                table.get((g - 0x1000 - b) as usize).copied().unwrap_or(0)
            }
        };
        for x in &mut src_lines {
            x.0 = new_t[x.0 as usize];
        }
        let mut maps = maps;
        turbonop_par::for_each_chunk_mut(&mut maps, 1, |ms| {
            for m in ms.iter_mut() {
                if m.is_id.is_empty() {
                    for v in &mut m.types {
                        *v = to_new(&new_t, base[0], *v);
                    }
                    for v in &mut m.ids {
                        *v = to_new(&new_i, base[1], *v);
                    }
                } else {
                    for (v, &i) in m.types.iter_mut().zip(&m.is_id) {
                        *v = if i {
                            to_new(&new_i, base[1], *v)
                        } else {
                            to_new(&new_t, base[0], *v)
                        };
                    }
                }
            }
        });
        // (The shared prefixes again, from their sources renumbered: each
        // header's once, not each user's.)
        let mut renumbered: turbonop_hash::Map<usize, std::sync::Arc<Prefix>> =
            turbonop_hash::Map::default();
        for s in 0..maps.len() {
            let Some(p) = maps[s].prefix.clone() else {
                continue;
            };
            let new = renumbered
                .entry(p.from)
                .or_insert_with(|| {
                    let from = &maps[p.from];
                    let n = p.types.len().min(from.types.len());
                    std::sync::Arc::new(Prefix {
                        types: from.types[..n].to_vec(),
                        is_id: p.is_id.clone(),
                        from: p.from,
                    })
                })
                .clone();
            maps[s].prefix = Some(new);
        }
        let ty: Vec<(Place, u32, u32)> = kept_of(&ty, &keep_t);
        let id: Vec<(Place, u32, u32)> = kept_of(&id, &keep_i);
        lap("reach");
        // 7. The kept records, rewritten, in parallel.
        // (Not what a known source has: it is written already.)
        let known = |s: u32| matches!(sources[s as usize], Source::Known { .. });
        // (Each record made into `dst`, its padded length: its hash.)
        // (`r`: `p`'s record, found by the caller: a batch's at once.)
        let make = |p: &Place, r: &[u8], dst: &mut [u8], refs: &mut Vec<Ref>| -> u32 {
            dst[..r.len()].copy_from_slice(r);
            // Padding (LF_PAD3, LF_PAD2, LF_PAD1), and the length.
            let n = dst.len();
            let pad = n - r.len();
            for (q, b) in dst[r.len()..].iter_mut().enumerate() {
                *b = 0xF0 + u8::try_from(pad - q).expect("small");
            }
            let len = u16::try_from(n - 2).expect("a record under 64 KB");
            dst[..2].copy_from_slice(&len.to_le_bytes());
            let kind = u16::from_le_bytes([r[2], r[3]]);
            refs.clear();
            if type_refs::refs(kind, &r[4..], refs).is_ok() {
                let map = &maps[p.0 as usize];
                for f in refs.iter() {
                    let o = 4 + f.offset as usize;
                    let ti = u32::from_le_bytes([dst[o], dst[o + 1], dst[o + 2], dst[o + 3]]);
                    let id = match &sources[p.0 as usize] {
                        Source::Object(_) | Source::Prefixed { .. } => false,
                        Source::Pdb { .. } | Source::Known { .. } => f.id,
                    };
                    dst[o..o + 4].copy_from_slice(&map.map(ti, id).to_le_bytes());
                }
            }
            crate::streams::type_hash(dst)
        };
        // The kept records, rewritten (into `out`, if given), and, if
        // `tags`, their tags' names' hashes.
        let emit = |list: &[(Place, u32, u32)],
                    out: Option<&dyn RecordsOut>,
                    tags: bool|
         -> (Stream, TypeTags) {
            // (Found on every core: each size read from its source's record.)
            let places: Vec<Place> = turbonop_par::map_chunks(list, 1 << 16, |part| {
                let mut out = Vec::with_capacity(part.len());
                out.extend(part.iter().map(|x| x.0).filter(|p| !known(p.0)));
                out
            });
            const BATCH: usize = 256;
            // (A batch's records found first, then their sizes read: a
            // record is found through misses one after another, and a
            // batch's overlap.)
            let sizes: Vec<u32> = turbonop_par::map_chunks(&places, 1 << 14, |part| {
                let mut out = Vec::with_capacity(part.len());
                let mut records: Vec<&[u8]> = Vec::with_capacity(BATCH);
                for batch in part.chunks(BATCH) {
                    records.clear();
                    records.extend(batch.iter().map(&record));
                    out.extend(
                        records
                            .iter()
                            .map(|r| u32::try_from(r.len().next_multiple_of(4)).expect("small")),
                    );
                }
                out
            });
            let mut offsets = Vec::with_capacity(sizes.len());
            let mut total = 0u32;
            for &z in &sizes {
                offsets.push(total);
                total = total.checked_add(z).expect("type records under 4 GB");
            }
            let n = places.len();
            let tag_runs: std::sync::Mutex<Vec<Vec<(u32, u128)>>> =
                std::sync::Mutex::new(Vec::new());
            let tag_runs_add = |run: Vec<(u32, u128)>| {
                if !run.is_empty() {
                    tag_runs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(run);
                }
            };
            let (records, hashes) = match out {
                None => {
                    let mut records = vec![0u8; total as usize];
                    let mut hashes = vec![0u32; n];
                    // Chunks of records, each given its part of the buffer.
                    const CHUNK: usize = 2048;
                    let mut parts: Vec<(usize, &mut [u8], &mut [u32])> = Vec::new();
                    let mut rest: &mut [u8] = &mut records;
                    let mut hrest: &mut [u32] = &mut hashes;
                    let mut start = 0usize;
                    while start < n {
                        let end = (start + CHUNK).min(n);
                        let bytes = offsets.get(end).map_or(total, |&o| o) - offsets[start];
                        let (mine, tail) = rest.split_at_mut(bytes as usize);
                        let (hm, htail) = hrest.split_at_mut(end - start);
                        parts.push((start, mine, hm));
                        rest = tail;
                        hrest = htail;
                        start = end;
                    }
                    turbonop_par::for_each_chunk_mut(&mut parts, 1, |ps| {
                        let mut refs = Vec::new();
                        let mut found = Vec::new();
                        let mut records: Vec<&[u8]> = Vec::new();
                        for (start, out, hs) in ps.iter_mut() {
                            records.clear();
                            records.extend(places[*start..*start + hs.len()].iter().map(&record));
                            let mut at = 0usize;
                            for (j, h) in hs.iter_mut().enumerate() {
                                let k = *start + j;
                                let size = sizes[k] as usize;
                                let dst = &mut out[at..at + size];
                                *h = make(&places[k], records[j], dst, &mut refs);
                                if tags && let Some(t) = tag_hash(dst) {
                                    found.push((crate::n32(k), t));
                                }
                                at += size;
                            }
                        }
                        tag_runs_add(found);
                    });
                    drop(parts);
                    (records, hashes)
                }
                Some(out) => {
                    // (Each run's records made where it is written: those
                    // that cross its ends made whole apart, each hashed
                    // (and its tag found) by the run it starts in.)
                    let hashes: Vec<std::sync::atomic::AtomicU32> = (0..n)
                        .map(|_| std::sync::atomic::AtomicU32::new(0))
                        .collect();
                    out.records(total as usize, &offsets, &|from, dst| {
                        let end = from + dst.len();
                        let mut k = offsets
                            .partition_point(|&o| o as usize <= from)
                            .saturating_sub(1);
                        let (mut refs, mut whole, mut found) = (Vec::new(), Vec::new(), Vec::new());
                        // (The run's records found first: see the sizes.)
                        let first = k;
                        let last =
                            first + offsets[first..].partition_point(|&o| (o as usize) < end);
                        let records: Vec<&[u8]> = places[first..last].iter().map(&record).collect();
                        while k < n && (offsets[k] as usize) < end {
                            let r = records[k - first];
                            let (o, size) = (offsets[k] as usize, sizes[k] as usize);
                            let h = if o >= from && o + size <= end {
                                let d = &mut dst[o - from..o - from + size];
                                let h = make(&places[k], r, d, &mut refs);
                                if tags && let Some(t) = tag_hash(d) {
                                    found.push((crate::n32(k), t));
                                }
                                h
                            } else {
                                whole.clear();
                                whole.resize(size, 0);
                                let h = make(&places[k], r, &mut whole, &mut refs);
                                let (a, b) = (o.max(from), (o + size).min(end));
                                dst[a - from..b - from].copy_from_slice(&whole[a - o..b - o]);
                                if o >= from
                                    && tags
                                    && let Some(t) = tag_hash(&whole)
                                {
                                    found.push((crate::n32(k), t));
                                }
                                h
                            };
                            if o >= from {
                                hashes[k].store(h, std::sync::atomic::Ordering::Relaxed);
                            }
                            k += 1;
                        }
                        tag_runs_add(found);
                    });
                    let hashes = hashes
                        .into_iter()
                        .map(std::sync::atomic::AtomicU32::into_inner)
                        .collect();
                    (Vec::new(), hashes)
                }
            };
            let tags = if tags {
                TypeTags::from_runs(
                    n,
                    tag_runs
                        .into_inner()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                )
            } else {
                TypeTags::default()
            };
            (
                Stream {
                    records,
                    offsets,
                    hashes,
                    sources: places.iter().map(|p| p.0).collect(),
                },
                tags,
            )
        };
        let known_count = |list: &[(Place, u32, u32)]| {
            crate::n32(
                turbonop_par::map_chunks(list, 1 << 16, |part| {
                    vec![part.iter().filter(|x| known(x.0.0)).count()]
                })
                .into_iter()
                .sum::<usize>(),
            )
        };
        let known_counts = [known_count(&ty) + base[0], known_count(&id) + base[1]];
        let ((types, tags), (ids, _)) =
            turbonop_par::join(|| emit(&ty, out, true), || emit(&id, None, false));
        lap("emit");
        let [ty_hashes, id_hashes] = hashes;
        let kept_hashes = |h: Vec<u128>, keep: &[bool]| -> Vec<u128> {
            if h.is_empty() {
                return h;
            }
            kept_of(&h, keep)
        };
        Merged {
            types,
            ids,
            maps,
            src_lines,
            src_names,
            hashes: [
                kept_hashes(ty_hashes, &keep_t),
                kept_hashes(id_hashes, &keep_i),
            ],
            known: known_counts,
            tags,
        }
    }
}

/// The items of `list` that `keep` keeps (by place; none past its end), in
/// order: found by stretches on every core.
fn kept_of<T: Copy + Send + Sync>(list: &[T], keep: &[bool]) -> Vec<T> {
    turbonop_par::kept(list, |i| keep.get(i).copied().unwrap_or(false))
}

/// Each forward reference's definitions among the type winners `ty` (of
/// `sources`), by tag key, in order: made in parts (by key), each part on
/// its own core, each key's list in order.
fn find_definitions(sources: &[&Source<'_>], ty: &[Winner]) -> Vec<Definitions> {
    // (Each batch's records found first, then their keys: a record is
    // found through misses one after another, and a batch's overlap.)
    let keys =
        turbonop_par::map_chunks(ty, 1024, |part| {
            let mut out = Vec::with_capacity(part.len());
            let mut records: Vec<&[u8]> = Vec::with_capacity(256);
            for batch in part.chunks(256) {
                records.clear();
                records.extend(batch.iter().map(|(p, _, _)| winner_record(sources, p)));
                out.extend(records.iter().map(|r| {
                    tag_key(r, false).map(|(class, key)| (class, key, key_hash(class, key)))
                }));
            }
            out
        });
    // (Each stretch's records by part, in order: each part then reads its
    // own alone, not every key.)
    const STRETCH: usize = 1 << 16;
    let by_part: Vec<Vec<Vec<u32>>> =
        turbonop_par::map_range(keys.len().div_ceil(STRETCH), 1, |c| {
            let mut parts = vec![Vec::new(); DEFINITION_SHARDS];
            let end = ((c + 1) * STRETCH).min(keys.len());
            for (g, k) in keys.iter().enumerate().take(end).skip(c * STRETCH) {
                if let Some((_, _, h)) = *k {
                    parts[definition_shard(h)].push(crate::n32(g));
                }
            }
            parts
        });
    turbonop_par::map_range(DEFINITION_SHARDS, 1, |part| {
        let mut table = hashbrown::HashTable::<Definition>::new();
        table.reserve(by_part.iter().map(|p| p[part].len()).sum(), |d| d.hash);
        for &g in by_part.iter().flat_map(|p| &p[part]) {
            if let Some((class, key, hash)) = keys[g as usize] {
                let same = |d: &Definition| {
                    d.hash == hash
                        && keys[d.first as usize].is_some_and(|(c, k, _)| (c, k) == (class, key))
                };
                match table.entry(hash, same, |d| d.hash) {
                    hashbrown::hash_table::Entry::Occupied(mut e) => e.get_mut().more.push(g),
                    hashbrown::hash_table::Entry::Vacant(e) => {
                        e.insert(Definition {
                            hash,
                            first: g,
                            walked: std::sync::atomic::AtomicBool::new(false),
                            more: Vec::new(),
                        });
                    }
                }
            }
        }
        Definitions { table }
    })
}

/// The definitions of the tag key (`class`, `key`) of a forward reference
/// (if any): found in `defs` by the key's hash, each candidate's key read
/// from its first definition's record (a winner of `ty`, of `sources`).
fn definitions_of<'d>(
    defs: &'d [Definitions],
    sources: &[&Source<'_>],
    ty: &[Winner],
    class: u16,
    key: &[u8],
) -> Option<&'d Definition> {
    let hash = key_hash(class, key);
    defs[definition_shard(hash)].table.find(hash, |d| {
        d.hash == hash
            && tag_key(winner_record(sources, &ty[d.first as usize].0), false)
                .is_some_and(|(c, k)| (c, k) == (class, key))
    })
}

/// The record of winner `p` (of `sources`).
fn winner_record<'s>(sources: &[&'s Source<'_>], &(s, t, i): &Place) -> &'s [u8] {
    match sources[s as usize] {
        Source::Object(_) | Source::Prefixed { .. } => {
            object_record(sources[s as usize], i as usize).expect("a winner's record")
        }
        // (Written already: no references to follow, and never emitted.)
        Source::Known { .. } => KNOWN_RECORD,
        Source::Pdb { types, ids, .. } => if t == 0 { types } else { ids }
            .get(i as usize)
            .expect("a winner's record"),
    }
}

/// The tag key a forward reference and its definitions share: kind
/// (classes and structures alike), and unique name (or name): of a tag
/// record that is a forward reference if `forward`, a definition if not
/// (none of the other's).
fn tag_key(record: &[u8], forward: bool) -> Option<(u16, &[u8])> {
    let (props, rest) = crate::streams::tag_props_and_rest(record)?;
    // (The other kind's: its names not looked for.)
    if (props & 0x80 != 0) != forward {
        return None;
    }
    let kind = u16::from_le_bytes([record[2], record[3]]);
    let class = if matches!(kind, 0x1504 | 0x1505 | 0x1519) {
        0x1504
    } else {
        kind
    };
    let end = memchr::memchr(0, rest)?;
    let (name, after) = (&rest[..end], &rest[end + 1..]);
    // (The unique name, if it has one; else, or if it's empty, the name.)
    if props & 0x200 != 0
        && let Some(e) = memchr::memchr(0, after).filter(|&e| e > 0)
    {
        return Some((class, &after[..e]));
    }
    Some((class, name))
}
