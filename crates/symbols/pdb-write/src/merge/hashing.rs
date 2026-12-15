//! Records' hashes: each one's covers its bytes and, in place of each
//! index it holds, the hash of the record that index names.

use super::index::SourceIndex;
use super::records::{ObjectRecords, Records, index_at, kind_of};
use super::{FIRST_RECORD, Source};
use turbonop_codeview::type_refs::{self, Ref};
use turbonop_codeview::types::leaf;

/// Id records' kinds (they go in the IPI).
pub fn is_id_kind(kind: u16) -> bool {
    (leaf::LF_FUNC_ID..=leaf::LF_UDT_MOD_SRC_LINE).contains(&kind)
}

/// Kinds that are dropped: they describe how types were stored, not types.
fn is_dropped_kind(kind: u16) -> bool {
    matches!(
        kind,
        leaf::LF_ENDPRECOMP | leaf::LF_TYPESERVER2 | leaf::LF_TYPESERVER | leaf::LF_PRECOMP
    )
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

/// The multipliers.
const K: [u64; 4] = [
    0x9E37_79B9_7F4A_7C15,
    0xC2B2_AE3D_27D4_EB4F,
    0x1656_67B1_9E37_79F9,
    0xD6E8_FEB8_6659_FD93,
];

/// `x` times `y`, its two halves folded together.
fn fold(x: u64, y: u64) -> u64 {
    let p = u128::from(x) * u128::from(y);
    crate::low_half(p) ^ crate::high_half(p)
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
pub(super) fn widened(global: u64) -> u128 {
    (u128::from(fold(global ^ K[0], K[1])) << 64) | u128::from(global)
}

/// One record's hash, of `kind`: its kind, its bytes, and in place of
/// each index its target's hash (`hash_of`: the hash of a non-simple
/// index's record).
pub(super) fn record_hash(
    record: &[u8],
    refs: &mut Vec<Ref>,
    hash_of: impl Fn(SourceIndex, bool) -> Option<u128>,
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
    hash_of: impl Fn(SourceIndex, bool) -> Option<u128>,
) -> Result<u128, String> {
    let global = crate::ghash::record(record, refs, |ti, id| {
        hash_of(SourceIndex::new(ti), id).map(crate::low_half)
    })?;
    global.map(widened).ok_or_else(|| {
        let kind = kind_of(record);
        format!("a type record (kind {kind:#06x}) refers to a record not before it")
    })
}

/// One record's [`TypeHash::Folded`] hash: its kind, its bytes, and in place of each index
/// its target's hash (`hash_of`: the hash of a non-simple index's record).
fn folded_hash(
    record: &[u8],
    refs: &mut Vec<Ref>,
    hash_of: impl Fn(SourceIndex, bool) -> Option<u128>,
) -> Result<u128, String> {
    if record.len() < 4 {
        return Err("a truncated type record".into());
    }
    let kind = kind_of(record);
    let body = &record[4..];
    refs.clear();
    type_refs::refs(kind, body, refs).map_err(|e| e.to_string())?;
    let mut h = Hasher::new(kind, body.len());
    let mut at = 0usize;
    for r in refs.iter() {
        let o = r.offset as usize;
        h.bytes(&body[at..o]);
        let ti = index_at(body, o);
        if ti < FIRST_RECORD {
            h.word(u64::from(ti) | (1 << 63));
        } else {
            let t = hash_of(SourceIndex::new(ti), r.id).ok_or_else(|| {
                format!("a type record (kind {kind:#06x}) refers to {ti:#x}, not an earlier record")
            })?;
            h.word(crate::high_half(t));
            h.word(crate::low_half(t));
        }
        at = o + 4;
    }
    h.bytes(&body[at..]);
    Ok(h.finish())
}

/// A table of records' hashes, and each one's flags ([`ID`], [`DROPPED`]),
/// apart (a hash and its flags together would take 32 bytes, padded).
#[derive(Default)]
pub(super) struct HashedTable {
    /// Each record's hash and flags, but the first `skipped`'s.
    pub(super) hashes: Vec<u128>,
    pub(super) flags: Vec<u8>,
    /// How many first records have neither here: another source's (see
    /// [`Prehashed::with_shared_prefix`](super::Prehashed::with_shared_prefix)).
    pub(super) skipped: usize,
}

/// The record is an id (it goes in the IPI).
pub(super) const ID: u8 = 1;
/// The record is dropped (it describes how types were stored).
pub(super) const DROPPED: u8 = 2;

impl HashedTable {
    /// No records.
    pub(super) const EMPTY: HashedTable = HashedTable {
        hashes: Vec::new(),
        flags: Vec::new(),
        skipped: 0,
    };

    pub(super) fn with_capacity(n: usize) -> HashedTable {
        HashedTable {
            hashes: Vec::with_capacity(n),
            flags: Vec::with_capacity(n),
            skipped: 0,
        }
    }

    pub(super) fn push(&mut self, hash: u128, flags: u8) {
        self.hashes.push(hash);
        self.flags.push(flags);
    }

    /// `records`' hashes and flags added, at once.
    pub(super) fn extend_from(&mut self, records: &[(u128, u8)]) {
        self.hashes.extend(records.iter().map(|r| r.0));
        self.flags.extend(records.iter().map(|r| r.1));
    }

    pub(super) fn len(&self) -> usize {
        self.skipped + self.flags.len()
    }

    /// Record `i`'s flags (0 for one skipped).
    pub(super) fn flags_at(&self, i: usize) -> u8 {
        i.checked_sub(self.skipped)
            .and_then(|i| self.flags.get(i))
            .copied()
            .unwrap_or(0)
    }

    /// The hash of the record at `ti` (a type index), unless it is dropped.
    pub(super) fn hash_of(&self, ti: SourceIndex) -> Option<u128> {
        let i = ti.record()?.checked_sub(self.skipped)?;
        let h = *self.hashes.get(i)?;
        (self.flags.get(i)? & DROPPED == 0).then_some(h)
    }
}

/// A source's records' hashes: its types (or every record, for an object)
/// and its ids.
pub(super) type HashedSource = (HashedTable, HashedTable);

/// Hashes a source's records (or says why they can't be), by `kind`.
pub(super) fn hash_source(source: &Source<'_>, kind: TypeHash) -> Result<HashedSource, String> {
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
        Source::Pdb { types, ids, .. } => hash_pdb(types, ids, &[], &[], kind),
    }
}

/// A PDB's `types`' and `ids`' hashes, by `kind`: the first ones' are
/// `known_types` and `known_ids`, the rest made.
pub(super) fn hash_pdb(
    types: &Records<'_>,
    ids: &Records<'_>,
    known_types: &[u128],
    known_ids: &[u128],
    kind: TypeHash,
) -> Result<HashedSource, String> {
    let mut refs = Vec::new();
    let mut t = HashedTable::with_capacity(types.len());
    for &h in known_types.iter().take(types.len()) {
        t.push(h, 0);
    }
    for r in types.iter().skip(t.len()) {
        let hash = record_hash(r, &mut refs, |ti, _| t.hash_of(ti), kind)?;
        t.push(hash, 0);
    }
    let mut d = HashedTable::with_capacity(ids.len());
    for &h in known_ids.iter().take(ids.len()) {
        d.push(h, ID);
    }
    for r in ids.iter().skip(d.len()) {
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

/// [`hash_source`], but an object's that came with clang's hashes, all
/// of them (none zero), not taken yet: its table's flags alone, and the
/// hashes (its `.debug$H`'s), for [`bin_run`](super::bins::bin_run) to take as it bins them.
pub(super) fn hash_source_deferred<'a>(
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
pub(super) fn hash_object<'r>(
    records: impl IntoIterator<Item = &'r [u8]>,
    out: &mut HashedTable,
    refs: &mut Vec<Ref>,
    hashing: TypeHash,
) -> Result<(), String> {
    for r in records {
        let flags = flags_of_record(r);
        if flags & DROPPED != 0 {
            out.push(0, DROPPED);
            continue;
        }
        let hash = record_hash(r, refs, |ti, _| out.hash_of(ti), hashing)?;
        out.push(hash, flags);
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

/// A record's flags, by its kind (a record too short for one: none).
pub(super) fn flags_of_record(record: &[u8]) -> u8 {
    if record.len() >= 4 {
        flags_of(kind_of(record))
    } else {
        0
    }
}

/// A record's flags, by its kind ([`ID`], [`DROPPED`]).
pub(super) fn flags_of(kind: u16) -> u8 {
    if is_dropped_kind(kind) {
        DROPPED
    } else if is_id_kind(kind) {
        ID
    } else {
        0
    }
}

/// The hashes and flags (see [`Prehashed::with_prefix`](super::Prehashed::with_prefix)) of an object's
/// `records`, hashed by `kind` as a merge hashes them: a precompiled
/// header's, to be kept for its users.
pub fn hash_records(records: &[&[u8]], kind: TypeHash) -> Result<Vec<(u128, u8)>, String> {
    let mut out = HashedTable::with_capacity(records.len());
    hash_object(records.iter().copied(), &mut out, &mut Vec::new(), kind)?;
    Ok(out.hashes.into_iter().zip(out.flags).collect())
}
