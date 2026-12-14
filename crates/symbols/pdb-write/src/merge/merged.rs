//! What a merge makes: the streams' records, each source's new indices,
//! the tags' names.

use super::hashing::name_hash;
use super::index::{MergedIndex, SourceIndex};

/// A source's new indices.
#[derive(Clone, Debug, Default)]
pub struct IndexMap {
    /// For an object, every record's (but its [`IndexMap::prefix`]'s); for
    /// a PDB, its TPI records'.
    pub types: Vec<MergedIndex>,
    /// For a PDB, its IPI records' (empty for an object).
    pub ids: Vec<MergedIndex>,
    /// For an object, whether each record is an id (its new index the
    /// IPI's).
    pub is_id: Vec<bool>,
    /// Why the source's records couldn't be merged, if they couldn't (its
    /// symbols' indices are then all 0, `T_NOTYPE`).
    pub error: Option<String>,
    /// For an object whose first records are a precompiled header's merged
    /// once ([`Prehashed::with_shared_prefix`](super::Prehashed::with_shared_prefix)): their indices, one list
    /// for all the header's users; `types` and `is_id` the rest's.
    pub prefix: Option<std::sync::Arc<Prefix>>,
}

/// A shared prefix's records' new indices (see [`IndexMap::prefix`]).
#[derive(Clone, Debug, Default)]
pub struct Prefix {
    pub types: Vec<MergedIndex>,
    pub is_id: Vec<bool>,
    /// The source whose first records they are (by place).
    pub from: usize,
}

impl IndexMap {
    /// The new index of `ti` (an index into the source's types, or its ids
    /// if `id`, for a PDB source).
    pub fn map(&self, ti: SourceIndex, id: bool) -> MergedIndex {
        let Some(local) = ti.record() else {
            return MergedIndex::same(ti);
        };
        if let Some(p) = &self.prefix {
            return match p.types.get(local) {
                Some(&v) => v,
                None => self
                    .types
                    .get(local - p.types.len())
                    .copied()
                    .unwrap_or_default(),
            };
        }
        let table = if id && !self.ids.is_empty() {
            &self.ids
        } else {
            &self.types
        };
        table.get(local).copied().unwrap_or_default()
    }

    /// An object's record `local`'s new index and whether it's an id.
    pub(super) fn index_at(&self, local: usize) -> Option<(bool, MergedIndex)> {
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

/// Where a UDT is defined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceLine {
    pub udt: MergedIndex,
    /// Its file's name: where it is in [`Merged::src_names`].
    pub file: std::ops::Range<u32>,
    pub line: u32,
    /// The source that says so.
    pub source: u32,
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
    /// `LF_UDT_MOD_SRC_LINE`.
    pub src_lines: Vec<SourceLine>,
    /// The source lines' file names, one after another (not a copy of each
    /// on its own: two million on chrome.dll).
    pub src_names: Vec<u8>,
    /// Each kept type's and id's hash, in order (the TPI's, the IPI's): a
    /// next merge's [`Prehashed::from_hashes`](super::Prehashed::from_hashes) for this one's PDB (empty if not
    /// kept: [`prepare_inputs_keeping`](super::prepare_inputs_keeping)).
    pub hashes: [Vec<u128>; 2],
    /// How many of the types and ids (first) a [`Source::Known`](super::Source::Known) has: not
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
    pub(super) fn from_runs(n: usize, mut runs: Vec<Vec<(u32, u128)>>) -> TypeTags {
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
pub(super) fn tag_hash(record: &[u8]) -> Option<u128> {
    let (_, rest) = crate::streams::tag_props_and_rest(record)?;
    Some(name_hash(&rest[..rest.iter().position(|&b| b == 0)?]))
}

/// Where a merge's type records (the TPI's) go as they are made, not held
/// ([`Prepared::finish_claiming_into`](super::Prepared::finish_claiming_into)): a PDB's file, say.
pub trait RecordsOut: Sync {
    /// The records: `len` bytes, each at its offset in `offsets`;
    /// `fill(from, dst)` makes those at `from` (an offset among them, any)
    /// into `dst` (no further than `len`), on any thread.
    fn records(&self, len: usize, offsets: &[u32], fill: &(dyn Fn(usize, &mut [u8]) + Sync));
}
