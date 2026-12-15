//! Records' hashes by shard: each shard's then numbered on a core of its
//! own.

use super::hashing::{DROPPED, HashedSource, HashedTable, widened};
use super::index::MergedIndex;

/// How many shards the hashes are numbered in.
pub(super) const SHARDS: usize = 256;

/// The shard a hash is in.
fn shard(h: u128) -> usize {
    (h as usize) % SHARDS
}

/// A run of sources' records by shard (one source's, or a batch's), by
/// shard and then by source, one after another: each one's hash (its low
/// half, and its high half unless every one's is [`widened`]'s of its low
/// (clang's, as [`TypeHash::Global`](super::TypeHash::Global) merges have them): 8 bytes a record,
/// not 16), and its
/// table (the top bit: 0 types or object, 1 PDB ids) and index, apart (so
/// that a shard reads its hashes in order); and where each (shard, source)
/// starts (one more: the end). A shard's records, source after source, are
/// one run: read in order.
#[derive(Clone, Default)]
pub(super) struct Bins {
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
    pub(super) fn get(&self, k: usize, j: usize) -> (BinHashes<'_>, &[u32]) {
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

    /// Its hashes freed (the entries kept: see [`super::numbering::number`]).
    pub(super) fn free_hashes(&mut self) {
        self.low = Vec::new();
        self.high = Vec::new();
    }

    /// Shard `k`'s bin of the run's source `j`: its entries alone (its
    /// hashes may be freed: see [`super::numbering::number`]).
    pub(super) fn entries_of(&self, k: usize, j: usize) -> &[u32] {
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
pub(super) struct BinHashes<'b> {
    low: &'b [u64],
    high: &'b [u64],
}

impl BinHashes<'_> {
    /// Hash `i`.
    #[inline]
    pub(super) fn at(&self, i: usize) -> u128 {
        match self.high.get(i) {
            Some(&h) => u128::from(h) << 64 | u128::from(self.low[i]),
            None => widened(self.low[i]),
        }
    }
}

/// No records' indices fixed ([`Prehashed::fixed`](super::Prehashed::fixed)).
pub(super) const NO_FIXED: [Vec<MergedIndex>; 2] = [Vec::new(), Vec::new()];

/// `h`'s records binned by shard (but those dropped, those whose index is
/// `fixed`: the types' and the ids', a nonzero index each; and the first
/// `skip` of the first table, another source's: see
/// [`Prehashed::with_shared_prefix`](super::Prehashed::with_shared_prefix)).
pub(super) fn bin(h: &mut HashedSource, fixed: &[Vec<MergedIndex>; 2], skip: usize) -> Bins {
    bin_run(&mut [Some((h, fixed, skip, None))])
}

/// A source of a run to bin ([`bin_run`]): its hashes, its fixed indices,
/// how many first records skipped, and its first table's hashes, if they
/// are clang's, not made (its `.debug$H`'s: [`widened`] as they are
/// binned, not copied to the table first).
pub(super) type RunSource<'r> = (
    &'r mut HashedSource,
    &'r [Vec<MergedIndex>; 2],
    usize,
    Option<&'r [u8]>,
);

/// A run of sources' records binned by shard, as [`bin`] bins one's (a
/// source that is `None`: none).
pub(super) fn bin_run(run: &mut [Option<RunSource<'_>>]) -> Bins {
    // (Sorted by shard and source, counted first: each record binned in one
    // place, with two allocations for all the shards and sources.)
    fn binned<'l>(
        list: &'l HashedTable,
        fixed: &'l [MergedIndex],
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
                i >= skip
                    && f & DROPPED == 0
                    && fixed.get(i).is_none_or(|&v| v == MergedIndex::NONE)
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
    ) -> impl Iterator<
        Item = (
            u32,
            &'r HashedTable,
            &'r [MergedIndex],
            usize,
            Option<&'r [u8]>,
        ),
    > {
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
                all_widened &= known_widened || widened(crate::low_half(hash)) == hash;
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
                assert!(
                    i <= ENTRY_INDEX as usize,
                    "fewer than 2 billion records in a source"
                );
                let x = shard(hash) * m + j;
                let o = at[x] as usize;
                at[x] += 1;
                low[o] = crate::low_half(hash);
                if !all_widened {
                    high[o] = crate::high_half(hash);
                }
                entries[o] = t << ENTRY_TABLE_SHIFT | crate::n32(i);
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

/// A bin entry's table and index.
pub(super) fn bin_entry(e: u32) -> (u8, u32) {
    (u8::from(e >> ENTRY_TABLE_SHIFT != 0), e & ENTRY_INDEX)
}

/// A bin entry: its record's table (1: a PDB's ids) in its top bit, its
/// index in the table in the others.
const ENTRY_TABLE_SHIFT: u32 = 31;
const ENTRY_INDEX: u32 = (1 << ENTRY_TABLE_SHIFT) - 1;
