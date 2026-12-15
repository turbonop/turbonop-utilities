//! The sources' records numbered: which of those alike is kept (the
//! first), in what order, and each source's new indices.

use super::bins::{Bins, NO_FIXED, RunSource, SHARDS, bin_entry, bin_run};
use super::hashing::{HashedSource, HashedTable, ID, TypeHash, hash_source_deferred, widened};
use super::index::MergedIndex;
use super::merged::{IndexMap, Prefix};
use super::prehashed::{KnownIndices, Prehashed};
use super::{Place, Source, Winner};
use std::sync::atomic::{AtomicU32, Ordering};

/// The sources' records, numbered.
pub(super) struct Numbered {
    /// The types' winners, in order.
    pub types: Vec<Winner>,
    /// The ids'.
    pub ids: Vec<Winner>,
    /// Each source's new indices.
    pub maps: Vec<IndexMap>,
    /// Each winner's hash (types', ids'), if they're kept.
    pub hashes: [Vec<u128>; 2],
    /// How many types and ids a known table ([`Prehashed::known`]) has:
    /// numbered first, the winners after them.
    pub base: [u32; 2],
}

/// Numbers the sources' records. Sources with hashes (`pre`) aren't hashed
/// again (`taken`: their bins, where this merge alone has them); a known
/// table ([`Prehashed::known`]) must be the first source. `hashes_kept`:
/// whether the winners' hashes are wanted.
pub(super) fn number(
    sources: &[&Source<'_>],
    pre: &[Option<&Prehashed<'_>>],
    taken: Vec<Option<Bins>>,
    kind: TypeHash,
    hashes_kept: bool,
) -> Numbered {
    // (A known table: the first source's, its records numbered first.)
    let known: Option<&dyn KnownIndices> = pre
        .first()
        .copied()
        .flatten()
        .and_then(|p| p.table.as_deref());
    assert!(
        pre.iter().skip(1).flatten().all(|p| p.table.is_none()),
        "a known table is the first source"
    );
    let base = match (known, sources.first()) {
        (Some(_), Some(Source::Known { types, ids })) => [*types, *ids],
        _ => [0, 0],
    };
    let mut lap = crate::laps("  merge");
    // 1. Every source's hashes, by shard (records that are dropped, or of a
    // source that failed, take no part).
    let mut hashed = Hashed::new(sources, pre, taken, kind);
    if crate::timing() {
        let records: usize = (0..sources.len())
            .map(|s| hashed.tables(s))
            .map(|(a, b)| a.len() + b.len())
            .sum();
        eprintln!("  merge: {} sources, {records} records", sources.len());
    }
    lap("hash");
    // 2. The sources in groups that share bins.
    let groups = groups_of(&hashed, sources.len());
    // 3. Each shard's first occurrences.
    // (Each thread's shards in turn, one map's room reused for them all:
    // not a table made and given back for each shard.)
    let shard_ids: Vec<usize> = (0..SHARDS).collect();
    let mut shards: Vec<Shard> = turbonop_par::map_chunks(&shard_ids, 1, |ks| {
        let mut kept = None;
        ks.iter()
            .map(|&k| Shard::of(k, &mut kept, &hashed, &groups, known, kind, hashes_kept))
            .collect()
    });
    hashed.free_hashes();
    if crate::timing() {
        let winners: usize = shards.iter().map(|s| s.winners.len()).sum();
        eprintln!("  merge: {winners} records unique");
    }
    lap("shards");
    // 4. The winners in order, types and ids apart; their new indices.
    let per_source = winners_in_order(&hashed, &groups, &shards);
    give_new_indices(&per_source, &mut shards, base);
    let (types, ids): (Vec<Vec<Winner>>, Vec<Vec<Winner>>) = per_source.into_iter().unzip();
    let (types, ids) = turbonop_par::join(|| types.concat(), || ids.concat());
    lap("order");
    // 5. Each source's map.
    let mut maps = index_maps(sources, &hashed, &groups, &shards);
    // (A shared prefix's indices: its source's, one list for all its users.)
    share_prefixes(&mut maps, pre);
    // (The slots and bin entries done with: freed.)
    drop(hashed);
    for sh in &mut shards {
        sh.slots = Vec::new();
        sh.starts = Vec::new();
    }
    lap("maps");
    // (Each winner's hash, in order: a merge's record hashes, for the next,
    // if wanted.)
    let hashes = [&types, &ids].map(|list| {
        if !hashes_kept {
            return Vec::new();
        }
        turbonop_par::map(list, 1 << 14, |w| {
            shards[w.shard as usize].hashes[w.slot as usize]
        })
    });
    Numbered {
        types,
        ids,
        maps,
        hashes,
        base,
    }
}

/// A source's hashes, or why it has none; `None` if it was hashed before.
type HashedHere = Option<Result<HashedSource, String>>;

/// The sources' records hashed and binned: here, a batch of sources at a
/// time, or before ([`Prehashed`]).
struct Hashed<'x> {
    /// The sources hashed before.
    pre: &'x [Option<&'x Prehashed<'x>>],
    /// The others, hashed here.
    fresh: Vec<HashedHere>,
    /// Their bins, each batch's together: a shard then reads a batch's
    /// records of it in one run, not a few from each source.
    batch_bins: Vec<Bins>,
    /// How many sources a batch is.
    per: usize,
    /// The bins of the sources hashed before that this merge alone has.
    taken: Vec<Option<Bins>>,
}

/// The tables of a source that couldn't be hashed: none of its records.
static NO_TABLES: HashedSource = (HashedTable::EMPTY, HashedTable::EMPTY);

impl<'x> Hashed<'x> {
    /// The sources not hashed before hashed by `kind`, in parallel.
    fn new(
        sources: &[&Source<'_>],
        pre: &'x [Option<&'x Prehashed<'x>>],
        taken: Vec<Option<Bins>>,
        kind: TypeHash,
    ) -> Hashed<'x> {
        let per = (sources.len() / 1024).clamp(1, 64);
        let batch_ids: Vec<usize> = (0..sources.len().div_ceil(per)).collect();
        let batches: Vec<(Vec<HashedHere>, Bins)> =
            turbonop_par::map_balanced(&batch_ids, 1, |&b| {
                let range = b * per..sources.len().min((b + 1) * per);
                let (mut hashed, globals): (Vec<HashedHere>, Vec<_>) = range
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
        let (fresh, batch_bins): (Vec<Vec<HashedHere>>, Vec<Bins>) = batches.into_iter().unzip();
        let fresh: Vec<HashedHere> = fresh.into_iter().flatten().collect();
        Hashed {
            pre,
            fresh,
            batch_bins,
            per,
            taken,
        }
    }

    /// Source `s`'s hashes, or why it has none.
    fn source(&self, s: usize) -> &Result<HashedSource, String> {
        match (&self.fresh[s], self.pre[s]) {
            (Some(h), _) => h,
            (None, Some(p)) => &p.hashed,
            (None, None) => unreachable!("a source not hashed is hashed here"),
        }
    }

    /// Source `s`'s tables (its types' or records', and its ids').
    fn tables(&self, s: usize) -> &HashedSource {
        self.source(s).as_ref().unwrap_or(&NO_TABLES)
    }

    /// The bins source `s` is in, and its place among their sources: its
    /// batch's, or a source's hashed before, its own (taken, or lent by
    /// one that another merge has too).
    fn bins(&self, s: usize) -> (&Bins, usize) {
        match (self.pre[s], &self.taken[s]) {
            (None, _) => (&self.batch_bins[s / self.per], s % self.per),
            (Some(_), Some(bins)) => (bins, 0),
            (Some(p), None) => (&p.bins, 0),
        }
    }

    /// The bins' hashes, done with, freed; the entries kept for the maps.
    /// (Not those another merge has too: kept for it.)
    fn free_hashes(&mut self) {
        let taken = self.taken.iter_mut().flatten();
        for bins in self.batch_bins.iter_mut().chain(taken) {
            bins.free_hashes();
        }
    }
}

/// Sources that share bins, one after another: a batch's (but those hashed
/// before, each alone), with their places in order. The steps after the
/// hashing work a group at a time: each shard's part of a group is one run
/// of its bins' entries, its slots and its winners, and a group's own
/// lists, written in turn for every shard, stay in the core's cache.
/// (Source by source, each shard's part of each source was a few misses:
/// chrome.dll's 45,191 sources have 7.5 records in each of 256 shards.)
struct Group {
    /// Its place among the groups.
    number: usize,
    /// Its sources.
    first: usize,
    end: usize,
}

/// The groups of the merge's `sources`, in order.
fn groups_of(hashed: &Hashed<'_>, sources: usize) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for s in 0..sources {
        if let Some(last) = groups.last_mut() {
            let (bins, j) = hashed.bins(s);
            let (first_bins, first_j) = hashed.bins(last.first);
            if std::ptr::eq(first_bins, bins) && first_j + (s - last.first) == j {
                last.end = s + 1;
                continue;
            }
        }
        groups.push(Group {
            number: groups.len(),
            first: s,
            end: s + 1,
        });
    }
    groups
}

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
        self.0 = crate::high_half(i);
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
                table.reserve(n, |e| crate::high_half(widened(e.0)));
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
                let global = crate::low_half(hash);
                let mixed = |g: u64| crate::high_half(widened(g));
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

/// A shard slot that is a known record's (its place in its stream in the
/// low bits), not a winner's.
const KNOWN_SLOT: u32 = 1 << 31;

/// A shard's winners in (source, record) order, the slot each of its bin
/// entries found (every source's, in source order), and where each group
/// of sources' entries start among those ([`Group`]).
struct Shard {
    winners: Vec<Place>,
    /// Each winner's hash.
    hashes: Vec<u128>,
    /// Each bin entry's slot (then its new index), in the bins' order.
    slots: Vec<u32>,
    /// Where each group's slots start.
    starts: Vec<usize>,
}

impl Shard {
    /// Shard `k`'s first occurrences, in (source, record) order (the keys
    /// are hashes already: see [`ShardMap`]), and the slot each entry found
    /// (so that no hash is looked up again). `kept`: the thread's last
    /// shard's map, its room reused.
    fn of(
        k: usize,
        kept: &mut Option<ShardMap>,
        hashed: &Hashed<'_>,
        groups: &[Group],
        known: Option<&dyn KnownIndices>,
        kind: TypeHash,
        hashes_kept: bool,
    ) -> Shard {
        let n: usize = groups
            .iter()
            .map(|g| {
                let (bins, j) = hashed.bins(g.first);
                (0..g.end - g.first)
                    .map(|n| bins.entries_of(k, j + n).len())
                    .sum::<usize>()
            })
            .sum();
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
        for &Group { first, end, .. } in groups {
            starts.push(slots.len());
            let (bins, j) = hashed.bins(first);
            for (n, s) in (first..end).enumerate() {
                let (bin_hashes, bin_entries) = bins.get(k, j + n);
                for (b, &e) in bin_entries.iter().enumerate() {
                    let hash = bin_hashes.at(b);
                    let (t, i) = bin_entry(e);
                    // (A known record: its index, never a winner.)
                    if let Some(known) = known.and_then(|k| k.index_of(hash)) {
                        slots.push(KNOWN_SLOT | known.record().unwrap_or(0));
                        continue;
                    }
                    let slot = map.slot(hash, || {
                        winners.push(Place {
                            source: u32::try_from(s).expect("few sources"),
                            table: t,
                            index: i,
                        });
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
    }
}

thread_local! {
    /// Each thread's winner places for [`winners_in_order`]'s groups, one after
    /// another: its room kept from group to group, given back after.
    static ATS: std::cell::RefCell<Vec<(u32, u32)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Each source's winners (its types, its ids), in its records' order.
///
/// Each shard's winners are in source order: each group gathers its
/// sources' own from every shard, in parallel, and puts each source's in
/// record order: each one placed by its record's index (no sort: one source
/// can hold millions).
fn winners_in_order(
    hashed: &Hashed<'_>,
    groups: &[Group],
    shards: &[Shard],
) -> Vec<(Vec<Winner>, Vec<Winner>)> {
    let sources = groups.last().map_or(0, |g| g.end);
    // (Where each group's winners start in each shard's, found in one pass
    // over each; one more: the end.)
    let group_starts: Vec<Vec<u32>> = turbonop_par::map_range(SHARDS, 1, |k| {
        let w = &shards[k].winners;
        let mut starts = Vec::with_capacity(groups.len() + 1);
        let mut i = 0usize;
        for first in groups.iter().map(|g| g.first).chain([sources]) {
            while i < w.len() && (w[i].source as usize) < first {
                i += 1;
            }
            starts.push(crate::n32(i));
        }
        starts
    });
    let per_source = turbonop_par::map_balanced(groups, 1, |g| {
        let (first, end) = (g.first, g.end);
        // (Not a skipped record's: another source's, never this one's
        // winner. A precompiled header's user's own records alone.)
        let skips: Vec<[usize; 2]> = (first..end)
            .map(|s| {
                let (a, b) = hashed.tables(s);
                [a.skipped, b.skipped]
            })
            .collect();
        // (All the group's lists in one, this thread's, its room kept
        // from group to group: each list where `at_of` says.)
        let mut at_of: Vec<[usize; 2]> = Vec::with_capacity(end - first);
        let mut total = 0usize;
        for (s, skip) in (first..end).zip(&skips) {
            let (a, b) = hashed.tables(s);
            at_of.push([total, total + a.len() - skip[0]]);
            total += a.len() - skip[0] + b.len() - skip[1];
        }
        let mut ats = ATS.with_borrow_mut(std::mem::take);
        ats.clear();
        ats.resize(total, NO_WINNER);
        for (k, sh) in shards.iter().enumerate() {
            let from = group_starts[k][g.number] as usize;
            let to = group_starts[k][g.number + 1] as usize;
            for (slot, p) in sh.winners[from..to].iter().enumerate() {
                let n = p.source as usize - first;
                let t = usize::from(p.table);
                ats[at_of[n][t] + p.index as usize - skips[n][t]] =
                    (crate::n32(k), crate::n32(from + slot));
            }
        }
        let out = (first..end)
            .zip(&at_of)
            .map(|(s, &at)| source_winners(s, hashed.tables(s), &ats, at))
            .collect::<Vec<_>>();
        ATS.with_borrow_mut(|kept| *kept = ats);
        out
    })
    .into_iter()
    .flatten()
    .collect();
    // (The threads' lists given back: the step is done.)
    turbonop_par::on_every_thread(|| ATS.with_borrow_mut(|kept| *kept = Vec::new()));
    per_source
}

/// What [`ATS`] has for a record that isn't a winner, in place of its shard
/// and slot.
const NO_WINNER: (u32, u32) = (u32::MAX, 0);

/// Source `s`'s winners (its types, its ids), in order: `ats` has each
/// record's shard and slot, its two `tables`' from `at` on.
fn source_winners(
    s: usize,
    tables: &HashedSource,
    ats: &[(u32, u32)],
    at: [usize; 2],
) -> (Vec<Winner>, Vec<Winner>) {
    let source = u32::try_from(s).expect("few sources");
    let lists = [(0u8, &tables.0, at[0]), (1u8, &tables.1, at[1])].map(|(t, table, at)| {
        let first = table.skipped;
        (t, table, first, &ats[at..at + table.len() - first])
    });
    // (Counted first: each list made at its size, not grown.)
    let mut n_ids = 0usize;
    let mut n = 0usize;
    for (_, table, first, list) in &lists {
        for (i, at) in list.iter().enumerate() {
            if at.0 != NO_WINNER.0 {
                n += 1;
                n_ids += usize::from(table.flags_at(first + i) & ID != 0);
            }
        }
    }
    let mut types: Vec<Winner> = Vec::with_capacity(n - n_ids);
    let mut ids: Vec<Winner> = Vec::with_capacity(n_ids);
    for (t, table, first, list) in lists {
        for (i, &(shard, slot)) in list.iter().enumerate() {
            if shard == NO_WINNER.0 {
                continue;
            }
            let winner = Winner {
                place: Place {
                    source,
                    table: t,
                    index: crate::n32(first + i),
                },
                shard,
                slot,
            };
            if table.flags_at(first + i) & ID != 0 {
                ids.push(winner);
            } else {
                types.push(winner);
            }
        }
    }
    (types, ids)
}

/// Each winner's new index, and each shard's slots made the new indices they
/// stand for. `per_source`: each source's winners in order, numbered on
/// from the sources' before it (the first from `base`): each source numbers
/// its own, at once.
fn give_new_indices(
    per_source: &[(Vec<Winner>, Vec<Winner>)],
    shards: &mut [Shard],
    base: [u32; 2],
) {
    let new_index: Vec<Vec<AtomicU32>> = turbonop_par::map_range(SHARDS, 1, |k| {
        (0..shards[k].winners.len())
            .map(|_| AtomicU32::new(0))
            .collect()
    });
    let mut firsts: Vec<(u32, u32)> = Vec::with_capacity(per_source.len());
    let [mut types_before, mut ids_before] = base;
    for (t, i) in per_source {
        firsts.push((types_before, ids_before));
        types_before += crate::n32(t.len());
        ids_before += crate::n32(i.len());
    }
    let order: Vec<usize> = (0..per_source.len()).collect();
    turbonop_par::map_balanced(&order, 1, |&s| {
        let (t, i) = &per_source[s];
        for (list, first) in [(t, firsts[s].0), (i, firsts[s].1)] {
            for (n, w) in list.iter().enumerate() {
                new_index[w.shard as usize][w.slot as usize].store(
                    MergedIndex::of_record(first + crate::n32(n)).raw(),
                    Ordering::Relaxed,
                );
            }
        }
    });
    // (Shard by shard: each reads its own new indices alone, in cache, where
    // each source's map would read every shard's, a miss for each record.)
    let mut work: Vec<(usize, &mut Shard)> = shards.iter_mut().enumerate().collect();
    turbonop_par::for_each_chunk_mut(&mut work, 1, |part| {
        for (k, sh) in part.iter_mut() {
            let new = &new_index[*k];
            for slot in &mut sh.slots {
                *slot = if *slot & KNOWN_SLOT != 0 {
                    MergedIndex::of_record(*slot & !KNOWN_SLOT).raw()
                } else {
                    new[*slot as usize].load(Ordering::Relaxed)
                };
            }
        }
    });
}

/// Each source's map, a group at a time in parallel: each record's new
/// index, from the slot its shard found for it (each shard's part of a
/// group: one run of its slots, one of the group's bin entries).
fn index_maps(
    sources: &[&Source<'_>],
    hashed: &Hashed<'_>,
    groups: &[Group],
    shards: &[Shard],
) -> Vec<IndexMap> {
    turbonop_par::map_balanced(groups, 1, |g| {
        let (first, end) = (g.first, g.end);
        let mut out: Vec<IndexMap> = (first..end)
            .map(|s| match hashed.source(s) {
                Err(e) => IndexMap {
                    types: Vec::new(),
                    ids: Vec::new(),
                    is_id: Vec::new(),
                    error: Some(e.clone()),
                    prefix: None,
                },
                // (A shared prefix's records not here: see `prefix`, below.)
                Ok((a, b)) => IndexMap {
                    types: vec![MergedIndex::NONE; a.len() - a.skipped],
                    ids: vec![MergedIndex::NONE; b.len()],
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
        let (bins, j) = hashed.bins(first);
        for (k, sh) in shards.iter().enumerate() {
            // (The group's sources' slots, one after another, as many for
            // each as its bin has entries.)
            let mut at = sh.starts[g.number];
            for (n, s) in (first..end).enumerate() {
                let entries = bins.entries_of(k, j + n);
                // (Each slot its new index now: see above.)
                let slots = &sh.slots[at..at + entries.len()];
                at += entries.len();
                let Ok((a, _)) = hashed.source(s) else {
                    continue;
                };
                let skip = a.skipped;
                let map = &mut out[n];
                for (&e, &v) in entries.iter().zip(slots) {
                    let (t, i) = bin_entry(e);
                    let v = MergedIndex::new(v);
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
            if let Some(p) = hashed.pre[s] {
                for (list, fixed) in [(&mut map.types, &p.fixed[0]), (&mut map.ids, &p.fixed[1])] {
                    for (v, &f) in list.iter_mut().zip(fixed) {
                        if f != MergedIndex::NONE {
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
    .collect()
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
