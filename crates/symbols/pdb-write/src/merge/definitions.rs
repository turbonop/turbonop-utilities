//! The tags' definitions, by name: what keeps the definition of a tag that
//! the image only refers to by a forward reference.

use super::index::WinnerId;
use super::records::kind_of;
use super::{Source, Winner, winner_record};
use turbonop_codeview::types::{leaf, prop};

/// One part of the tag keys' definitions ([`find_definitions`]): each key's,
/// found by its hash ([`key_hash`]) and its first definition's record.
pub(super) struct Definitions {
    table: hashbrown::HashTable<Definition>,
}

/// A tag key's definitions (winners' indices, in order), and whether a
/// forward reference has reached them yet.
pub(super) struct Definition {
    /// The key's hash.
    hash: u64,
    /// Its first definition (whose record has the key).
    first: WinnerId,
    pub(super) walked: std::sync::atomic::AtomicBool,
    /// Its definitions after the first, in order (most keys have one: no
    /// list made for them).
    more: Vec<WinnerId>,
}

impl Definition {
    /// Its definitions, in order.
    pub(super) fn list(&self) -> impl Iterator<Item = WinnerId> + '_ {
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

/// Each forward reference's definitions among the type winners `ty` (of
/// `sources`), by tag key, in order: made in parts (by key), each part on
/// its own core, each key's list in order.
pub(super) fn find_definitions(sources: &[&Source<'_>], ty: &[Winner]) -> Vec<Definitions> {
    let keys = turbonop_par::map(ty, 1024, |w| {
        tag_key(winner_record(sources, &w.place), false)
            .map(|(class, key)| (class, key, key_hash(class, key)))
    });
    // (Each stretch's records by part, in order: each part then reads its
    // own alone, not every key.)
    const STRETCH: usize = 1 << 16;
    let by_part: Vec<Vec<Vec<WinnerId>>> =
        turbonop_par::map_range(keys.len().div_ceil(STRETCH), 1, |c| {
            let mut parts = vec![Vec::new(); DEFINITION_SHARDS];
            let end = ((c + 1) * STRETCH).min(keys.len());
            for (g, k) in keys.iter().enumerate().take(end).skip(c * STRETCH) {
                if let Some((_, _, h)) = *k {
                    parts[definition_shard(h)].push(WinnerId::new(g));
                }
            }
            parts
        });
    turbonop_par::map_range(DEFINITION_SHARDS, 1, |part| {
        let mut table = hashbrown::HashTable::<Definition>::new();
        table.reserve(by_part.iter().map(|p| p[part].len()).sum(), |d| d.hash);
        for &g in by_part.iter().flat_map(|p| &p[part]) {
            if let Some((class, key, hash)) = keys[g.place()] {
                let same = |d: &Definition| {
                    d.hash == hash
                        && keys[d.first.place()].is_some_and(|(c, k, _)| (c, k) == (class, key))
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
pub(super) fn definitions_of<'d>(
    defs: &'d [Definitions],
    sources: &[&Source<'_>],
    ty: &[Winner],
    class: u16,
    key: &[u8],
) -> Option<&'d Definition> {
    let hash = key_hash(class, key);
    defs[definition_shard(hash)].table.find(hash, |d| {
        d.hash == hash
            && tag_key(winner_record(sources, &ty[d.first.place()].place), false)
                .is_some_and(|(c, k)| (c, k) == (class, key))
    })
}

/// The tag key a forward reference and its definitions share: kind
/// (classes and structures alike), and unique name (or name): of a tag
/// record that is a forward reference if `forward`, a definition if not
/// (none of the other's).
pub(super) fn tag_key(record: &[u8], forward: bool) -> Option<(u16, &[u8])> {
    let (props, rest) = crate::streams::tag_props_and_rest(record)?;
    // (The other kind's: its names not looked for.)
    if (props & prop::FWDREF != 0) != forward {
        return None;
    }
    let kind = kind_of(record);
    let class = if matches!(
        kind,
        leaf::LF_CLASS | leaf::LF_STRUCTURE | leaf::LF_INTERFACE
    ) {
        leaf::LF_CLASS
    } else {
        kind
    };
    let end = memchr::memchr(0, rest)?;
    let (name, after) = (&rest[..end], &rest[end + 1..]);
    // (The unique name, if it has one; else, or if it's empty, the name.)
    if props & prop::HAS_UNIQUE_NAME != 0
        && let Some(e) = memchr::memchr(0, after).filter(|&e| e > 0)
    {
        return Some((class, &after[..e]));
    }
    Some((class, name))
}
