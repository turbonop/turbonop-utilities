//! The records kept, numbered without those left out.

use super::FIRST_RECORD;
use super::merged::{IndexMap, Prefix};

/// The winners' indices once those that nothing refers to are left out.
pub(super) struct NewIndices {
    /// Each type winner's (0: left out).
    pub types: Vec<u32>,
    /// Each id winner's.
    pub ids: Vec<u32>,
    /// How many types and ids a known table has: they keep their indices.
    base: [u32; 2],
}

impl NewIndices {
    /// The winners that `keep` keeps (types, ids), in order, numbered on
    /// from `base`.
    pub fn of([types, ids]: &[Vec<bool>; 2], base: [u32; 2]) -> NewIndices {
        let renumber = |keep: &[bool], base: u32| -> Vec<u32> {
            let mut next = FIRST_RECORD + base;
            keep.iter()
                .map(|&k| {
                    if k {
                        next += 1;
                        next - 1
                    } else {
                        0
                    }
                })
                .collect()
        };
        NewIndices {
            types: renumber(types, base[0]),
            ids: renumber(ids, base[1]),
            base,
        }
    }

    /// Index `g`'s (an id's if `id`), as it is now.
    fn new_of(&self, g: u32, id: bool) -> u32 {
        let (table, base) = if id {
            (&self.ids, self.base[1])
        } else {
            (&self.types, self.base[0])
        };
        if g < FIRST_RECORD + base {
            g
        } else {
            let at = (g - FIRST_RECORD - base) as usize;
            table.get(at).copied().unwrap_or(0)
        }
    }

    /// `maps`' indices made these.
    pub fn renumber(&self, maps: &mut [IndexMap]) {
        turbonop_par::for_each_chunk_mut(maps, 1, |ms| {
            for m in ms.iter_mut() {
                if m.is_id.is_empty() {
                    for v in &mut m.types {
                        *v = self.new_of(*v, false);
                    }
                    for v in &mut m.ids {
                        *v = self.new_of(*v, true);
                    }
                } else {
                    for (v, &id) in m.types.iter_mut().zip(&m.is_id) {
                        *v = self.new_of(*v, id);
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
    }
}

/// The items of `list` that `keep` keeps (by place; none past its end), in
/// order: found by stretches on every core.
pub(super) fn kept_of<T: Copy + Send + Sync>(list: &[T], keep: &[bool]) -> Vec<T> {
    turbonop_par::kept(list, |i| keep.get(i).copied().unwrap_or(false))
}
