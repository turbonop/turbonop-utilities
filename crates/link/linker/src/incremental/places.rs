//! Where the last link placed each contribution, by identity: read from the
//! state where it is in the file, with what patches changed since beside it.

use crate::address::Rva;
use crate::identity::ContributionId;
use turbonop_hash::Map;

/// One contribution's place in the last link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub rva: Rva,
    pub size: u32,
    /// The room after it (see [`Layout::slack`](crate::layout::Layout::slack)).
    pub room: u32,
}

/// Each contribution's place, by identity: sorted by identity (one each).
/// A full link's, made; a loaded state's, read where it is in the `.ilk`
/// (700,000 of them on clang: decoding them was most of a patch's state
/// read), places set since in a map beside them; added or removed, made.
#[derive(Clone, Default)]
pub struct Places(PlacesData);

#[derive(Clone)]
enum PlacesData {
    Made(Vec<(ContributionId, Place)>),
    /// The `n` places at `at` in `view` (each [`PLACE_BYTES`]), and those
    /// set since, by index; those added (`extra`, sorted: by index, `n` on)
    /// and those of the `n` removed (`gone`), kept apart (the state's
    /// overlay, see [`encode_overlay`](super::state::encode_overlay)).
    Read {
        view: std::sync::Arc<crate::ilk::View>,
        at: usize,
        n: usize,
        set: Map<usize, Place>,
        extra: Vec<(ContributionId, Place)>,
        gone: turbonop_hash::Set<usize>,
    },
}

impl Default for PlacesData {
    fn default() -> PlacesData {
        PlacesData::Made(Vec::new())
    }
}

impl std::fmt::Debug for Places {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl PartialEq for Places {
    fn eq(&self, other: &Places) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl Eq for Places {}

impl Places {
    /// The places, sorted (and each identity's first kept).
    pub fn new(v: Vec<(ContributionId, Place)>) -> Places {
        // (The identities are hashes, spread evenly: put in 256 parts by
        // their top bytes, in order, each part sorted on its own, stably,
        // on every core; the parts then in order. No merges, whose last
        // ones are a core's alone: on chrome.dll's 14 million, most of 7 s.)
        const PARTS: usize = 256;
        let mut parts: Vec<Vec<(ContributionId, Place)>> = (0..PARTS)
            .map(|_| Vec::with_capacity(v.len() / PARTS + v.len() / PARTS / 8 + 16))
            .collect();
        for p in v {
            parts[usize::from(p.0.top_byte())].push(p);
        }
        turbonop_par::for_each_chunk_mut(&mut parts, 1, |ps| {
            for part in ps.iter_mut() {
                part.sort_by_key(|p| p.0);
            }
        });
        let mut v = parts.concat();
        v.dedup_by_key(|p| p.0);
        Places(PlacesData::Made(v))
    }

    /// The `n` places written at `at` in `view` (sorted, as written).
    pub(super) fn read(view: std::sync::Arc<crate::ilk::View>, at: usize, n: usize) -> Places {
        Places(PlacesData::Read {
            view,
            at,
            n,
            set: Map::default(),
            extra: Vec::new(),
            gone: turbonop_hash::Set::default(),
        })
    }

    pub fn len(&self) -> usize {
        match &self.0 {
            PlacesData::Made(v) => v.len(),
            PlacesData::Read { n, extra, gone, .. } => n - gone.len() + extra.len(),
        }
    }

    /// How many places the file (or the list made) has, by index: those
    /// added since are past them.
    pub(super) fn base_len(&self) -> usize {
        match &self.0 {
            PlacesData::Made(v) => v.len(),
            PlacesData::Read { n, .. } => *n,
        }
    }

    fn extras(&self) -> &[(ContributionId, Place)] {
        match &self.0 {
            PlacesData::Made(_) => &[],
            PlacesData::Read { extra, .. } => extra,
        }
    }

    fn is_gone(&self, i: usize) -> bool {
        match &self.0 {
            PlacesData::Made(_) => false,
            PlacesData::Read { gone, .. } => gone.contains(&i),
        }
    }

    /// Whether place `i` (by index) is one of the file's, written where it
    /// is (see [`update_records`](super::state::update_records)); not one added since (the overlay's).
    pub fn in_file(&self, i: usize) -> bool {
        matches!(&self.0, PlacesData::Read { n, .. } if i < *n)
    }

    /// The overlay's places: those added since the file's, and those of
    /// its removed (identities).
    pub fn overlay(&self) -> (Vec<(ContributionId, Place)>, Vec<ContributionId>) {
        match &self.0 {
            PlacesData::Made(_) => (Vec::new(), Vec::new()),
            PlacesData::Read { extra, gone, .. } => {
                let mut g: Vec<ContributionId> = gone.iter().map(|&i| self.id_at(i)).collect();
                g.sort_unstable();
                (extra.clone(), g)
            }
        }
    }

    /// The overlay's places applied: `extra` added (sorted), `gone`
    /// removed. `None` if one isn't the file's to remove, or one added
    /// is the file's.
    pub(super) fn apply_overlay(
        &mut self,
        extra: Vec<(ContributionId, Place)>,
        gone: &[ContributionId],
    ) -> Option<()> {
        let mut gone_at = turbonop_hash::Set::default();
        for id in gone {
            gone_at.insert(self.base_index(*id)?);
        }
        if extra.iter().any(|e| self.base_index(e.0).is_some()) || !extra.is_sorted_by_key(|e| e.0)
        {
            return None;
        }
        match &mut self.0 {
            PlacesData::Read {
                extra: x, gone: g, ..
            } => {
                *x = extra;
                *g = gone_at;
                Some(())
            }
            PlacesData::Made(_) => None,
        }
    }

    /// Where `id` is among the file's places (gone or not).
    fn base_index(&self, id: ContributionId) -> Option<usize> {
        let (mut lo, mut hi) = (0, self.base_len());
        while lo < hi {
            let mid = usize::midpoint(lo, hi);
            match self.id_at(mid).cmp(&id) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    /// Place `i`'s identity.
    fn id_at(&self, i: usize) -> ContributionId {
        match &self.0 {
            PlacesData::Made(v) => v[i].0,
            PlacesData::Read { view, at, .. } => {
                let e = at + PLACE_BYTES * i;
                ContributionId::from_le_bytes(view[e..e + 16].try_into().expect("16"))
            }
        }
    }

    /// Place `i`: its identity and place.
    pub fn entry(&self, i: usize) -> (ContributionId, Place) {
        match &self.0 {
            PlacesData::Made(v) => v[i],
            PlacesData::Read { n, extra, .. } if i >= *n => extra[i - n],
            PlacesData::Read { view, at, set, .. } => {
                let e = &view[at + PLACE_BYTES * i..at + PLACE_BYTES * (i + 1)];
                let id = ContributionId::from_le_bytes(e[..16].try_into().expect("16"));
                if let Some(p) = set.get(&i) {
                    return (id, *p);
                }
                let u = |k: usize| u32::from_le_bytes(e[k..k + 4].try_into().expect("4"));
                (
                    id,
                    Place {
                        rva: Rva::new(u(16)),
                        size: u(20),
                        room: u(24),
                    },
                )
            }
        }
    }

    /// Every place, by identity (the file's but those removed, and those
    /// added, in order).
    pub fn iter(&self) -> impl Iterator<Item = (ContributionId, Place)> + '_ {
        let n = self.base_len();
        let extra = self.extras();
        let mut i = 0usize;
        let mut j = 0usize;
        std::iter::from_fn(move || {
            while i < n && self.is_gone(i) {
                i += 1;
            }
            match (i < n, extra.get(j)) {
                (true, Some(e)) if e.0 < self.id_at(i) => {
                    j += 1;
                    Some(*e)
                }
                (true, _) => {
                    i += 1;
                    Some(self.entry(i - 1))
                }
                (false, Some(e)) => {
                    j += 1;
                    Some(*e)
                }
                (false, None) => None,
            }
        })
    }

    /// Where `id` is among the places, if it has one: the file's index, or
    /// past them, an added one's.
    pub fn index_of(&self, id: ContributionId) -> Option<usize> {
        if let Some(i) = self.base_index(id) {
            return (!self.is_gone(i)).then_some(i);
        }
        let extra = self.extras();
        extra
            .binary_search_by_key(&id, |e| e.0)
            .ok()
            .map(|j| self.base_len() + j)
    }

    /// Each of `ids`' place (by index), if it has one: the identities
    /// sorted, then walked beside the places once (not a search each: on
    /// clang's 700,000, the searches' cache misses were most of a relink's
    /// preparation).
    pub fn find(&self, ids: &[ContributionId]) -> Vec<Option<Place>> {
        let mut order: Vec<(ContributionId, u32)> = ids
            .iter()
            .enumerate()
            .filter(|&(_, &id)| id != ContributionId::NONE)
            .map(|(i, &id)| (id, crate::n32(i)))
            .collect();
        turbonop_par::sort_by(&mut order, |a, b| a.0.cmp(&b.0));
        let mut out = vec![None; ids.len()];
        let mut at = self.iter().peekable();
        for (id, i) in order {
            while at.next_if(|p| p.0 < id).is_some() {}
            if let Some(p) = at.peek().filter(|p| p.0 == id) {
                out[i as usize] = Some(p.1);
            }
        }
        out
    }

    pub fn get(&self, id: &ContributionId) -> Option<Place> {
        self.index_of(*id).map(|i| self.entry(i).1)
    }

    /// Removes `id`'s place, if it has one (a read one's: in the overlay).
    pub fn remove(&mut self, id: ContributionId) {
        let Some(i) = self.index_of(id) else { return };
        match &mut self.0 {
            PlacesData::Made(v) => {
                v.remove(i);
            }
            PlacesData::Read {
                n,
                extra,
                gone,
                set,
                ..
            } => {
                if i < *n {
                    gone.insert(i);
                    set.remove(&i);
                } else {
                    extra.remove(i - *n);
                }
            }
        }
    }

    /// Adds `id`'s place (or sets it, if it has one; a read one's added:
    /// in the overlay).
    pub fn insert(&mut self, id: ContributionId, place: Place) {
        if self.index_of(id).is_some() {
            self.set(id, place);
            return;
        }
        // (One the file has, removed: back where it was.)
        if let Some(i) = self.base_index(id)
            && let PlacesData::Read { gone, set, .. } = &mut self.0
        {
            gone.remove(&i);
            set.insert(i, place);
            return;
        }
        match &mut self.0 {
            PlacesData::Made(v) => {
                let i = v.partition_point(|p| p.0 < id);
                v.insert(i, (id, place));
            }
            PlacesData::Read { extra, .. } => {
                let i = extra.partition_point(|p| p.0 < id);
                extra.insert(i, (id, place));
            }
        }
    }

    /// Sets `id`'s place, if it has one.
    pub fn set(&mut self, id: ContributionId, place: Place) {
        let Some(i) = self.index_of(id) else { return };
        match &mut self.0 {
            PlacesData::Made(v) => v[i].1 = place,
            PlacesData::Read { n, extra, set, .. } => {
                if i < *n {
                    set.insert(i, place);
                } else {
                    extra[i - *n].1 = place;
                }
            }
        }
    }
}

/// A place's bytes in a state file: its identity, RVA, size and room.
pub(super) const PLACE_BYTES: usize = 28;
