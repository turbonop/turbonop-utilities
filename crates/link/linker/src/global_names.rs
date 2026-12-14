//! The link's globals by name: a table resolution's thread can look many
//! names up in at once.
//!
//! Each name resolution adds is looked up in a table of millions: a miss
//! in the cache for its slot, another for the name it is compared with.
//! One at a time, each waits for the last; [`GlobalNames::warm`] touches
//! the slots, then the names, of a run of names ahead (loads that don't
//! wait for each other), so that their lookups find them in the cache.

use crate::index::{GlobalId, List};

/// The table: slots of a name's hash and its global (plus one; 0 is an
/// empty slot), probed in order from the slot its hash picks; the names
/// by global.
#[derive(Debug)]
pub struct GlobalNames {
    slots: Vec<u64>,
    /// 64 less the slots' count's bits: a hash's slot is its spread's top
    /// bits.
    shift: u32,
    names: List<GlobalId, &'static [u8]>,
}

impl Default for GlobalNames {
    fn default() -> Self {
        Self {
            slots: vec![0; 1 << 10],
            shift: 64 - 10,
            names: List::default(),
        }
    }
}

/// The global in slot word `s` (not empty).
#[inline]
#[allow(clippy::cast_possible_truncation, reason = "a word's low half")]
fn global_of(s: u64) -> GlobalId {
    GlobalId::from_raw(s as u32 - 1)
}

/// A slot's word for `hash` and global `g`.
#[inline]
fn word(hash: u32, g: GlobalId) -> u64 {
    u64::from(hash) << 32 | (u64::from(g.raw()) + 1)
}

impl GlobalNames {
    /// The slot `hash` starts at.
    #[inline]
    fn start(&self, hash: u32) -> usize {
        // (Fibonacci hashing: an odd multiplier carries every bit up.)
        let at = u64::from(hash).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> self.shift;
        #[allow(
            clippy::cast_possible_truncation,
            reason = "under the slots' count, a usize"
        )]
        let at = at as usize;
        at
    }

    /// Room for `n` more names (their slots are made as they come).
    pub fn reserve(&mut self, n: usize) {
        self.names.reserve(n);
    }

    /// How many names.
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.names.len() == 0
    }

    /// `name`'s global (its hash `hash`, its [`turbonop_hash::name_hash`]).
    #[inline]
    pub fn get_hashed(&self, hash: u32, name: &[u8]) -> Option<GlobalId> {
        let mask = self.slots.len() - 1;
        let mut i = self.start(hash);
        loop {
            let s = self.slots[i];
            if s == 0 {
                return None;
            }
            if (s >> 32) as u32 == hash {
                let g = global_of(s);
                if self.names[g] == name {
                    return Some(g);
                }
            }
            i = (i + 1) & mask;
        }
    }

    /// `name`'s global.
    pub fn get(&self, name: &[u8]) -> Option<GlobalId> {
        self.get_hashed(turbonop_hash::name_hash(name), name)
    }

    /// Whether `name` has a global.
    pub fn contains_key(&self, name: &[u8]) -> bool {
        self.get(name).is_some()
    }

    /// The global of `name` (its hash `hash`), and `true`; else the next
    /// global (the count of names) made its, and `false`.
    #[inline]
    pub fn get_or_insert(&mut self, hash: u32, name: &'static [u8]) -> (GlobalId, bool) {
        let mask = self.slots.len() - 1;
        let mut i = self.start(hash);
        loop {
            let s = self.slots[i];
            if s == 0 {
                break;
            }
            if (s >> 32) as u32 == hash {
                let g = global_of(s);
                if self.names[g] == name {
                    return (g, true);
                }
            }
            i = (i + 1) & mask;
        }
        let g = self.names.push(name);
        self.slots[i] = word(hash, g);
        // (At most half full.)
        if self.names.len() * 2 > self.slots.len() {
            self.grow();
        }
        (g, false)
    }

    /// Twice the slots, each word moved to its place among them.
    fn grow(&mut self) {
        let twice = vec![0; self.slots.len() * 2];
        let old = std::mem::replace(&mut self.slots, twice);
        self.shift -= 1;
        let mask = self.slots.len() - 1;
        for s in old.into_iter().filter(|&s| s != 0) {
            let mut i = self.start((s >> 32) as u32);
            while self.slots[i] != 0 {
                i = (i + 1) & mask;
            }
            self.slots[i] = s;
        }
    }

    /// Touches what looking up the names hashed `hashes` reads: each one's
    /// first slot, then the name its global has (and, by `touch`, what the
    /// caller reads of that global): loads that don't wait for each other,
    /// as the lookups' would.
    #[inline]
    pub fn warm(&self, hashes: &[u32], mut touch: impl FnMut(GlobalId) -> u64) {
        let mut t = 0u64;
        for &h in hashes {
            t ^= self.slots[self.start(h)];
        }
        for &h in hashes {
            let s = self.slots[self.start(h)];
            if s != 0 && (s >> 32) as u32 == h {
                let g = global_of(s);
                // (Its first and last bytes: a long name's lines, both.)
                let name = self.names[g];
                t ^= u64::from(name.first().copied().unwrap_or(0));
                t ^= u64::from(name.last().copied().unwrap_or(0));
                t ^= touch(g);
            }
        }
        std::hint::black_box(t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::Place;

    #[test]
    fn globals_by_name() {
        let mut n = GlobalNames::default();
        let words: Vec<&'static [u8]> = (0..50_000u32)
            .map(|i| &*Box::leak(format!("?f{i}@@YAXXZ").into_bytes().into_boxed_slice()))
            .collect();
        for (i, w) in words.iter().enumerate() {
            let i = GlobalId::new(i);
            assert_eq!(n.get_or_insert(turbonop_hash::name_hash(w), w), (i, false));
        }
        assert_eq!(n.len(), words.len());
        let hashes: Vec<u32> = words.iter().map(|w| turbonop_hash::name_hash(w)).collect();
        let mut touched = 0;
        n.warm(&hashes, |_| {
            touched += 1;
            0
        });
        // (Those in their first slot: most.)
        assert!(touched > words.len() / 2 && touched <= words.len());
        for (i, w) in words.iter().enumerate().step_by(7) {
            let i = GlobalId::new(i);
            assert_eq!(n.get(w), Some(i));
            assert_eq!(n.get_or_insert(turbonop_hash::name_hash(w), w), (i, true));
        }
        assert!(n.contains_key(words[0]));
        assert_eq!(n.get(b"never"), None);
        // A hash that isn't the name's finds nothing (the name is compared).
        assert_eq!(n.get_hashed(turbonop_hash::name_hash(b"x"), words[0]), None);
        // The same hash, another name: both kept apart.
        let h = hashes[3];
        assert_eq!(n.get_or_insert(h, b"other"), (GlobalId::new(50_000), false));
        assert_eq!(n.get_hashed(h, b"other"), Some(GlobalId::new(50_000)));
        assert_eq!(n.get_hashed(h, words[3]), Some(GlobalId::new(3)));
    }
}
