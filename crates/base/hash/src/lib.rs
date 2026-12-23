//! A fast keyed hash for hash maps of what hostile files hold (names,
//! addresses): several times std's SipHash on long names, and keyed by a
//! random seed per process, so that inputs can't be made to collide
//! without knowing it (each step a folded multiply of the input with the
//! state, which is not linear: collisions for one seed are not
//! collisions for another). It is not a cryptographic hash.

#[cfg(test)]
use turbonop_global_alloc as _;

use std::hash::{BuildHasher, Hasher};

/// A `HashMap` with [`State`].
pub type Map<K, V> = std::collections::HashMap<K, V, State>;
/// A `HashSet` with [`State`].
pub type Set<K> = std::collections::HashSet<K, State>;

/// A map with room for `n` entries.
pub fn map_with_capacity<K, V>(n: usize) -> Map<K, V> {
    Map::with_capacity_and_hasher(n, State::default())
}

/// A set with room for `n` entries.
pub fn set_with_capacity<K>(n: usize) -> Set<K> {
    Set::with_capacity_and_hasher(n, State::default())
}

/// 2^64 divided by the golden ratio, odd: a multiplier that carries every
/// bit of a number up into the high ones.
const GOLDEN_RATIO: u64 = 0x9E37_79B9_7F4A_7C15;

/// An odd 64-bit constant of well-mixed bits, hashed with
/// [`GOLDEN_RATIO`] for the seed's second half.
const MIXER: u64 = 0xD6E8_FEB8_6659_FD93;

/// The process's seed, from std's random keys.
fn seed() -> [u64; 2] {
    static SEED: std::sync::OnceLock<[u64; 2]> = std::sync::OnceLock::new();
    *SEED.get_or_init(|| {
        let random = std::collections::hash_map::RandomState::new();
        [random.hash_one(GOLDEN_RATIO), random.hash_one(MIXER) | 1]
    })
}

/// The 128-bit product of `a` and `b`, its halves xored.
#[inline]
fn fold(a: u64, b: u64) -> u64 {
    let p = u128::from(a) * u128::from(b);
    let lo = u64::try_from(p & u128::from(u64::MAX)).unwrap_or(0);
    let hi = u64::try_from(p >> 64).unwrap_or(0);
    lo ^ hi
}

/// Builds [`struct@Hash`]ers keyed by the process's seed.
#[derive(Clone, Copy, Debug)]
pub struct State {
    seed: [u64; 2],
}

impl Default for State {
    fn default() -> Self {
        Self { seed: seed() }
    }
}

impl BuildHasher for State {
    type Hasher = Hash;
    #[inline]
    fn build_hasher(&self) -> Hash {
        Hash {
            state: self.seed[0],
            key: self.seed[1],
        }
    }
}

/// The hasher.
#[derive(Clone, Debug)]
pub struct Hash {
    state: u64,
    key: u64,
}

/// What the key is xored with for a word's step: the first 64 bits of
/// pi's fraction, in hex (a constant with nothing up its sleeve).
const K1: u64 = 0x243F_6A88_85A3_08D3;
/// What the key is xored with for a pair of words' step: pi's next 64
/// bits.
const K2: u64 = 0x1319_8A2E_0370_7344;

impl Hash {
    /// Folds one word into the state.
    #[inline]
    fn word(&mut self, word: u64) {
        self.state = fold(self.state ^ word, self.key ^ K1);
    }
}

impl Hasher for Hash {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks::<8>();
        // Two words a step (16 bytes), each folded with the state.
        let (pairs, odd) = words.as_chunks::<2>();
        for [first, second] in pairs {
            let (first, second) = (u64::from_le_bytes(*first), u64::from_le_bytes(*second));
            self.state = fold(self.state ^ first, second ^ self.key ^ K2);
        }
        for word in odd {
            self.word(u64::from_le_bytes(*word));
        }
        if !rest.is_empty() {
            let mut last = [0u8; 8];
            last[..rest.len()].copy_from_slice(rest);
            self.word(u64::from_le_bytes(last));
        }
        // (The length, so that zeros at the end tell lengths apart.)
        self.word(bytes.len() as u64);
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.word(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.word(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.word(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.word(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.word(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        fold(self.state, self.key ^ K1 ^ K2)
    }
}

/// `name`'s hash for [`Names`]: keyed by the process's seed, as [`Map`]'s
/// are; 32 bits, as [`Names`] keeps it beside each name.
#[inline]
pub fn name_hash(name: &[u8]) -> u32 {
    let mut hasher = State::default().build_hasher();
    hasher.write(name);
    // (The high half: the fold's best mixed.)
    u32::try_from(hasher.finish() >> 32).unwrap_or(0)
}

/// A table's 64-bit hash of a 32-bit one: the bucket from its low bits,
/// the tag from its high (an odd multiplier carries every bit up).
#[inline]
fn spread(hash: u32) -> u64 {
    u64::from(hash).wrapping_mul(GOLDEN_RATIO)
}

/// Names (byte strings) to values, each name's [`name_hash`] kept beside
/// it: a name whose hash was worked out ahead, on another thread, is
/// found or added without hashing it again (nor are names rehashed as the
/// table grows).
#[derive(Clone, Debug)]
pub struct Names<'a, V> {
    table: hashbrown::HashTable<(u32, &'a [u8], V)>,
}

impl<V> Default for Names<'_, V> {
    fn default() -> Self {
        Self {
            table: hashbrown::HashTable::new(),
        }
    }
}

impl<'a, V> Names<'a, V> {
    /// How many names.
    pub fn len(&self) -> usize {
        self.table.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// `name`'s value (its hash `hash`, its [`name_hash`]).
    #[inline]
    pub fn get_hashed(&self, hash: u32, name: &[u8]) -> Option<&V> {
        self.table
            .find(spread(hash), |e| e.0 == hash && e.1 == name)
            .map(|e| &e.2)
    }

    /// `name`'s value.
    #[inline]
    pub fn get(&self, name: &[u8]) -> Option<&V> {
        self.get_hashed(name_hash(name), name)
    }

    /// Whether `name` is here.
    pub fn contains_key(&self, name: &[u8]) -> bool {
        self.get(name).is_some()
    }

    /// `name`'s value (its hash `hash`), and `true`; else `value()` added
    /// for it, and `false`.
    #[inline]
    pub fn get_or_insert_with(
        &mut self,
        hash: u32,
        name: &'a [u8],
        value: impl FnOnce() -> V,
    ) -> (&V, bool) {
        match self.table.entry(
            spread(hash),
            |e| e.0 == hash && e.1 == name,
            |e| spread(e.0),
        ) {
            hashbrown::hash_table::Entry::Occupied(e) => (&e.into_mut().2, true),
            hashbrown::hash_table::Entry::Vacant(e) => {
                (&e.insert((hash, name, value())).into_mut().2, false)
            }
        }
    }

    /// `name`'s value (its hash `hash`), to change; `value()` added for it
    /// first if it isn't here.
    #[inline]
    pub fn get_mut_or_insert_with(
        &mut self,
        hash: u32,
        name: &'a [u8],
        value: impl FnOnce() -> V,
    ) -> &mut V {
        match self.table.entry(
            spread(hash),
            |e| e.0 == hash && e.1 == name,
            |e| spread(e.0),
        ) {
            hashbrown::hash_table::Entry::Occupied(e) => &mut e.into_mut().2,
            hashbrown::hash_table::Entry::Vacant(e) => {
                &mut e.insert((hash, name, value())).into_mut().2
            }
        }
    }

    /// The names and their values, in no order.
    pub fn iter(&self) -> impl Iterator<Item = (&'a [u8], &V)> {
        self.table.iter().map(|e| (e.1, &e.2))
    }

    /// The names, each with its hash ([`name_hash`]) and value, in no order.
    pub fn iter_hashed(&self) -> impl Iterator<Item = (u32, &'a [u8], &V)> {
        self.table.iter().map(|e| (e.0, e.1, &e.2))
    }
}

impl<V> std::ops::Index<&[u8]> for Names<'_, V> {
    type Output = V;

    /// `name`'s value; panics if `name` isn't here.
    fn index(&self, name: &[u8]) -> &V {
        self.get(name).expect("a name in the table")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let mut n: Names<'static, u32> = Names::default();
        let words: Vec<&'static [u8]> = (0..50_000u32)
            .map(|i| &*Box::leak(format!("?name{i}@@YAXXZ").into_bytes().into_boxed_slice()))
            .collect();
        for (i, w) in words.iter().enumerate() {
            let i = u32::try_from(i).unwrap();
            assert_eq!(n.get_or_insert_with(name_hash(w), w, || i), (&i, false));
        }
        assert_eq!(n.len(), words.len());
        for (i, w) in words.iter().enumerate().step_by(97) {
            let i = u32::try_from(i).unwrap();
            assert_eq!(n.get(w), Some(&i));
            assert_eq!(n.get_or_insert_with(name_hash(w), w, || 0), (&i, true));
        }
        assert!(!n.contains_key(b"?name50000@@YAXXZ"));
        assert!(n.contains_key(b"?name0@@YAXXZ"));
        assert_eq!(n[&b"?name7@@YAXXZ"[..]], 7);
        // A hash that isn't the name's finds nothing (the name is compared).
        assert_eq!(n.get_hashed(name_hash(b"x"), b"?name0@@YAXXZ"), None);
        assert_eq!(n.iter().count(), words.len());
        *n.get_mut_or_insert_with(name_hash(words[3]), words[3], || 0) += 100;
        assert_eq!(n.get(words[3]), Some(&103));
        assert_eq!(
            *n.get_mut_or_insert_with(name_hash(b"new"), b"new", || 9),
            9
        );
    }

    #[test]
    fn maps_and_spread() {
        let mut m: Map<String, usize> = Map::default();
        for i in 0..100_000 {
            m.insert(format!("??_C@_0BC@{i:08}@name"), i);
        }
        for i in (0..100_000).step_by(997) {
            assert_eq!(m[&format!("??_C@_0BC@{i:08}@name")], i);
        }
        // Lengths and contents apart.
        let h = |b: &[u8]| State::default().hash_one(b);
        assert_ne!(h(b"a"), h(b"a\0"));
        assert_ne!(h(b""), h(b"\0"));
        assert_ne!(h(b"abcdefgh"), h(b"abcdefgi"));
        // The low bits (a table's bucket) of sequential addresses spread.
        let mut buckets = [0u32; 64];
        for a in 0..64_000u64 {
            buckets[(State::default().hash_one(a * 16) & 63) as usize] += 1;
        }
        assert!(
            buckets.iter().all(|&n| (800..1200).contains(&n)),
            "{buckets:?}"
        );
        let s: Set<u64> = (0..1000).collect();
        assert_eq!(s.len(), 1000);
    }
}
