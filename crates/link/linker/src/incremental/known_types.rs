//! The hashes of the PDB's type and id records: a table, searched where it is
//! in the file.

use super::region::{PdbKey, Reader, side_contents, side_header};
use crate::ilk::Side;
use turbonop_codeview::types::TypeIndex;

/// The record hashes file's first bytes (and its format's version).
const HASHES_MAGIC: &[u8; 8] = b"TNHSH003";

/// The record hashes file: the side header, then how many types and ids
/// the PDB has and how many entries the base holds; then the base's
/// entries, sorted by hash, and the delta's (the updates' since the base
/// was written), sorted too. An entry: a record's hash, and its index
/// (from 0x1000; the top bit set for an id).
const HASHES_HEAD: usize = 40;
const HASH_ENTRY: usize = 20;

/// A record's entry: its hash and its index's value (see [`HASHES_HEAD`]).
type HashEntry = (u128, u32);

fn put_entries(out: &mut Vec<u8>, entries: &[HashEntry]) {
    out.reserve(HASH_ENTRY * entries.len());
    for (h, v) in entries {
        out.extend_from_slice(&h.to_le_bytes());
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn entry_at(data: &[u8], i: usize) -> HashEntry {
    let e = &data[HASH_ENTRY * i..HASH_ENTRY * (i + 1)];
    let (h, v) = e.split_at(16);
    (
        u128::from_le_bytes(h.try_into().expect("16")),
        u32::from_le_bytes(v.try_into().expect("4")),
    )
}

/// `a` and `b` (each sorted by hash) as one sorted list.
fn merge_entries(a: &[HashEntry], b: &[HashEntry]) -> Vec<HashEntry> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i].0 <= b[j].0 {
            out.push(a[i]);
            i += 1;
        } else {
            out.push(b[j]);
            j += 1;
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}

/// The last PDB's records' indices by hash, read where they lie (the
/// record hashes file, mapped): a merge's known table.
pub struct KnownTable {
    map: crate::ilk::View,
    counts: [u32; 2],
    /// How many entries the base has, and the delta.
    base: usize,
    delta: usize,
}

impl KnownTable {
    /// The table at `path` of the PDB `key`; `None` if it is another
    /// PDB's (or none, or damaged).
    pub fn open(side: &Side, key: PdbKey) -> Option<KnownTable> {
        // (Not read whole: a relink looks up its changed objects' records'
        // hashes alone; a page touched for each, of hundreds of thousands,
        // is CPU for nothing when the file is in the cache.)
        let map = side.read()?;
        let mut r = Reader {
            data: side_contents(&map, HASHES_MAGIC, key)?,
        };
        let counts = [r.u32()?, r.u32()?];
        let base = r.u32()? as usize;
        let total = counts[0] as usize + counts[1] as usize;
        if r.data.len() != HASH_ENTRY * total || base > total {
            return None;
        }
        Some(KnownTable {
            map,
            counts,
            base,
            delta: total - base,
        })
    }

    /// How many types and ids the PDB has.
    pub fn counts(&self) -> [u32; 2] {
        self.counts
    }

    /// The base's entries, and the delta's.
    fn parts(&self) -> (&[u8], &[u8]) {
        self.map[HASHES_HEAD..].split_at(HASH_ENTRY * self.base)
    }

    fn find(part: &[u8], n: usize, hash: u128) -> Option<u32> {
        let (mut lo, mut hi) = (0, n);
        // (The hashes are spread evenly: each probe placed by where the
        // hash falls between the ends' — a few, then halving, should they
        // not close in.)
        let top = |h: u128| (h >> 64) as u64;
        for _ in 0..6 {
            if hi - lo < 16 {
                break;
            }
            let (a, b) = (top(entry_at(part, lo).0), top(entry_at(part, hi - 1).0));
            let t = top(hash);
            if t < a || t > b || a == b {
                break;
            }
            let span = (hi - 1 - lo) as u128;
            let guess =
                lo + usize::try_from(span * u128::from(t - a) / u128::from(b - a)).unwrap_or(0);
            let (h, v) = entry_at(part, guess);
            match h.cmp(&hash) {
                std::cmp::Ordering::Less => lo = guess + 1,
                std::cmp::Ordering::Greater => hi = guess,
                std::cmp::Ordering::Equal => return Some(v),
            }
        }
        while lo < hi {
            let mid = usize::midpoint(lo, hi);
            let (h, v) = entry_at(part, mid);
            match h.cmp(&hash) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(v),
            }
        }
        None
    }
}

impl turbonop_pdb_write::merge::KnownIndices for KnownTable {
    fn index_of(&self, hash: u128) -> Option<u32> {
        let (base, delta) = self.parts();
        let v =
            Self::find(base, self.base, hash).or_else(|| Self::find(delta, self.delta, hash))?;
        Some(TypeIndex::FIRST_NON_SIMPLE + (v & 0x7FFF_FFFF))
    }
}

/// Writes the hashes of the PDB `key`'s type and id records to `path`, as
/// a table of their indices, for the next link's merge: `hashes` are
/// [`turbonop_pdb_write::merge::Merged::hashes`], every record's, or, if
/// the PDB is the last one (`last`'s: its key and its records' counts)
/// updated, the new records' (after the last ones), added to the table's
/// delta. The delta is folded into the base once it is an eighth of it.
pub fn save_hashes(
    side: &Side,
    key: PdbKey,
    hashes: &[Vec<u128>; 2],
    last: Option<(PdbKey, [u32; 2])>,
) -> std::io::Result<()> {
    let first = last.map_or([0, 0], |(_, c)| c);
    let mut new: Vec<HashEntry> = hashes[0]
        .iter()
        .enumerate()
        .map(|(i, &h)| (h, first[0] + crate::n32(i)))
        .chain(
            hashes[1]
                .iter()
                .enumerate()
                .map(|(i, &h)| (h, 1 << 31 | (first[1] + crate::n32(i)))),
        )
        .collect();
    turbonop_par::sort_by(&mut new, |a, b| a.0.cmp(&b.0));
    let counts = [
        first[0] + crate::n32(hashes[0].len()),
        first[1] + crate::n32(hashes[1].len()),
    ];
    let head = |base: usize| {
        let mut h = side_header(HASHES_MAGIC, key).to_vec();
        for v in [counts[0], counts[1], crate::n32(base)] {
            h.extend_from_slice(&v.to_le_bytes());
        }
        h
    };
    // (Appended: the last file's delta and the new entries, as the delta.)
    if let Some((old_key, old_counts)) = last
        && let Some(table) = KnownTable::open(side, old_key)
        && table.counts == old_counts
    {
        let (base_bytes, delta_bytes) = table.parts();
        let delta: Vec<HashEntry> = (0..table.delta).map(|i| entry_at(delta_bytes, i)).collect();
        let delta = merge_entries(&delta, &new);
        let base = table.base;
        if delta.len() * 8 <= base {
            drop(table);
            // (No PDB's while the delta is written.)
            side.write_at(0, &[0u8; HASHES_HEAD])?;
            let mut out = Vec::new();
            put_entries(&mut out, &delta);
            side.write_from((HASHES_HEAD + HASH_ENTRY * base) as u64, &out)?;
            return side.write_at(0, &head(base));
        }
        // (The delta folded into the base: the file written whole.)
        let base: Vec<HashEntry> = (0..base).map(|i| entry_at(base_bytes, i)).collect();
        let all = merge_entries(&base, &delta);
        drop(table);
        let mut out = head(all.len());
        put_entries(&mut out, &all);
        return side.write(&out);
    }
    // (An update's new records alone, the last table gone: no table, and
    // the next link writes its PDB whole.)
    if last.is_some() {
        side.remove();
        return Ok(());
    }
    let mut out = head(new.len());
    put_entries(&mut out, &new);
    side.write(&out)
}

#[cfg(test)]
mod tests {
    use super::super::tests::side_dir;
    use super::*;
    use crate::identity::stable_id;

    /// The hashes table: written whole, then updates' new records added
    /// (under the PDB's next age), each record found at its index; another
    /// age's table is none; the delta folded into the base in time.
    #[test]
    fn record_hashes_are_a_table_updated_per_link() {
        use turbonop_pdb_write::merge::KnownIndices;
        let dir = side_dir("hashes");
        let path = dir.join("p.hashes");
        let key = |age| PdbKey { guid: [7; 16], age };
        // (Types 0x1000.., ids 0x1000..: hashes h(i) for the i-th record,
        // types first.)
        let h = |i: u32| u128::from(i).wrapping_mul(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835);
        let mut types: Vec<u128> = (0..40).map(h).collect();
        let mut ids: Vec<u128> = (1000..1010).map(h).collect();
        save_hashes(
            &crate::ilk::write_side(&path),
            key(1),
            &[types.clone(), ids.clone()],
            None,
        )
        .unwrap();
        let check = |age: u32, types: &[u128], ids: &[u128]| {
            let t = KnownTable::open(&crate::ilk::read_side(&path), key(age)).unwrap();
            assert_eq!(t.counts(), [crate::n32(types.len()), crate::n32(ids.len())]);
            for (i, &x) in types.iter().enumerate() {
                assert_eq!(t.index_of(x), Some(0x1000 + crate::n32(i)));
            }
            for (i, &x) in ids.iter().enumerate() {
                assert_eq!(t.index_of(x), Some(0x1000 + crate::n32(i)));
            }
            assert_eq!(t.index_of(h(5000)), None);
        };
        check(1, &types, &ids);
        let mut sizes = Vec::new();
        for age in 2..12u32 {
            let counts = [crate::n32(types.len()), crate::n32(ids.len())];
            let new_t: Vec<u128> = (0..2).map(|k| h(100 + 10 * age + k)).collect();
            let new_i: Vec<u128> = vec![h(2000 + age)];
            save_hashes(
                &crate::ilk::write_side(&path),
                key(age),
                &[new_t.clone(), new_i.clone()],
                Some((key(age - 1), counts)),
            )
            .unwrap();
            types.extend(new_t);
            ids.extend(new_i);
            check(age, &types, &ids);
            assert!(KnownTable::open(&crate::ilk::read_side(&path), key(age - 1)).is_none());
            sizes.push(crate::ilk::read_side(&path).size().unwrap());
        }
        // (The file holds each record once, base or delta.)
        let last = *sizes.last().unwrap();
        assert_eq!(
            last,
            (HASHES_HEAD + HASH_ENTRY * (types.len() + ids.len())) as u64
        );
        // (An update of a table that isn't there: none, rather than one of
        // the new records alone.)
        save_hashes(
            &crate::ilk::write_side(&path),
            key(20),
            &[vec![h(9)], vec![]],
            Some((key(19), [1, 0])),
        )
        .unwrap();
        assert!(crate::ilk::read_side(&path).read().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A large table finds every record it has (its lookups placed by
    /// where a hash falls) and none it hasn't.
    #[test]
    fn a_large_known_table_finds_its_records() {
        use turbonop_pdb_write::merge::KnownIndices;
        let dir = side_dir("bighashes");
        let path = dir.join("p.hashes");
        let key = PdbKey {
            guid: [8; 16],
            age: 1,
        };
        let h = |i: u64| stable_id(&[&i.to_le_bytes()]);
        let types: Vec<u128> = (0..150_000).map(h).collect();
        let ids: Vec<u128> = (150_000..200_000).map(h).collect();
        save_hashes(
            &crate::ilk::write_side(&path),
            key,
            &[types.clone(), ids.clone()],
            None,
        )
        .unwrap();
        let t = KnownTable::open(&crate::ilk::read_side(&path), key).unwrap();
        for (i, &x) in types.iter().enumerate() {
            assert_eq!(t.index_of(x), Some(0x1000 + crate::n32(i)));
        }
        for (i, &x) in ids.iter().enumerate() {
            assert_eq!(t.index_of(x), Some(0x1000 + crate::n32(i)));
        }
        for i in 200_000..210_000 {
            assert_eq!(t.index_of(h(i)), None);
        }
        // (Hashes past either end.)
        assert_eq!(t.index_of(0), None);
        assert_eq!(t.index_of(u128::MAX), None);
        drop(t);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
