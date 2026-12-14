//! The PDB's modules' globals.

use super::region::{PdbKey, Reader, save_side, side_contents, side_header};
use crate::ilk::Side;
use turbonop_hash::Map;

/// The kept globals file's first bytes (and its format's version).
const GLOBALS_MAGIC: &[u8; 8] = b"TNGLB003";

/// One module's globals to keep: its key, and its records, unless the
/// last link's kept ones are still its (a module copied: `unchanged`, its
/// records left empty).
pub struct ModuleGlobals {
    pub key: Vec<u8>,
    pub records: Vec<u8>,
    pub unchanged: bool,
}

/// Writes each module's globals of the PDB `key` to `path`, for a relink
/// that copies a module: if the PDB is the last one (`last`'s) updated,
/// only the changed modules', appended (a later module's of a key is the
/// one), unless the file would be more than twice what it holds; else all
/// of them, the unchanged ones' from `kept` (the last ones, read from this
/// file: given up before it is written).
pub fn save_globals(
    side: &Side,
    key: PdbKey,
    globals: &[ModuleGlobals],
    last: Option<PdbKey>,
    kept: Option<KeptGlobals>,
) -> std::io::Result<()> {
    let records = |g: &'_ ModuleGlobals, kept: Option<&'_ KeptGlobals>| -> Option<Vec<u8>> {
        if g.unchanged {
            kept?.get(&g.key).map(<[u8]>::to_vec)
        } else {
            Some(g.records.clone())
        }
    };
    let live = globals_live(globals, kept.as_ref());
    let last = last.filter(|_| kept.is_none() || globals_append_fits(side, globals, kept.as_ref()));
    let entry = |out: &mut Vec<u8>, k: &[u8], r: &[u8]| {
        for part in [k, r] {
            out.extend_from_slice(&crate::n32(part.len()).to_le_bytes());
            out.extend_from_slice(part);
        }
    };
    let mut kept = kept;
    if last.is_some() {
        kept = None;
    }
    save_side(
        side,
        GLOBALS_MAGIC,
        key,
        last,
        &mut |out| {
            // (Every module's: an unchanged one's from the last file. If
            // one isn't there, no file: the next link writes its PDB whole.)
            let k = kept.take();
            out.reserve(live);
            for g in globals {
                if g.unchanged {
                    let Some(r) = records(g, k.as_ref()) else {
                        return false;
                    };
                    entry(out, &g.key, &r);
                } else {
                    entry(out, &g.key, &g.records);
                }
            }
            true
        },
        &mut |out| {
            for g in globals.iter().filter(|g| !g.unchanged) {
                entry(out, &g.key, &g.records);
            }
        },
    )
}

/// The bytes the globals file holds for `globals` (the unchanged ones',
/// as `kept` has them).
fn globals_live(globals: &[ModuleGlobals], kept: Option<&KeptGlobals>) -> usize {
    globals
        .iter()
        .map(|g| {
            8 + g.key.len()
                + if g.unchanged {
                    kept.and_then(|k| k.get(&g.key)).map_or(0, <[u8]>::len)
                } else {
                    g.records.len()
                }
        })
        .sum::<usize>()
        + 28
}

/// Whether the globals file at `path` takes `globals` appended (the
/// changed modules') without being more than twice what it holds then
/// (the unchanged modules' as `kept` has them): if so, [`save_globals`]
/// needs no kept globals.
pub fn globals_append_fits(
    side: &Side,
    globals: &[ModuleGlobals],
    kept: Option<&KeptGlobals>,
) -> bool {
    let added: usize = globals
        .iter()
        .filter(|g| !g.unchanged)
        .map(|g| 8 + g.key.len() + g.records.len())
        .sum();
    let size = side.size().unwrap_or(u64::MAX);
    size.saturating_add(added as u64) <= 2 * globals_live(globals, kept) as u64
}

/// Whether the globals file at `path` is the PDB `key`'s.
pub fn globals_are(side: &Side, key: PdbKey) -> bool {
    side.read()
        .is_some_and(|d| d.get(..28) == Some(&side_header(GLOBALS_MAGIC, key)[..]))
}

/// The modules' globals kept for the PDB `key`, read where they lie.
pub struct KeptGlobals {
    map: crate::ilk::View,
    /// Each key's records: where they are in the file (the last of the
    /// key's).
    at: Map<Vec<u8>, (usize, usize)>,
}

impl KeptGlobals {
    /// The module `key`'s records.
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.at.get(key).map(|&(a, n)| &self.map[a..a + n])
    }
}

/// The modules' globals at `path`, of the PDB `key`; `None` if they are
/// another PDB's (or none, or damaged).
pub fn load_globals(side: &Side, key: PdbKey) -> Option<KeptGlobals> {
    // (Not read whole: its keys are read here, and the records of a
    // relink's changed modules alone after.)
    let map = side.read()?;
    let mut r = Reader {
        data: side_contents(&map, GLOBALS_MAGIC, key)?,
    };
    let mut at = Map::default();
    while !r.data.is_empty() {
        let k = r.bytes()?.to_vec();
        let n = r.bytes()?.len();
        at.insert(k, (map.len() - r.data.len() - n, n));
    }
    Some(KeptGlobals { map, at })
}

#[cfg(test)]
mod tests {
    use super::super::tests::side_dir;
    use super::*;

    /// The globals file: the changed modules' appended, the later of a key
    /// the one read; rewritten whole once it would be over twice what it
    /// holds.
    #[test]
    fn module_globals_are_appended_and_compacted() {
        let dir = side_dir("globals");
        let path = dir.join("p.globals");
        let key = |age| PdbKey { guid: [9; 16], age };
        let g = |k: &str, r: &[u8], unchanged| ModuleGlobals {
            key: k.as_bytes().to_vec(),
            records: r.to_vec(),
            unchanged,
        };
        let big = vec![5u8; 1000];
        save_globals(
            &crate::ilk::write_side(&path),
            key(1),
            &[g("a", &big, false), g("b", b"bb", false)],
            None,
            None,
        )
        .unwrap();
        let whole = crate::ilk::read_side(&path).size().unwrap();
        save_globals(
            &crate::ilk::write_side(&path),
            key(2),
            &[g("a", &[], true), g("b", b"BBB", false)],
            Some(key(1)),
            load_globals(&crate::ilk::read_side(&path), key(1)),
        )
        .unwrap();
        let kept = load_globals(&crate::ilk::read_side(&path), key(2)).unwrap();
        assert_eq!(kept.get(b"a"), Some(&big[..]));
        assert_eq!(kept.get(b"b"), Some(&b"BBB"[..]));
        assert_eq!(kept.get(b"c"), None);
        drop(kept);
        assert_eq!(
            crate::ilk::read_side(&path).size().unwrap(),
            whole + 8 + 1 + 3
        );
        assert!(load_globals(&crate::ilk::read_side(&path), key(1)).is_none());
        // (The big one changed, again and again: compacted.)
        for age in 3..8 {
            let changed = vec![u8::try_from(age).unwrap(); 1000];
            save_globals(
                &crate::ilk::write_side(&path),
                key(age),
                &[g("a", &changed, false), g("b", &[], true)],
                Some(key(age - 1)),
                load_globals(&crate::ilk::read_side(&path), key(age - 1)),
            )
            .unwrap();
            let kept = load_globals(&crate::ilk::read_side(&path), key(age)).unwrap();
            assert_eq!(kept.get(b"a"), Some(&changed[..]));
            assert_eq!(kept.get(b"b"), Some(&b"BBB"[..]));
            drop(kept);
            assert!(crate::ilk::read_side(&path).size().unwrap() <= 2 * whole + 28);
        }
        assert!(globals_are(&crate::ilk::read_side(&path), key(7)));
        // (Written whole, an unchanged module's records not at hand: no
        // file, of no PDB, rather than one without them.)
        save_globals(
            &crate::ilk::write_side(&path),
            key(8),
            &[g("a", b"new", false), g("b", &[], true)],
            Some(key(1)),
            None,
        )
        .unwrap();
        assert!(crate::ilk::read_side(&path).read().is_none());
        assert!(!globals_are(&crate::ilk::read_side(&path), key(8)));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
