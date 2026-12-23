//! `/etc/ld.so.cache`: the libraries `ldconfig` found, where glibc's
//! loader looks a name up.
//!
//! The layout was learned from files `ldconfig` 2.43 wrote over
//! directories of our own: a header (`glibc-ld.so.cache1.1`, the number of entries, the strings'
//! size, a byte order, where the extensions are), the entries (each: its
//! kind, its name and its path, a system version, a hardware capability),
//! the strings, and the extensions, one of them the names of the
//! `glibc-hwcaps` levels entries belong to. Offsets are from the header.
//!
//! A file may start with an older table, which is skipped to this one.
//! Bounded by the file; a damaged entry is left out.

use alloc::vec::Vec;

use turbonop_core::Endian;

use crate::read_u32;

const MAGIC: &[u8] = b"glibc-ld.so.cache1.1";
const HEADER: u64 = 48;
const ENTRY: u64 = 24;
/// An entry's capability field (its high word) when its low word is a
/// `glibc-hwcaps` level's index.
const LEVEL: u32 = 0x4000_0000;
/// The extensions' magic, and the tag of the levels' names.
const EXTENSIONS: u32 = 0xEAA4_2174;
const LEVELS: u32 = 1;

/// A library of the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CachedLibrary<'d> {
    /// The name it is looked up by (its `DT_SONAME`, or its file's).
    pub name: &'d [u8],
    pub path: &'d [u8],
    /// Its kind and ABI, as `ldconfig` numbers them: the same for all a
    /// program can load.
    pub kind: u32,
    /// The `glibc-hwcaps` level it is for (`x86-64-v3`), if for one.
    pub level: Option<&'d [u8]>,
}

/// The libraries in `data`, an `ld.so.cache`, in its order (of the same
/// name, the one the loader takes first, first, but for the levels).
/// `None` if it isn't one.
pub fn libraries(data: &[u8]) -> Option<Vec<CachedLibrary<'_>>> {
    let start = data.windows(MAGIC.len()).position(|w| w == MAGIC)?;
    let data = data.get(start..)?;
    // (In the machine's byte order, which the count shows: the entries fit
    // in the file.)
    let fits = |e: Endian| {
        read_u32(data, 20, e).filter(|&n| HEADER + u64::from(n) * ENTRY <= data.len() as u64)
    };
    let (endian, count) = match (fits(Endian::Little), fits(Endian::Big)) {
        (Some(n), Some(b)) if b < n => (Endian::Big, b),
        (Some(n), _) => (Endian::Little, n),
        (None, Some(n)) => (Endian::Big, n),
        (None, None) => return None,
    };
    let word = |at: u64| read_u32(data, at, endian);
    let string = |at: u32| {
        data.get(at as usize..)
            .and_then(|r| r.split(|&b| b == 0).next())
    };
    let levels = word(32)
        .filter(|&at| at != 0)
        .and_then(|at| {
            let at = u64::from(at);
            (word(at)? == EXTENSIONS).then_some(())?;
            (0..u64::from(word(at + 4)?).min(64)).find_map(|i| {
                let section = at + 8 + i * 16;
                (word(section)? == LEVELS)
                    .then(|| Some((u64::from(word(section + 8)?), word(section + 12)? / 4)))?
            })
        })
        .unwrap_or((0, 0));
    let mut out = Vec::new();
    for i in 0..u64::from(count) {
        let at = HEADER + i * ENTRY;
        let (Some(kind), Some(name), Some(path), Some(a), Some(b)) = (
            word(at),
            word(at + 4).and_then(string),
            word(at + 8).and_then(string),
            word(at + 16),
            word(at + 20),
        ) else {
            continue;
        };
        let (high, low) = match endian {
            Endian::Little => (b, a),
            Endian::Big => (a, b),
        };
        let level = if high & LEVEL != 0 {
            let name = (low < levels.1)
                .then(|| word(levels.0 + u64::from(low) * 4))
                .flatten()
                .and_then(string);
            // (A level it doesn't name: not a library to be found.)
            let Some(name) = name else { continue };
            Some(name)
        } else if (high, low) != (0, 0) {
            // (An older ldconfig's capabilities, which glibc 2.37 dropped.)
            continue;
        } else {
            None
        };
        out.push(CachedLibrary {
            name,
            path,
            kind,
            level,
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    /// A cache as `ldconfig` writes one: `libz.so` at two levels and in
    /// two directories, and an i386 one.
    fn cache() -> Vec<u8> {
        let mut strings = Vec::new();
        let entries: &[(&str, &str, u32, u64)] = &[
            (
                "libz.so",
                "/one/glibc-hwcaps/x86-64-v2/libz.so",
                0x303,
                1 << 62,
            ),
            (
                "libz.so",
                "/one/glibc-hwcaps/x86-64-v3/libz.so",
                0x303,
                (1 << 62) | 1,
            ),
            ("libz.so", "/one/libz.so", 0x303, 0),
            ("libz.so", "/lib32/libz.so", 0x3, 0),
        ];
        let base = u32::try_from(HEADER + ENTRY * entries.len() as u64).unwrap();
        let mut add = |s: &str| {
            let at = base + u32::try_from(strings.len()).unwrap();
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            at
        };
        let mut table = Vec::new();
        for (name, path, kind, capability) in entries {
            for w in [*kind, add(name), add(path), 0] {
                table.extend_from_slice(&w.to_le_bytes());
            }
            table.extend_from_slice(&capability.to_le_bytes());
        }
        let levels = [add("x86-64-v2"), add("x86-64-v3")];
        while !strings.len().is_multiple_of(4) {
            strings.push(0);
        }
        let at = base + u32::try_from(strings.len()).unwrap();
        let mut out = MAGIC.to_vec();
        for w in [
            u32::try_from(entries.len()).unwrap(),
            u32::try_from(strings.len()).unwrap(),
            2,
            at,
            0,
            0,
            0,
        ] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.extend(table);
        out.extend(strings);
        for w in [EXTENSIONS, 1, LEVELS, 0, at + 24, 8, levels[0], levels[1]] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    #[test]
    fn a_cache() {
        let data = cache();
        let found = libraries(&data).unwrap();
        let shown: Vec<(&[u8], u32, Option<&[u8]>)> =
            found.iter().map(|l| (l.path, l.kind, l.level)).collect();
        assert_eq!(
            shown,
            vec![
                (
                    &b"/one/glibc-hwcaps/x86-64-v2/libz.so"[..],
                    0x303,
                    Some(&b"x86-64-v2"[..])
                ),
                (
                    b"/one/glibc-hwcaps/x86-64-v3/libz.so",
                    0x303,
                    Some(b"x86-64-v3")
                ),
                (b"/one/libz.so", 0x303, None),
                (b"/lib32/libz.so", 0x3, None),
            ]
        );
        assert!(found.iter().all(|l| l.name == b"libz.so"));
        // After an older table.
        let mut both = b"ld.so-1.7.0\0\0\0\0\0".to_vec();
        both.extend(&data);
        assert_eq!(libraries(&both).unwrap().len(), 4);
    }

    #[test]
    fn damaged() {
        let data = cache();
        assert!(libraries(b"").is_none());
        assert!(libraries(b"ld.so.conf").is_none());
        for n in 0..data.len() {
            let _ = libraries(&data[..n]);
        }
        for at in 0..data.len() {
            for value in [0, 1, 0x7F, 0xFF] {
                let mut bad = data.clone();
                bad[at] = value;
                let _ = libraries(&bad);
            }
        }
    }
}
