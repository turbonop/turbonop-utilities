//! An index of objects' type records' merge hashes ([`merge`]'s), made at
//! archive time and kept in the library as a member of its own, so that a
//! link need not hash them again.
//!
//! The member is an object no symbol of the library's index names, so no
//! link takes it in; even `/WHOLEARCHIVE`'s takes nothing of it, its one
//! section being `IMAGE_SCN_LNK_REMOVE`. Other linkers (link.exe, lld-link)
//! so ignore it. A linker that knows it reads it and takes each entry
//! only for an object whose sections it was made of (by their bytes'
//! [`key`]): one without, or a library without the member, is hashed as
//! ever. Entries of an unknown version are ignored.
//!
//! Each entry is one object's (by its section's key):
//! - [`Kind::Plain`]: an object's `.debug$T` records (neither a type
//!   server's user nor a precompiled header's), [`merge::hash_records`]'s;
//! - [`Kind::User`]: a precompiled header's user's own records (its
//!   `.debug$T`'s but `LF_PRECOMP`), [`merge::hash_records_after`]'s, and its
//!   header's `.debug$P`'s key;
//! - [`Kind::Header`]: a precompiled header's object's `.debug$P` records,
//!   [`merge::hash_records`]'s.

use crate::merge;

/// The member's name in the library (short: no long-names entry).
pub const MEMBER_NAME: &[u8] = b"tnop-types.obj";

/// Its section's name.
pub const SECTION_NAME: &[u8; 8] = b".tntypes";

/// The section's first bytes, and its format's version.
const MAGIC: &[u8; 8] = b"TNTIX001";

/// `IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_LNK_REMOVE |
/// IMAGE_SCN_ALIGN_1BYTES | IMAGE_SCN_MEM_DISCARDABLE | IMAGE_SCN_MEM_READ`.
const CHARACTERISTICS: u32 = 0x40 | 0x800 | 0x0010_0000 | 0x0200_0000 | 0x4000_0000;

/// What an entry hashes (see the module's documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Plain = 0,
    User = 1,
    Header = 2,
}

impl Kind {
    fn of(b: u8) -> Option<Kind> {
        match b {
            0 => Some(Kind::Plain),
            1 => Some(Kind::User),
            2 => Some(Kind::Header),
            _ => None,
        }
    }
}

/// One object's entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub kind: Kind,
    /// Its section's [`key`] (`.debug$T`'s; a header's, `.debug$P`'s).
    pub key: u128,
    /// A user's header's `.debug$P`'s key (0 for another kind).
    pub header: u128,
    /// Its records' hashes and flags.
    pub hashes: Vec<(u128, u8)>,
}

/// A section's key: a 128-bit hash of its bytes (stable from one run, and
/// one tool, to another).
pub fn key(bytes: &[u8]) -> u128 {
    const K: [u64; 2] = [0x9E37_79B9_7F4A_7C15, 0xC2B2_AE3D_27D4_EB4F];
    let mut h = [0x243F_6A88_85A3_08D3u64, 0x1319_8A2E_0370_7344u64];
    let mut mix = |w: u64| {
        for (lane, k) in h.iter_mut().zip(K) {
            *lane = (*lane ^ w).wrapping_mul(k).rotate_left(29);
        }
    };
    mix(bytes.len() as u64);
    let (words, tail) = bytes.as_chunks::<8>();
    for w in words {
        mix(u64::from_le_bytes(*w));
    }
    let mut last = [0u8; 8];
    last[..tail.len()].copy_from_slice(tail);
    mix(u64::from_le_bytes(last));
    let fold = |x: u64| {
        let x = (x ^ (x >> 33)).wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        x ^ (x >> 33)
    };
    ((u128::from(fold(h[0])) << 64) | u128::from(fold(h[1]))).max(1)
}

/// A `.debug$T` or `.debug$P` section's records (after its signature, 4):
/// none if it isn't one.
pub fn records(section: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    if section.len() < 4 || section[..4] != 4u32.to_le_bytes() {
        return out;
    }
    let mut at = 4usize;
    while at + 4 <= section.len() {
        let len = usize::from(u16::from_le_bytes([section[at], section[at + 1]]));
        let end = at + 2 + len;
        if len < 2 || end > section.len() {
            break;
        }
        out.push(&section[at..end]);
        at = end;
    }
    out
}

/// A record's kind.
fn kind_of(rec: &[u8]) -> u16 {
    u16::from_le_bytes([rec[2], rec[3]])
}

/// An `LF_PRECOMP` record's count and signature.
pub fn precomp(rec: &[u8]) -> Option<(usize, u32)> {
    if rec.len() < 16 || kind_of(rec) != 0x1509 {
        return None;
    }
    let count = u32::from_le_bytes(rec[8..12].try_into().ok()?);
    let sig = u32::from_le_bytes(rec[12..16].try_into().ok()?);
    Some((count as usize, sig))
}

/// A precompiled header's `.debug$P` records' signature: its
/// `LF_ENDPRECOMP`'s.
pub fn header_signature(recs: &[&[u8]]) -> Option<u32> {
    let end = recs.iter().find(|r| kind_of(r) == 0x0014)?;
    Some(u32::from_le_bytes(end.get(4..8)?.try_into().ok()?))
}

/// The entries of objects whose sections are `(debug$T, debug$P)` (either
/// empty if the object hasn't it): headers' first, then the rest, each
/// user's with the header of its signature among them (else none). Each
/// object's is hashed on every core.
pub fn entries(objects: &[(&[u8], &[u8])]) -> Vec<Entry> {
    // The headers: by signature, their key and hashes.
    let headers: Vec<Option<(u32, Entry)>> = turbonop_par::map(objects, 1, |&(_, p)| {
        let recs = records(p);
        let sig = header_signature(&recs)?;
        let hashes = merge::hash_records(&recs).ok()?;
        Some((
            sig,
            Entry {
                kind: Kind::Header,
                key: key(p),
                header: 0,
                hashes,
            },
        ))
    });
    let by_sig: std::collections::HashMap<u32, &Entry> =
        headers.iter().flatten().map(|(s, e)| (*s, e)).collect();
    let rest: Vec<Option<Entry>> = turbonop_par::map(objects, 1, |&(t, p)| {
        if !p.is_empty() {
            return None;
        }
        let recs = records(t);
        let first = recs.first()?;
        match kind_of(first) {
            // (A type server's user: its records are the server's.)
            0x1515 => None,
            0x1509 => {
                let (count, sig) = precomp(first)?;
                let h = by_sig.get(&sig)?;
                let prefix = h.hashes.get(..count)?;
                let hashes = merge::hash_records_after(prefix, &recs[1..]).ok()?;
                Some(Entry {
                    kind: Kind::User,
                    key: key(t),
                    header: h.key,
                    hashes,
                })
            }
            _ => Some(Entry {
                kind: Kind::Plain,
                key: key(t),
                header: 0,
                hashes: merge::hash_records(&recs).ok()?,
            }),
        }
    });
    headers
        .into_iter()
        .flatten()
        .map(|(_, e)| e)
        .chain(rest.into_iter().flatten())
        .collect()
}

/// The member's section's contents: `entries`.
pub fn encode(entries: &[Entry]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(
        &u32::try_from(entries.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for e in entries {
        out.push(e.kind as u8);
        out.extend_from_slice(&e.key.to_le_bytes());
        out.extend_from_slice(&e.header.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(e.hashes.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for (h, _) in &e.hashes {
            out.extend_from_slice(&h.to_le_bytes());
        }
        out.extend(e.hashes.iter().map(|x| x.1));
    }
    out
}

/// The member: an object for `machine` (the library's), of one section,
/// `LNK_REMOVE`, holding `entries`; no symbols (an empty symbol table, and
/// an empty string table after it: link.exe reads one).
pub fn object(machine: u16, entries: &[Entry]) -> Vec<u8> {
    let data = encode(entries);
    let data_at: u32 = 20 + 40;
    let table_at = data_at + u32::try_from(data.len()).unwrap_or(u32::MAX);
    let mut o = Vec::with_capacity(data_at as usize + data.len());
    o.extend_from_slice(&machine.to_le_bytes());
    o.extend_from_slice(&1u16.to_le_bytes()); // sections
    o.extend_from_slice(&0u32.to_le_bytes()); // time stamp
    o.extend_from_slice(&table_at.to_le_bytes()); // symbol table
    o.extend_from_slice(&0u32.to_le_bytes()); // symbols
    o.extend_from_slice(&0u16.to_le_bytes()); // optional header
    o.extend_from_slice(&0u16.to_le_bytes()); // characteristics
    o.extend_from_slice(SECTION_NAME);
    o.extend_from_slice(&0u32.to_le_bytes()); // virtual size
    o.extend_from_slice(&0u32.to_le_bytes()); // virtual address
    o.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
    o.extend_from_slice(&data_at.to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes()); // relocations
    o.extend_from_slice(&0u32.to_le_bytes()); // line numbers
    o.extend_from_slice(&0u16.to_le_bytes());
    o.extend_from_slice(&0u16.to_le_bytes());
    o.extend_from_slice(&CHARACTERISTICS.to_le_bytes());
    o.extend_from_slice(&data);
    // (The string table: its size, 4, itself alone.)
    o.extend_from_slice(&4u32.to_le_bytes());
    o
}

/// An index read from a member (see [`TypeIndex::parse`]).
pub struct TypeIndex<'a> {
    /// Each entry by its key: its kind, header key, count, and where its
    /// hashes start in `data`.
    entries: std::collections::HashMap<u128, (Kind, u128, usize, usize)>,
    data: &'a [u8],
}

impl<'a> TypeIndex<'a> {
    /// The index in `member` (the member's bytes: an object of its
    /// section); `None` if it isn't one, or is of another version.
    pub fn parse(member: &'a [u8]) -> Option<TypeIndex<'a>> {
        let u16_at =
            |b: &[u8], at: usize| b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]]));
        let u32_at = |b: &[u8], at: usize| {
            b.get(at..at + 4)
                .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
        };
        if u16_at(member, 2)? != 1 || member.get(20..28)? != SECTION_NAME {
            return None;
        }
        let size = u32_at(member, 20 + 16)? as usize;
        let at = u32_at(member, 20 + 20)? as usize;
        let data = member.get(at..at.checked_add(size)?)?;
        let rest = data.strip_prefix(MAGIC)?;
        let n = u32_at(rest, 0)? as usize;
        let mut entries = std::collections::HashMap::with_capacity(n);
        let mut o = MAGIC.len() + 4;
        for _ in 0..n {
            let kind = Kind::of(*data.get(o)?)?;
            let key = u128::from_le_bytes(data.get(o + 1..o + 17)?.try_into().ok()?);
            let header = u128::from_le_bytes(data.get(o + 17..o + 33)?.try_into().ok()?);
            let count = u32_at(data, o + 33)? as usize;
            let start = o + 37;
            let end = start.checked_add(count.checked_mul(17)?)?;
            if end > data.len() {
                return None;
            }
            entries.insert(key, (kind, header, count, start));
            o = end;
        }
        Some(TypeIndex { entries, data })
    }

    /// How many entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The hashes and flags of the entry of `kind` whose section's key is
    /// `key` (and, for a user, whose header's is `header`).
    pub fn hashes(&self, kind: Kind, key: u128, header: u128) -> Option<Vec<(u128, u8)>> {
        let &(k, h, count, start) = self.entries.get(&key)?;
        if k != kind || (kind == Kind::User && h != header) {
            return None;
        }
        let hashes = &self.data[start..start + 16 * count];
        let flags = &self.data[start + 16 * count..start + 17 * count];
        Some(
            hashes
                .as_chunks::<16>()
                .0
                .iter()
                .map(|b| u128::from_le_bytes(*b))
                .zip(flags.iter().copied())
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A type record: its kind and body, its length before them.
    fn rec(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut r = u16::try_from(body.len() + 2)
            .unwrap()
            .to_le_bytes()
            .to_vec();
        r.extend_from_slice(&kind.to_le_bytes());
        r.extend_from_slice(body);
        r
    }

    fn section(recs: &[Vec<u8>]) -> Vec<u8> {
        let mut s = 4u32.to_le_bytes().to_vec();
        for r in recs {
            s.extend_from_slice(r);
        }
        s
    }

    /// Entries made, written into a member and read back, are the merge's
    /// hashes; a section changed by a byte, or a user's header, finds none.
    #[test]
    fn an_index_holds_the_merges_hashes() {
        // A modifier of `int` (LF_MODIFIER 0x1001: type, attributes), a
        // pointer to it (LF_POINTER 0x1002: type, attributes).
        let modifier = rec(0x1001, &[0x74, 0, 0, 0, 1, 0, 0, 0]);
        let pointer = rec(0x1002, &[0x00, 0x10, 0, 0, 0x0c, 0, 1, 0]);
        let plain = section(&[modifier.clone(), pointer.clone()]);
        // A header (its records, then LF_ENDPRECOMP 0x0014: signature 7),
        // and a user of its first one (LF_PRECOMP 0x1509: start, count,
        // signature, name), its own record a pointer to the header's.
        let header = section(&[modifier.clone(), rec(0x0014, &7u32.to_le_bytes())]);
        let mut pre = 0x1000u32.to_le_bytes().to_vec();
        pre.extend_from_slice(&1u32.to_le_bytes());
        pre.extend_from_slice(&7u32.to_le_bytes());
        pre.extend_from_slice(b"\x00\x00\x00\x00");
        let user = section(&[rec(0x1509, &pre), pointer.clone()]);
        let objects: Vec<(&[u8], &[u8])> = vec![(&plain, &[]), (&[], &header), (&user, &[])];
        let e = entries(&objects);
        assert_eq!(e.len(), 3);
        let member = object(0x8664, &e);
        let index = TypeIndex::parse(&member).unwrap();
        assert_eq!(index.len(), 3);
        let plain_hashes = merge::hash_records(&records(&plain)).unwrap();
        assert_eq!(
            index.hashes(Kind::Plain, key(&plain), 0),
            Some(plain_hashes.clone())
        );
        let header_hashes = merge::hash_records(&records(&header)).unwrap();
        assert_eq!(
            index.hashes(Kind::Header, key(&header), 0),
            Some(header_hashes.clone())
        );
        let own = merge::hash_records_after(&header_hashes[..1], &records(&user)[1..]).unwrap();
        assert_eq!(
            index.hashes(Kind::User, key(&user), key(&header)),
            Some(own.clone())
        );
        // (The user's own pointer hashes as the plain object's: the same
        // record, referring to the same `int` modifier.)
        assert_eq!(own[0].0, plain_hashes[1].0);
        let mut changed = plain.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(index.hashes(Kind::Plain, key(&changed), 0), None);
        assert_eq!(index.hashes(Kind::User, key(&user), 99), None);
        assert_eq!(index.hashes(Kind::Plain, key(&user), 0), None);
        // (Another version, or not the member: none.)
        let mut other = member.clone();
        other[60 + 7] = b'2';
        assert!(TypeIndex::parse(&other).is_none());
    }
}
