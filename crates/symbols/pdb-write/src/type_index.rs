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
//! ever.
//!
//! The section begins with [`MAGIC`], then two versions (each a `u32`):
//! - [`FORMAT_VERSION`], its layout's: a reader ignores a member whose
//!   layout it doesn't know (an older or newer tool's);
//! - [`HASHES_VERSION`], the hashes' (the merge's and [`key`]'s): a reader
//!   whose merge hashes otherwise ignores a member made with other hashes,
//!   though it knows its layout.
//!
//! A library may hold more than one such member (each of the name,
//! [`MEMBER_NAME`]), of other versions: a reader takes the first it can.
//! Then the entries' count (a `u32`) and a `u32` 0; the entries, 48 bytes
//! each, in the order of their keys (a link looks each one up, reading
//! only what it finds); and their hashes.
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

/// The section's first bytes, whatever its version.
pub const MAGIC: &[u8; 8] = b"TNTYPES\0";

/// The section's layout's version, after [`MAGIC`]: raised whenever the
/// layout changes.
pub const FORMAT_VERSION: u32 = 1;

/// The entries' hashes' version, after [`FORMAT_VERSION`]: the merge's
/// ([`merge::HASHES_VERSION`]; raised whenever it hashes records
/// otherwise) and [`key`]'s, raised whenever either changes.
pub const HASHES_VERSION: u32 = merge::HASHES_VERSION * 0x100 + KEY_VERSION;

/// [`key`]'s version (see [`HASHES_VERSION`]).
const KEY_VERSION: u32 = 1;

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

/// The section's header's size: [`MAGIC`], the two versions, the entries'
/// count, and a `u32` 0.
const HEADER: usize = 24;

/// An entry's size in the table: its key, its header's key, where its
/// hashes are (an offset in the section, a `u64`), their count (a `u32`),
/// its kind, 3 bytes of 0.
const ENTRY: usize = 48;

/// The member's section's contents: `entries`, in a table by their keys,
/// then their hashes (each entry's: its hashes, then its flags). Of
/// entries of one key, the first.
pub fn encode(entries: &[Entry]) -> Vec<u8> {
    let mut sorted: Vec<&Entry> = entries.iter().collect();
    sorted.sort_by_key(|e| e.key);
    sorted.dedup_by_key(|e| e.key);
    let n = sorted.len();
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&HASHES_VERSION.to_le_bytes());
    out.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    let mut at = (HEADER + ENTRY * n) as u64;
    for e in &sorted {
        out.extend_from_slice(&e.key.to_le_bytes());
        out.extend_from_slice(&e.header.to_le_bytes());
        out.extend_from_slice(&at.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(e.hashes.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&[e.kind as u8, 0, 0, 0]);
        at += 17 * e.hashes.len() as u64;
    }
    for e in &sorted {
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

/// Reads the bytes at an offset in an index's section into a buffer, all
/// of them (else `false`): see [`TypeIndex::reading_with`].
pub type Read<'a> = Box<dyn Fn(u64, &mut [u8]) -> bool + Send + Sync + 'a>;

/// An index read from a member (see [`TypeIndex::parse`]): its section,
/// its entries looked up where they are (only what a link uses is read).
pub struct TypeIndex<'a> {
    data: &'a [u8],
    n: usize,
    /// Where the section is in the member.
    at: usize,
    /// How its entries' hashes are read, if not from `data`.
    read: Option<Read<'a>>,
}

impl<'a> TypeIndex<'a> {
    /// The index in `member` (the member's bytes: an object of its
    /// section); `None` if it isn't one, or is of another version.
    pub fn parse(member: &'a [u8]) -> Option<TypeIndex<'a>> {
        let u16_at =
            |b: &[u8], at: usize| b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]]));
        if u16_at(member, 2)? != 1 || member.get(20..28)? != SECTION_NAME {
            return None;
        }
        let size = u32_at(member, 20 + 16)? as usize;
        let at = u32_at(member, 20 + 20)? as usize;
        let data = member.get(at..at.checked_add(size)?)?;
        let rest = data.strip_prefix(MAGIC)?;
        // (Only a layout this reader knows, of hashes as it makes them.)
        if u32_at(rest, 0)? != FORMAT_VERSION || u32_at(rest, 4)? != HASHES_VERSION {
            return None;
        }
        let n = u32_at(rest, 8)? as usize;
        if HEADER.checked_add(ENTRY.checked_mul(n)?)? > data.len() {
            return None;
        }
        Some(TypeIndex {
            data,
            n,
            at,
            read: None,
        })
    }

    /// Where its section is in the member.
    pub fn section_offset(&self) -> usize {
        self.at
    }

    /// The index, its entries' hashes read by `read` (from the section's
    /// file, say, into a buffer of the caller's: not paged in from a
    /// mapping of it, and kept there, as each is read once); only its
    /// header and table read from the member's bytes.
    pub fn reading_with(self, read: Read<'a>) -> TypeIndex<'a> {
        TypeIndex {
            read: Some(read),
            ..self
        }
    }

    /// How many entries.
    pub fn len(&self) -> usize {
        self.n
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// The `i`th entry's key.
    fn key_at(&self, i: usize) -> u128 {
        let at = HEADER + ENTRY * i;
        u128::from_le_bytes(self.data[at..at + 16].try_into().expect("16"))
    }

    /// The hashes and flags of the entry of `kind` whose section's key is
    /// `key` (and, for a user, whose header's is `header`).
    pub fn hashes(&self, kind: Kind, key: u128, header: u128) -> Option<Vec<(u128, u8)>> {
        // (The table is in the order of the keys.)
        let (mut lo, mut hi) = (0, self.n);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.key_at(mid) < key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == self.n || self.key_at(lo) != key {
            return None;
        }
        let e = &self.data[HEADER + ENTRY * lo..HEADER + ENTRY * (lo + 1)];
        let h = u128::from_le_bytes(e[16..32].try_into().expect("16"));
        let start = usize::try_from(u64::from_le_bytes(e[32..40].try_into().expect("8"))).ok()?;
        let count = u32_at(e, 40)? as usize;
        if Kind::of(e[44])? != kind || (kind == Kind::User && h != header) {
            return None;
        }
        let len = count.checked_mul(17)?;
        let read;
        let bytes = match &self.read {
            Some(r) => {
                if start.checked_add(len)? > self.data.len() {
                    return None;
                }
                let mut buf = vec![0; len];
                if !r(start as u64, &mut buf) {
                    return None;
                }
                read = buf;
                &read[..]
            }
            None => self.data.get(start..start.checked_add(len)?)?,
        };
        let (hashes, flags) = bytes.split_at(16 * count);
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

/// The `u32` at `at` in `b`, if it's there.
fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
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
        // (Another layout, other hashes, or not the member: none.)
        for at in [60 + 8, 60 + 12, 60 + 7] {
            let mut other = member.clone();
            other[at] ^= 1;
            assert!(TypeIndex::parse(&other).is_none(), "{at}");
        }
    }

    /// Many entries (and one twice): each found by its key, none for
    /// another.
    #[test]
    fn every_entry_is_found() {
        let sections: Vec<Vec<u8>> = (0..200u32)
            .map(|i| {
                // (LF_MODIFIER of type `i`.)
                let mut body = (0x74 + i).to_le_bytes().to_vec();
                body.extend_from_slice(&1u32.to_le_bytes());
                section(&[rec(0x1001, &body)])
            })
            .collect();
        let mut objects: Vec<(&[u8], &[u8])> = sections.iter().map(|t| (&t[..], &[][..])).collect();
        objects.push((&sections[7], &[]));
        let member = object(0x8664, &entries(&objects));
        let index = TypeIndex::parse(&member).unwrap();
        assert_eq!(index.len(), 200);
        for t in &sections {
            assert_eq!(
                index.hashes(Kind::Plain, key(t), 0),
                Some(merge::hash_records(&records(t)).unwrap())
            );
        }
        // (Read by a reader of the section: the same.)
        let at = index.section_offset();
        let copy = member.clone();
        let read =
            TypeIndex::parse(&member)
                .unwrap()
                .reading_with(Box::new(move |o, buf: &mut [u8]| {
                    let o = at + usize::try_from(o).unwrap();
                    buf.copy_from_slice(&copy[o..o + buf.len()]);
                    true
                }));
        for t in &sections {
            assert_eq!(
                read.hashes(Kind::Plain, key(t), 0),
                index.hashes(Kind::Plain, key(t), 0)
            );
        }
        assert_eq!(index.hashes(Kind::Plain, 1, 0), None);
        assert_eq!(index.hashes(Kind::Plain, u128::MAX, 0), None);
    }
}
