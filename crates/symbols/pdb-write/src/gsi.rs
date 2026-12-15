//! The globals and publics: the symbol record stream (publics first, then
//! globals), each set's hash table (4096 buckets by `hashStringV1` of the
//! name, each bucket sorted as the reference implementation's search
//! expects: shorter names first, then case-insensitively), and the
//! publics' address map. After LLVM's `GSIStreamBuilder` (Apache-2.0 WITH
//! LLVM-exception), which follows the reference implementation's `gsi.cpp`.

use std::mem::offset_of;
use turbonop_codeview::SymbolRecord;
use turbonop_codeview::symbols::kind::{S_CONSTANT, S_GDATA32, S_GTHREAD32, S_PUB32, S_UDT};
use turbonop_core::as_bytes;
use turbonop_pdb::gsi::{
    BUCKETS, COUNTED_RECORD, GSI_SIGNATURE, GSI_V70, GsiHeader, HashRecord, PsiHeader,
};
use turbonop_pdb::hash::hash_v1;

/// The little-endian `u32` at `at` in `b`, if it is there.
fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The publics stream's header's length.
const PUBLICS_HEADER: usize = size_of::<PsiHeader>();

/// A public symbol (`S_PUB32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public<'a> {
    /// Its (decorated) name: borrowed from the linker's inputs, or owned.
    pub name: std::borrow::Cow<'a, [u8]>,
    /// `CV_PUBSYMFLAGS`: 1 code, 2 function.
    pub flags: u32,
    /// Its section (1-based).
    pub segment: u16,
    /// Its offset in the section.
    pub offset: u32,
}

/// The longest name a public symbol's record has room for.
pub const LONGEST_NAME: usize = 0xFFFE + 2 - PUBLIC_FIXED - 1;

/// `S_PUB32`'s bytes before its name: its length, kind, flags, offset and
/// section.
const PUBLIC_FIXED: usize = 2 + 2 + 4 + 4 + 2;

/// Where an `S_PUB32` (from its length) has its fields: its flags
/// (`CV_PUBSYMFLAGS`), offset, section and name.
pub(crate) mod public_field {
    pub const FLAGS: usize = 4;
    pub const OFFSET: usize = 8;
    pub const SECTION: usize = 12;
    pub const NAME: usize = 14;
}

/// `S_PUB32`'s record for `p`, 4-byte aligned.
fn public_record(p: &Public) -> Vec<u8> {
    let mut r = Vec::with_capacity(public_len(p));
    put_public(p, &mut r);
    r
}

/// The length of `p`'s `S_PUB32` record.
fn public_len(p: &Public) -> usize {
    (PUBLIC_FIXED + p.name.len() + 1).next_multiple_of(4)
}

/// `p`'s `S_PUB32` record, added to `r`.
fn put_public(p: &Public, r: &mut Vec<u8>) {
    let start = r.len();
    r.resize(start + public_len(p), 0);
    put_public_into(p, &mut r[start..]);
}

/// `p`'s `S_PUB32` record, written at the start of `dst` (zeroed, at
/// least [`public_len`] long); the rest of `dst` returned.
fn put_public_into<'d>(p: &Public, dst: &'d mut [u8]) -> &'d mut [u8] {
    let len = public_len(p);
    let (r, rest) = dst.split_at_mut(len);
    let length = u16::try_from(len - 2).expect("a name of at most LONGEST_NAME bytes");
    r[0..2].copy_from_slice(&length.to_le_bytes());
    r[2..4].copy_from_slice(&S_PUB32.to_le_bytes());
    use public_field::{FLAGS, NAME, OFFSET, SECTION};
    r[FLAGS..OFFSET].copy_from_slice(&p.flags.to_le_bytes());
    r[OFFSET..SECTION].copy_from_slice(&p.offset.to_le_bytes());
    r[SECTION..NAME].copy_from_slice(&p.segment.to_le_bytes());
    r[NAME..NAME + p.name.len()].copy_from_slice(&p.name);
    // (The name's NUL and the padding: zeroed already.)
    rest
}

/// How many parts the globals are deduplicated in.
const DEDUP_SHARDS: usize = 64;

/// `caseInsensitiveComparePchPchCchCch`: by length, then (for ASCII)
/// case-insensitively, else by bytes.
fn gsi_cmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    if a.len() == b.len() && !(a.is_ascii() && b.is_ascii()) {
        a.cmp(b)
    } else {
        ascii_cmp(a, b)
    }
}

/// [`gsi_cmp`] of two names known to be ASCII.
fn ascii_cmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| {
        // (Byte by byte, lowered as compared: no copies.)
        a.iter()
            .map(u8::to_ascii_lowercase)
            .cmp(b.iter().map(u8::to_ascii_lowercase))
    })
}

/// Sorts a bucket with names that aren't ASCII. (Those and ASCII ones
/// compare in circles: `a12` before `B12`, whatever its case, `B12` before
/// `Z\u{e9}` and that before `a12`, by their bytes. The standard sorts may
/// panic at such an order; this one ends in some order, the same each time.)
fn insertion_sort(bucket: &mut [u32], order: &dyn Fn(u32, u32) -> std::cmp::Ordering) {
    for i in 1..bucket.len() {
        let mut at = i;
        while at > 0 && order(bucket[at - 1], bucket[at]).is_gt() {
            bucket.swap(at - 1, at);
            at -= 1;
        }
    }
}

/// The publics stream: its header, the publics' hash table (`table`),
/// and the address map, of `publics` (sorted by name), whose records are
/// at `offsets` in the symbol record stream.
fn publics_stream(publics: &[Public], offsets: &[u32], table: Vec<u8>) -> Vec<u8> {
    // The address map: the publics by (section, offset, name).
    let mut by_address: Vec<u32> = (0..u32::try_from(publics.len()).expect("small")).collect();
    turbonop_par::sort_by(&mut by_address, |&a, &b| {
        let (a, b) = (&publics[a as usize], &publics[b as usize]);
        (a.segment, a.offset, &a.name).cmp(&(b.segment, b.offset, &b.name))
    });
    let mut out = Vec::with_capacity(PUBLICS_HEADER + table.len() + 4 * publics.len());
    out.extend_from_slice(&u32::try_from(table.len()).expect("small").to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(publics.len() * 4)
            .expect("small")
            .to_le_bytes(),
    );
    // (The rest of the header: incremental linking's thunks, none.)
    out.resize(PUBLICS_HEADER, 0);
    out.extend_from_slice(&table);
    for i in by_address {
        out.extend_from_slice(&offsets[i as usize].to_le_bytes());
    }
    out
}

/// `publics` in order of name, then section and offset, on every core.
///
/// (Sorted as keys of 16 bytes of a name at a time, big-endian, padded
/// with zeros, and its place: integers compared in the cache, the names
/// read in order, 16 bytes at a time, never compared whole. First by their
/// first 16 bytes; then each run of keys the same, by its names' next 16,
/// and so on, the runs on every core: links' names share long beginnings
/// (`??$?0V?$basic_string@...`). The keys' order is the names': a name
/// that ends first is less, as its zeros are. Comparing names, each in
/// its own allocation, missed the cache: 2.7 s of CPU on chrome.dll's.)
fn by_name(publics: Vec<Public>) -> Vec<Public> {
    let key = |i: u32, depth: usize| -> u128 {
        let name = &publics[i as usize].name;
        let mut part = [0u8; 16];
        if let Some(rest) = name.get(depth..) {
            let n = rest.len().min(16);
            part[..n].copy_from_slice(&rest[..n]);
        }
        u128::from_be_bytes(part)
    };
    let mut keys: Vec<(u128, u32)> = turbonop_par::map_range(publics.len(), 4096, |i| {
        (key(crate::n32(i), 0), crate::n32(i))
    });
    turbonop_par::sort_by(&mut keys, |a, b| a.0.cmp(&b.0));
    // (Each run of the same key ordered by the names' rest.)
    let mut runs: Vec<&mut [(u128, u32)]> = Vec::new();
    let mut rest: &mut [(u128, u32)] = &mut keys;
    while !rest.is_empty() {
        let first = rest[0].0;
        let n = rest.iter().take_while(|k| k.0 == first).count();
        let (run, after) = std::mem::take(&mut rest).split_at_mut(n);
        if n > 1 {
            runs.push(run);
        }
        rest = after;
    }
    turbonop_par::for_each_chunk_mut(&mut runs, 64, |runs| {
        for run in runs.iter_mut() {
            order_run(run, 16, &publics, &key);
        }
    });
    let mut slots: Vec<Option<Public>> = publics.into_iter().map(Some).collect();
    keys.iter()
        .map(|&(_, i)| slots[i as usize].take().expect("each public once"))
        .collect()
}

/// [`by_name`]'s run of keys the same up to `depth` bytes of their names,
/// put in order: by the names' next 16 bytes, each run of those the same
/// in turn; where every name has ended, by section and offset (by the
/// names first, which are the same, but for zero bytes).
fn order_run(
    run: &mut [(u128, u32)],
    depth: usize,
    publics: &[Public],
    key: &impl Fn(u32, usize) -> u128,
) {
    // (What all of them share passed over here, not a call for each 16
    // bytes of it: names can be 64 KB long.)
    let mut depth = depth;
    loop {
        if run
            .iter()
            .all(|&(_, i)| publics[i as usize].name.len() <= depth)
        {
            run.sort_by(|a, b| {
                let (x, y) = (&publics[a.1 as usize], &publics[b.1 as usize]);
                x.name
                    .cmp(&y.name)
                    .then(x.segment.cmp(&y.segment))
                    .then(x.offset.cmp(&y.offset))
            });
            return;
        }
        for k in run.iter_mut() {
            k.0 = key(k.1, depth);
        }
        run.sort_unstable_by_key(|k| k.0);
        if run.first().map(|k| k.0) != run.last().map(|k| k.0) {
            break;
        }
        depth += 16;
    }
    let mut rest = run;
    while !rest.is_empty() {
        let first = rest[0].0;
        let n = rest.iter().take_while(|k| k.0 == first).count();
        let (same, after) = std::mem::take(&mut rest).split_at_mut(n);
        if n > 1 {
            order_run(same, depth + 16, publics, key);
        }
        rest = after;
    }
}

/// The publics' records (to be put at `base` in the symbol record stream)
/// and their stream (see [`build`]): the publics of an update whose
/// globals stay where they are.
pub fn publics_at(publics: Vec<Public>, base: u32) -> (Vec<u8>, Vec<u8>) {
    let publics = by_name(publics);
    let made: Vec<Vec<u8>> = turbonop_par::map(&publics, 4096, public_record);
    let mut records = Vec::with_capacity(made.iter().map(Vec::len).sum());
    let mut offsets = Vec::with_capacity(publics.len());
    for r in &made {
        offsets.push(base + u32::try_from(records.len()).expect("under 4 GB"));
        records.extend_from_slice(r);
    }
    let names: Vec<&[u8]> = publics.iter().map(|p| &p.name[..]).collect();
    let table = hash_table(&names, &offsets);
    let stream = publics_stream(&publics, &offsets, table);
    (records, stream)
}

/// An update's publics, the last PDB's records reused ([`publics_reused`]).
pub struct PublicsReused {
    /// The records rewritten in place: offset, bytes.
    pub edits: Vec<(u32, Vec<u8>)>,
    /// The records appended (at `base`).
    pub records: Vec<u8>,
    /// The publics stream.
    pub stream: Vec<u8>,
    /// The publics' records' bytes.
    pub bytes: u64,
    /// The old records' bytes no longer any public's.
    pub dead: u64,
}

/// An update's publics (see [`publics_at`]), the last PDB's records reused:
/// `old` is each public record it had (its offset in the symbol record
/// stream, and its bytes). A public whose name one of them has (so its
/// record's length) keeps that record, rewritten in place if its bytes
/// changed (a moved public's offset); the others' records go at `base`.
/// The old records no public keeps are dead.
pub fn publics_reused(publics: Vec<Public>, base: u32, old: &[(u32, &[u8])]) -> PublicsReused {
    let publics = by_name(publics);
    // (The old records by name, then place, on every core: walked beside
    // the publics, sorted by name too. Each public takes its name's first
    // record of its length not taken yet.)
    let mut by_name: Vec<(&[u8], u32, &[u8])> =
        turbonop_par::map(old, 4096, |&(at, r)| (name_of(r), at, r));
    turbonop_par::sort_by(&mut by_name, |a, b| a.0.cmp(b.0).then(a.1.cmp(&b.1)));
    let mut taken = vec![false; by_name.len()];
    let mut edits: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut records: Vec<u8> = Vec::new();
    let mut offsets: Vec<u32> = Vec::with_capacity(publics.len());
    let mut bytes = 0u64;
    let mut k = 0usize;
    // (A record made only for a public that moved or is new: one kept has
    // its name, so its length; its flags, offset and section compared.)
    for p in &publics {
        let len = public_len(p);
        bytes += len as u64;
        let name = &p.name[..];
        while k < by_name.len() && by_name[k].0 < name {
            k += 1;
        }
        let mut reused = None;
        let mut j = k;
        while j < by_name.len() && by_name[j].0 == name {
            if !taken[j] && by_name[j].2.len() == len {
                taken[j] = true;
                reused = Some((by_name[j].1, by_name[j].2));
                break;
            }
            j += 1;
        }
        match reused {
            Some((at, was)) => {
                use public_field::{FLAGS, NAME, OFFSET, SECTION};
                let same = was.get(FLAGS..NAME).is_some_and(|_| {
                    was[FLAGS..OFFSET] == p.flags.to_le_bytes()
                        && was[OFFSET..SECTION] == p.offset.to_le_bytes()
                        && was[SECTION..NAME] == p.segment.to_le_bytes()
                });
                if !same {
                    edits.push((at, public_record(p)));
                }
                offsets.push(at);
            }
            None => {
                offsets.push(base + u32::try_from(records.len()).expect("under 4 GB"));
                put_public(p, &mut records);
            }
        }
    }
    let dead = by_name
        .iter()
        .zip(&taken)
        .filter(|(_, t)| !**t)
        .map(|(o, _)| o.2.len() as u64)
        .sum();
    edits.sort_unstable_by_key(|e| e.0);
    let names: Vec<&[u8]> = publics.iter().map(|p| &p.name[..]).collect();
    let table = hash_table(&names, &offsets);
    let stream = publics_stream(&publics, &offsets, table);
    PublicsReused {
        edits,
        records,
        stream,
        bytes,
        dead,
    }
}

/// What [`publics_changed`] makes.
pub struct PublicsChanged {
    pub reused: PublicsReused,
    /// Each public moved: as it was, and as it is.
    pub moved: Vec<(Public<'static>, Public<'static>)>,
}

/// [`publics_reused`]'s result made from the last PDB's publics stream
/// (`stream`; its symbol record stream `records`) and what changed alone:
/// the publics named in `moved` (each one's name, section and offset; a
/// name no public has is no public's, and left out) at their new places,
/// and the `added` ones (named as no public is). The records kept, those
/// moved rewritten in place, those added after `base`; each added or
/// moved one put in its place in its bucket and the address map, as a
/// stream made afresh orders them. `old_bytes` is the publics' records'
/// bytes before. `None` if the publics are better made afresh: a name two
/// publics have, an added name a public has, or too many changes.
pub fn publics_changed(
    stream: &[u8],
    records: &[u8],
    base: u32,
    moved: &[(&[u8], u16, u32)],
    added: &[Public],
    old_bytes: u64,
) -> Option<PublicsChanged> {
    // (Each change is a search of a bucket and of the address map, and an
    // insertion in the map: past some thousands, a stream made afresh.)
    const MOST: usize = 4096;
    if moved.len() + added.len() > MOST {
        return None;
    }
    let table_len = u32_at(stream, offset_of!(PsiHeader, sym_hash_size))? as usize;
    let map_len = u32_at(stream, offset_of!(PsiHeader, addr_map_size))? as usize;
    let header = stream.get(8..PUBLICS_HEADER)?;
    let mut buckets = read_buckets(stream.get(PUBLICS_HEADER..PUBLICS_HEADER + table_len)?)?;
    let mut map: Vec<u32> = stream
        .get(PUBLICS_HEADER + table_len..PUBLICS_HEADER + table_len + map_len)?
        .as_chunks::<4>()
        .0
        .iter()
        .map(|o| u32::from_le_bytes(*o))
        .collect();
    let record_at = |o: u32| -> Option<&[u8]> {
        let start = o as usize;
        let len = usize::from(u16::from_le_bytes(
            records.get(start..start + 2)?.try_into().ok()?,
        ));
        records.get(start..start + 2 + len)
    };
    // (An S_PUB32: flags, offset, section, name.)
    let public_at = |o: u32| -> Option<Public<'static>> {
        let r = record_at(o)?;
        if r.len() < PUBLIC_FIXED || u16::from_le_bytes([r[2], r[3]]) != S_PUB32 {
            return None;
        }
        let section = public_field::SECTION;
        Some(Public {
            name: name_of(r).to_vec().into(),
            flags: u32_at(r, public_field::FLAGS)?,
            offset: u32_at(r, public_field::OFFSET)?,
            segment: u16::from_le_bytes([r[section], r[section + 1]]),
        })
    };
    // The old publics named `name`: their offsets (searched in their bucket).
    let named = |buckets: &Buckets, name: &[u8]| -> Vec<u32> {
        buckets[hash_v1(name) as usize % BUCKETS]
            .iter()
            .copied()
            .filter(|&o| record_at(o).is_some_and(|r| name_of(r) == name))
            .collect()
    };
    // Those moved: rewritten in place.
    let mut edits: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut now_at: turbonop_hash::Map<u32, Public> = turbonop_hash::Map::default();
    let mut moved_out = Vec::new();
    for &(name, segment, offset) in moved {
        let o = match named(&buckets, name)[..] {
            [] => continue,
            [o] => o,
            _ => return None,
        };
        let was = public_at(o)?;
        if (was.segment, was.offset) == (segment, offset) {
            continue;
        }
        let now = Public {
            segment,
            offset,
            ..was.clone()
        };
        edits.push((o, public_record(&now)));
        now_at.insert(o, now.clone());
        moved_out.push((was, now));
    }
    // Those added: after the last records, each in its bucket.
    let mut tail: Vec<u8> = Vec::new();
    let mut put: Vec<(&[u8], u32)> = Vec::with_capacity(added.len());
    for p in added {
        if !named(&buckets, &p.name).is_empty() {
            return None;
        }
        let o = base + u32::try_from(tail.len()).ok()?;
        put_public(p, &mut tail);
        now_at.insert(o, p.clone());
        put.push((&p.name, o));
    }
    let name_at = |o: u32| -> Option<Vec<u8>> {
        match o.checked_sub(base) {
            Some(t) => {
                let r = tail.get(t as usize..)?;
                let len = usize::from(u16::from_le_bytes(r.get(..2)?.try_into().ok()?));
                Some(name_of(r.get(..2 + len)?).to_vec())
            }
            None => Some(name_of(record_at(o)?).to_vec()),
        }
    };
    update_buckets(&mut buckets, &turbonop_hash::Set::default(), &put, &name_at);
    // The address map: those moved taken out, then each moved or added one
    // put in its place, by (section, offset, name).
    if now_at.is_empty() {
        return Some(PublicsChanged {
            reused: PublicsReused {
                edits,
                records: tail,
                stream: stream.to_vec(),
                bytes: old_bytes,
                dead: 0,
            },
            moved: moved_out,
        });
    }
    let key = |o: u32| -> Option<(u16, u32, Vec<u8>)> {
        match now_at.get(&o) {
            Some(p) => Some((p.segment, p.offset, p.name.to_vec())),
            None => public_at(o).map(|p| (p.segment, p.offset, p.name.into_owned())),
        }
    };
    map.retain(|o| !now_at.contains_key(o));
    let mut placed: Vec<(u16, u32, Vec<u8>, u32)> = now_at
        .iter()
        .map(|(&o, p)| (p.segment, p.offset, p.name.to_vec(), o))
        .collect();
    placed.sort();
    for (segment, offset, name, o) in placed {
        let mine = (segment, offset, name);
        let mut bad = false;
        let at = map.partition_point(|&x| match key(x) {
            Some(k) => k <= mine,
            None => {
                bad = true;
                false
            }
        });
        if bad {
            return None;
        }
        map.insert(at, o);
    }
    let table = hash_stream(&buckets);
    let mut out = Vec::with_capacity(PUBLICS_HEADER + table.len() + 4 * map.len());
    out.extend_from_slice(&u32::try_from(table.len()).ok()?.to_le_bytes());
    out.extend_from_slice(&u32::try_from(map.len() * 4).ok()?.to_le_bytes());
    out.extend_from_slice(header);
    out.extend_from_slice(&table);
    for o in &map {
        out.extend_from_slice(&o.to_le_bytes());
    }
    Some(PublicsChanged {
        reused: PublicsReused {
            edits: {
                edits.sort_unstable_by_key(|e| e.0);
                edits
            },
            bytes: old_bytes + tail.len() as u64,
            records: tail,
            stream: out,
            dead: 0,
        },
        moved: moved_out,
    })
}

/// The public records a publics stream (`stream`, of a PDB whose symbol
/// record stream is `records`) lists: each one's offset and bytes, by its
/// address map.
pub fn publics_of<'a>(stream: &[u8], records: &'a [u8]) -> Option<Vec<(u32, &'a [u8])>> {
    let table = u32_at(stream, offset_of!(PsiHeader, sym_hash_size))? as usize;
    let map = u32_at(stream, offset_of!(PsiHeader, addr_map_size))? as usize;
    let at = PUBLICS_HEADER + table;
    let offsets = stream.get(at..at + map)?;
    let offsets: Vec<u32> = offsets
        .as_chunks::<4>()
        .0
        .iter()
        .map(|o| u32::from_le_bytes(*o))
        .collect();
    turbonop_par::map(&offsets, 4096, |&o| {
        let start = o as usize;
        let len = usize::from(u16::from_le_bytes(
            records.get(start..start + 2)?.try_into().ok()?,
        ));
        Some((o, records.get(start..start + 2 + len)?))
    })
    .into_iter()
    .collect()
}

/// A hash table over `names` (the records' names), whose records start at
/// `offsets` in the symbol record stream.
pub fn hash_table(names: &[&[u8]], offsets: &[u32]) -> Vec<u8> {
    // (Each name's bucket, and whether it's ASCII: told while its bytes are
    // at hand, as reading them all again for it takes long.)
    let buckets: Vec<(u32, bool)> = turbonop_par::map(names, 4096, |n| {
        (hash_v1(n) % crate::n32(BUCKETS), n.is_ascii())
    });
    let mut all_ascii = vec![true; BUCKETS];
    let mut starts = vec![0u32; BUCKETS + 1];
    for &(b, ascii) in &buckets {
        starts[b as usize + 1] += 1;
        all_ascii[b as usize] &= ascii;
    }
    for i in 0..BUCKETS {
        starts[i + 1] += starts[i];
    }
    let mut cursor = starts.clone();
    let mut slots = vec![0u32; names.len()];
    for (i, &(b, _)) in buckets.iter().enumerate() {
        slots[cursor[b as usize] as usize] = u32::try_from(i).expect("fewer than 4 billion");
        cursor[b as usize] += 1;
    }
    // Each bucket sorted (and two of one name by their offsets).
    let mut ranges: Vec<(&mut [u32], bool)> = Vec::with_capacity(BUCKETS);
    let mut rest: &mut [u32] = &mut slots;
    for b in 0..BUCKETS {
        let (mine, tail) = rest.split_at_mut((starts[b + 1] - starts[b]) as usize);
        ranges.push((mine, all_ascii[b]));
        rest = tail;
    }
    turbonop_par::for_each_chunk_mut(&mut ranges, 64, |part| {
        for (r, all_ascii) in part.iter_mut() {
            let by_offset = |x: u32, y: u32| offsets[x as usize].cmp(&offsets[y as usize]);
            if *all_ascii {
                r.sort_by(|&x, &y| {
                    ascii_cmp(names[x as usize], names[y as usize]).then_with(|| by_offset(x, y))
                });
            } else {
                insertion_sort(r, &|x, y| {
                    gsi_cmp(names[x as usize], names[y as usize]).then_with(|| by_offset(x, y))
                });
            }
        }
    });
    drop(ranges);
    let buckets: Buckets = (0..BUCKETS)
        .map(|b| {
            slots[starts[b] as usize..starts[b + 1] as usize]
                .iter()
                .map(|&s| offsets[s as usize])
                .collect()
        })
        .collect();
    hash_stream(&buckets)
}

/// Records added to a bucket: each one's name and offset.
type Additions<'a> = Vec<(&'a [u8], u32)>;

/// A hash table's buckets: each one's records' offsets (in the symbol
/// record stream), in the table's order.
pub type Buckets = Vec<Vec<u32>>;

/// The hash stream of `buckets` (4096 of them).
pub fn hash_stream(buckets: &Buckets) -> Vec<u8> {
    let n: usize = buckets.iter().map(Vec::len).sum();
    // (Room for the bitmap and the buckets' starts: those of some hundred
    // buckets.)
    let mut out = Vec::with_capacity(size_of::<GsiHeader>() + n * size_of::<HashRecord>() + 600);
    // (A bit for each bucket, and one more, in words.)
    let words = (BUCKETS + 1).div_ceil(32);
    let present: Vec<usize> = (0..BUCKETS)
        .filter(|&b| buckets.get(b).is_some_and(|v| !v.is_empty()))
        .collect();
    out.extend_from_slice(as_bytes(&GsiHeader {
        signature: GSI_SIGNATURE.into(),
        version: GSI_V70.into(),
        records_size: crate::n32(n * size_of::<HashRecord>()).into(),
        buckets_size: crate::n32(words * 4 + present.len() * 4).into(),
    }));
    let mut starts = Vec::with_capacity(BUCKETS);
    let mut at = 0u32;
    for b in buckets.iter().take(BUCKETS) {
        starts.push(at);
        for &offset in b {
            // The record's offset plus one, and a reference count of one.
            out.extend_from_slice(as_bytes(&HashRecord {
                offset: (offset + 1).cast_signed().into(),
                cref: 1.into(),
            }));
        }
        at += crate::n32(b.len());
    }
    let mut bitmap = vec![0u32; words];
    for &b in &present {
        bitmap[b / 32] |= 1 << (b % 32);
    }
    for w in bitmap {
        out.extend_from_slice(&w.to_le_bytes());
    }
    for &b in &present {
        out.extend_from_slice(&(starts[b] * COUNTED_RECORD).to_le_bytes());
    }
    out
}

/// The buckets of the hash stream `stream` (an old PDB's globals' or
/// publics' table); `None` if it isn't one, or a record of it names no
/// offset (its offset plus one isn't positive).
pub fn read_buckets(stream: &[u8]) -> Option<Buckets> {
    let hash = turbonop_pdb::gsi::SymbolHash::parse(stream).ok()?;
    let records = hash.records();
    let starts = hash.starts();
    (0..BUCKETS)
        .map(|b| {
            let (s, e) = (
                starts[b] as usize,
                (starts[b + 1] as usize).min(records.len()),
            );
            records
                .get(s..e)
                .unwrap_or(&[])
                .iter()
                .map(|r| {
                    let offset = r.offset.get().checked_sub(1)?;
                    u32::try_from(offset).ok()
                })
                .collect()
        })
        .collect()
}

/// `buckets` with the records at the offsets `removed` dropped and the
/// records `added` (each one's name and offset) put in their buckets, in
/// the order a table built afresh would have them: by name, as
/// [`gsi_cmp`] compares them, then by offset. `name_at` gives a record's
/// name, by its offset, for those already there (a bucket's are searched,
/// not all read).
pub fn update_buckets(
    buckets: &mut Buckets,
    removed: &turbonop_hash::Set<u32>,
    added: &[(&[u8], u32)],
    name_at: &(dyn Fn(u32) -> Option<Vec<u8>> + Sync),
) {
    buckets.resize(BUCKETS, Vec::new());
    if !removed.is_empty() {
        turbonop_par::for_each_chunk_mut(buckets, 64, |part| {
            for b in part.iter_mut() {
                b.retain(|o| !removed.contains(o));
            }
        });
    }
    // (Each bucket's additions, in order, then put in their places.)
    let mut by_bucket: Vec<Vec<(&[u8], u32)>> = vec![Vec::new(); BUCKETS];
    for &(name, offset) in added {
        by_bucket[hash_v1(name) as usize % BUCKETS].push((name, offset));
    }
    let mut work: Vec<(&mut Vec<u32>, Additions<'_>)> = buckets
        .iter_mut()
        .zip(by_bucket)
        .filter(|(_, add)| !add.is_empty())
        .collect();
    turbonop_par::for_each_chunk_mut(&mut work, 1, |part| {
        for (bucket, add) in part.iter_mut() {
            let key =
                |name: &[u8], offset: u32, n: &[u8], o: u32| gsi_cmp(n, name).then(o.cmp(&offset));
            for &(name, offset) in add.iter() {
                let at = bucket.partition_point(|&o| {
                    let n = name_at(o).unwrap_or_default();
                    key(name, offset, &n, o) == std::cmp::Ordering::Less
                });
                bucket.insert(at, offset);
            }
        }
    });
}

/// Whether `record` is of a kind kept once however many modules have it:
/// typedefs, constants, global data and thread data.
pub fn deduplicated(record: &[u8]) -> bool {
    record.len() >= 4
        && matches!(
            u16::from_le_bytes([record[2], record[3]]),
            S_UDT | S_CONSTANT | S_GDATA32 | S_GTHREAD32
        )
}

/// A global record's name (its hash table's key): `record` whole (length
/// and kind first).
pub fn name_of(record: &[u8]) -> &[u8] {
    if record.len() < 4 {
        return b"";
    }
    let kind = u16::from_le_bytes([record[2], record[3]]);
    let r = SymbolRecord {
        offset: 0,
        kind,
        data: &record[4..],
    };
    r.name().unwrap_or_default()
}

/// The symbol record stream, the globals stream, and the publics stream.
#[derive(Default)]
pub struct Built {
    /// The records: the publics'...
    pub records: Vec<u8>,
    /// ... then the globals' (in place: not copied together).
    /// (Each one's buffer of the globals given, where it starts in it, and
    /// its length.)
    pub global_records: Vec<(u32, u32, u32)>,
    /// The globals' hash table.
    pub globals: Vec<u8>,
    /// The publics' header, hash table, and address map.
    pub publics: Vec<u8>,
    /// Each global record's offset in the symbol record stream, in the
    /// order of the buffers given and their records (a copy's: its first's).
    pub offsets: Vec<u32>,
}

/// The whole records in `buffer`, one after another (each its length
/// first, 4-byte aligned): a buffer of globals, say. A record whose
/// length runs past the end ends it.
pub fn records(buffer: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = buffer;
    std::iter::from_fn(move || {
        let len = usize::from(u16::from_le_bytes([*rest.first()?, *rest.get(1)?])) + 2;
        let (rec, tail) = rest.split_at_checked(len)?;
        rest = tail;
        Some(rec)
    })
}

/// The publics' part of the GSI, made apart from the globals' (it needs
/// only the publics: made while the rest of a PDB is): their records,
/// first in the symbol record stream, and the publics stream.
pub struct PublicsMade {
    records: Vec<u8>,
    stream: Vec<u8>,
}

/// The publics' part of the GSI for `publics`.
pub fn publics_made(publics: Vec<Public>) -> PublicsMade {
    let mut lap = crate::laps("    gsi");
    // Publics by name (each name's records in a stable order).
    let publics = by_name(publics);
    lap("publics sorted");
    // (Their places first, then their records made into stretches of one
    // buffer at once: not a buffer each, gathered one after another.)
    let mut public_offsets = Vec::with_capacity(publics.len());
    let mut total = 0usize;
    for p in &publics {
        public_offsets.push(u32::try_from(total).expect("under 4 GB"));
        total += public_len(p);
    }
    // (Each part of them written in its own place in the one buffer, at
    // once: not made apart and gathered, a copy of them all.)
    const PART: usize = 1 << 14;
    let mut records = vec![0u8; total];
    {
        let mut work: Vec<(&[Public], &mut [u8])> = Vec::new();
        let mut rest: &mut [u8] = &mut records;
        for list in publics.chunks(PART) {
            let (part, after) = rest.split_at_mut(list.iter().map(public_len).sum());
            work.push((list, part));
            rest = after;
        }
        turbonop_par::for_each_chunk_mut(&mut work, 1, |chunk| {
            for (list, part) in chunk {
                let mut at: &mut [u8] = part;
                for p in *list {
                    at = put_public_into(p, at);
                }
            }
        });
    }
    lap("publics' records made");
    let public_names: Vec<&[u8]> = publics.iter().map(|p| &p.name[..]).collect();
    let public_table = hash_table(&public_names, &public_offsets);
    lap("publics' hash table");
    let stream = publics_stream(&publics, &public_offsets, public_table);
    lap("address map");
    PublicsMade { records, stream }
}

/// Builds the streams for `publics` and `globals` (buffers of whole
/// records, [`records`]; duplicate `S_UDT` and `S_CONSTANT` records are
/// dropped here, the first kept).
pub fn build(publics: Vec<Public>, globals: &[Vec<u8>]) -> Built {
    build_with(publics_made(publics), globals)
}

/// [`build`], the publics' part made already.
pub fn build_with(publics: PublicsMade, globals: &[Vec<u8>]) -> Built {
    let mut lap = crate::laps("    gsi");
    let PublicsMade {
        records: public_records,
        stream: publics_stream,
    } = publics;
    // The globals, in order (found in each buffer at once).
    let buffers: Vec<usize> = (0..globals.len()).collect();
    // (A list for each stretch of buffers, not each buffer.)
    let located: Vec<(u32, u32, u32)> = turbonop_par::map_chunks(&buffers, 64, |stretch| {
        let mut out = Vec::new();
        for &b in stretch {
            let mut at = 0usize;
            out.extend(records(&globals[b]).map(|r| {
                let x = (crate::n32(b), crate::n32(at), crate::n32(r.len()));
                at += r.len();
                x
            }));
        }
        out
    });
    let buffers = globals;
    let globals: Vec<&[u8]> = located
        .iter()
        .map(|&(b, s, n)| &buffers[b as usize][s as usize..(s + n) as usize])
        .collect();
    lap("globals found");
    // Typedefs, constants, and global data (a selectany datum has a record
    // in every object) once each, the first kept: found in DEDUP_SHARDS
    // parts by the records' hashes, at once (a record and its copies fall
    // in one part).
    use std::hash::BuildHasher;
    let state = turbonop_hash::State::default();
    // (Each one's hash kept: its part's table finds its copies by it, not
    // hashing the record again.)
    let hashes: Vec<Option<u64>> = turbonop_par::map(&globals, 4096, |g| {
        deduplicated(g).then(|| state.hash_one(*g))
    });
    // (Each part's records, in order: gathered by stretches at once, each
    // stretch's by part, then each part's stretches in order.)
    const STRETCH: usize = 1 << 16;
    let stretches: Vec<Vec<Vec<u32>>> =
        turbonop_par::map_range(globals.len().div_ceil(STRETCH), 1, |c| {
            let mut parts = vec![Vec::new(); DEDUP_SHARDS];
            let end = ((c + 1) * STRETCH).min(globals.len());
            for (i, h) in hashes.iter().enumerate().take(end).skip(c * STRETCH) {
                if let Some(h) = h {
                    // (By its high bits: a table's buckets are by its low.)
                    let k = usize::try_from((h >> 32) % DEDUP_SHARDS as u64).unwrap_or(0);
                    parts[k].push(crate::n32(i));
                }
            }
            parts
        });
    // (Each copy, and the first of its record.)
    let copies: Vec<Vec<(usize, usize)>> = turbonop_par::map_range(DEDUP_SHARDS, 1, |k| {
        // (Its records by the hashes found above; room for them all.)
        let hash = |i: u32| hashes[i as usize].unwrap_or(0);
        let n: usize = stretches.iter().map(|parts| parts[k].len()).sum();
        let mut seen: hashbrown::HashTable<u32> = hashbrown::HashTable::with_capacity(n);
        let mut copies = Vec::new();
        for &i in stretches.iter().flat_map(|parts| &parts[k]) {
            let record = globals[i as usize];
            match seen.entry(hash(i), |&j| globals[j as usize] == record, |&j| hash(j)) {
                hashbrown::hash_table::Entry::Occupied(first) => {
                    copies.push((i as usize, *first.get() as usize));
                }
                hashbrown::hash_table::Entry::Vacant(v) => {
                    v.insert(i);
                }
            }
        }
        copies
    });
    let copies: Vec<(usize, usize)> = copies.concat();
    let mut keep = vec![true; globals.len()];
    for &(i, _) in &copies {
        keep[i] = false;
    }
    let kept: Vec<&[u8]> = globals
        .iter()
        .zip(&keep)
        .filter(|(_, k)| **k)
        .map(|(g, _)| *g)
        .collect();
    lap("globals' copies");
    let mut global_offsets = Vec::with_capacity(kept.len());
    // (Every record's offset: a copy's, its first's.)
    let mut offsets = vec![0u32; globals.len()];
    let mut at = public_records.len();
    for (i, g) in globals.iter().enumerate() {
        if keep[i] {
            let o = u32::try_from(at).expect("under 4 GB");
            global_offsets.push(o);
            offsets[i] = o;
            at += g.len();
        }
    }
    for &(i, first) in &copies {
        offsets[i] = offsets[first];
    }
    let global_names: Vec<&[u8]> = turbonop_par::map(&kept, 4096, |r| name_of(r));
    let globals_table = hash_table(&global_names, &global_offsets);
    lap("globals' hash table");
    Built {
        records: public_records,
        global_records: located
            .into_iter()
            .zip(&keep)
            .filter_map(|(r, &k)| k.then_some(r))
            .collect(),
        globals: globals_table,
        publics: publics_stream,
        offsets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bucket with names that aren't ASCII, whose order goes in circles
    /// (see [`insertion_sort`]), is made, the same each time.
    #[test]
    fn names_that_compare_in_circles_are_sorted() {
        let circle: [&[u8]; 3] = [b"a12", b"B12", b"Z\xC3\xA9"];
        for k in 0..3 {
            assert!(gsi_cmp(circle[k], circle[(k + 1) % 3]).is_lt());
        }
        let order = |x: u32, y: u32| {
            gsi_cmp(circle[x as usize % 3], circle[y as usize % 3]).then(x.cmp(&y))
        };
        let mut bucket: Vec<u32> = (0..300).rev().collect();
        insertion_sort(&mut bucket, &order);
        let mut all = bucket.clone();
        all.sort_unstable();
        assert_eq!(all, (0..300).collect::<Vec<u32>>());
        assert!(bucket.windows(2).all(|w| order(w[0], w[1]).is_lt()));
    }

    /// [`by_name`]'s order is the names' (then section, offset): names the
    /// same for 16 bytes and more, one ending where another goes on (with
    /// a zero byte, too), one name twice; more than a core's share.
    #[test]
    fn publics_by_name_are_in_the_names_order() {
        let mut names: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"a".to_vec(),
            b"a\0".to_vec(),
            b"a\0b".to_vec(),
            b"?f@@YAXXZ".to_vec(),
            b"??$g@H@@YAXH@Z_long_enough_to_pass".to_vec(),
            b"??$g@H@@YAXH@Z_long_enough_to_pas".to_vec(),
            b"??$g@H@@YAXH@Z_long_enough_to_pasz".to_vec(),
            b"0123456789abcdef".to_vec(),
            b"0123456789abcdef0".to_vec(),
            b"0123456789abcdee\xff".to_vec(),
        ];
        // (As long as a name can be, the same to their last byte.)
        for last in *b"zyx" {
            names.push([vec![b'n'; 65_000], vec![last]].concat());
        }
        for i in 0..50_000u32 {
            names.push(format!("??$name_{:07}@@", (i * 7919) % 50_000).into_bytes());
        }
        let mut publics: Vec<Public> = Vec::new();
        for (i, n) in names.iter().enumerate() {
            for segment in [2u16, 1] {
                publics.push(Public {
                    name: n.as_slice().into(),
                    flags: 0,
                    segment,
                    offset: u32::try_from(i % 3).unwrap(),
                });
            }
        }
        let mut expected: Vec<(Vec<u8>, u16, u32)> = publics
            .iter()
            .map(|p| (p.name.to_vec(), p.segment, p.offset))
            .collect();
        expected.sort();
        let got: Vec<(Vec<u8>, u16, u32)> = by_name(publics)
            .into_iter()
            .map(|p| (p.name.into_owned(), p.segment, p.offset))
            .collect();
        assert!(got == expected);
    }
}
