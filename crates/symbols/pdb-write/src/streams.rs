//! The small streams and tables: the `/names` string table (and the DBI's
//! EC names, which have its form), the PDB info stream with its named
//! stream map, and the TPI/IPI streams with their hash streams.
//!
//! Hash table sizes follow the reference implementation's (as LLVM's
//! writer does), so that a reader probing by hash finds every entry.

use turbonop_codeview::types::{TypeIndex, leaf, prop};
use turbonop_core::{U32Le, as_bytes, pod, read_at};
use turbonop_pdb::hash::{hash_record, hash_v1};
use turbonop_pdb::info::{InfoHeader, VERSION_VC70, feature};
use turbonop_pdb::msf::SN_NIL;
use turbonop_pdb::names;
use turbonop_pdb::tpi::{EmbeddedBuf, TpiHeader, TypeIndexOffset, VERSION_V80};

/// A string table (`/names`): strings by offset, the first (offset 0)
/// empty.
#[derive(Debug, Clone)]
pub struct StringTable {
    buffer: Vec<u8>,
    /// Each string's (offset, length) in `buffer`, by its bytes there (none
    /// copied apart).
    offsets: hashbrown::HashTable<(u32, u32)>,
    state: turbonop_hash::State,
    order: Vec<u32>,
}

impl Default for StringTable {
    fn default() -> Self {
        StringTable {
            buffer: vec![0],
            offsets: hashbrown::HashTable::new(),
            state: turbonop_hash::State::default(),
            order: Vec::new(),
        }
    }
}

impl StringTable {
    /// `s`'s offset (added if new).
    pub fn insert(&mut self, s: &[u8]) -> u32 {
        if s.is_empty() {
            return 0;
        }
        use std::hash::BuildHasher;
        let hash = |state: &turbonop_hash::State, s: &[u8]| state.hash_one(s);
        let buffer = &self.buffer;
        let at = |&(o, n): &(u32, u32)| &buffer[o as usize..(o + n) as usize];
        if let Some(&(o, _)) = self.offsets.find(hash(&self.state, s), |e| at(e) == s) {
            return o;
        }
        let o = u32::try_from(self.buffer.len()).expect("a string table under 4 GB");
        let n = u32::try_from(s.len()).expect("a string table under 4 GB");
        self.buffer.extend_from_slice(s);
        self.buffer.push(0);
        let (buffer, state) = (&self.buffer, &self.state);
        self.offsets
            .insert_unique(hash(state, s), (o, n), |&(o, n)| {
                hash(state, &buffer[o as usize..(o + n) as usize])
            });
        self.order.push(o);
        o
    }

    fn bucket_count(n: u32) -> u32 {
        // The reference implementation grows by 3/2 + 1 when 3/4 full
        // (LLVM's table of the sizes it reaches).
        let mut strings = 0u32;
        let mut buckets = 1u32;
        for _ in 0..n {
            strings += 1;
            if buckets * 3 / 4 < strings {
                buckets = buckets * 3 / 2 + 1;
            }
        }
        buckets
    }

    /// The table's bytes: header, strings, hash buckets, count.
    pub fn serialize(&self) -> Vec<u8> {
        let n = u32::try_from(self.order.len()).expect("fewer than 4 billion strings");
        let buckets = Self::bucket_count(n);
        let mut table = vec![0u32; buckets as usize];
        for &o in &self.order {
            let end = self.buffer[o as usize..]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(0);
            let s = &self.buffer[o as usize..o as usize + end];
            let h = hash_v1(s);
            for i in 0..buckets {
                let slot = ((h.wrapping_add(i)) % buckets) as usize;
                if table[slot] == 0 {
                    table[slot] = o;
                    break;
                }
            }
        }
        let mut out = Vec::with_capacity(12 + self.buffer.len() + 4 * table.len() + 8);
        out.extend_from_slice(&names::MAGIC.to_le_bytes());
        out.extend_from_slice(&names::VERSION_1.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(self.buffer.len())
                .expect("small")
                .to_le_bytes(),
        );
        out.extend_from_slice(&self.buffer);
        out.extend_from_slice(&buckets.to_le_bytes());
        for b in table {
            out.extend_from_slice(&b.to_le_bytes());
        }
        out.extend_from_slice(&n.to_le_bytes());
        out
    }
}

/// The PDB info stream: version, signature, age, GUID, the named stream
/// map, and the feature codes (VC140).
pub fn info_stream(signature: u32, age: u32, guid: &[u8; 16], named: &[(&str, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(as_bytes(&InfoHeader {
        version: VERSION_VC70.into(),
        signature: signature.into(),
        age: age.into(),
        guid: *guid,
    }));
    // The names, then a hash table of (name offset, stream) by the
    // names' 16-bit hashes, probing linearly; it grows as LLVM's (to
    // twice its maximum load, when that is reached).
    let mut names = Vec::new();
    let mut entries = Vec::new();
    for (n, s) in named {
        entries.push((u32::try_from(names.len()).expect("small"), *s, *n));
        names.extend_from_slice(n.as_bytes());
        names.push(0);
    }
    let max_load = |c: u32| c * 2 / 3 + 1;
    let mut capacity = NAMED_STREAMS_CAPACITY;
    let mut size = 0u32;
    for _ in &entries {
        size += 1;
        if size >= max_load(capacity) {
            capacity = max_load(capacity) * 2;
        }
    }
    let mut buckets: Vec<Option<(u32, u32)>> = vec![None; capacity as usize];
    for &(off, stream, name) in &entries {
        let h = hash_v1(name.as_bytes()) & HASH_16_BITS;
        let mut i = h % capacity;
        while buckets[i as usize].is_some() {
            i = (i + 1) % capacity;
        }
        buckets[i as usize] = Some((off, stream));
    }
    out.extend_from_slice(&u32::try_from(names.len()).expect("small").to_le_bytes());
    out.extend_from_slice(&names);
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&capacity.to_le_bytes());
    // The present bits, then the (empty) deleted bits.
    let last = buckets
        .iter()
        .rposition(Option::is_some)
        .map_or(0, |i| i + 1);
    let words = last.div_ceil(32);
    out.extend_from_slice(&u32::try_from(words).expect("small").to_le_bytes());
    for w in 0..words {
        let mut v = 0u32;
        for b in 0..32 {
            if buckets.get(w * 32 + b).is_some_and(Option::is_some) {
                v |= 1 << b;
            }
        }
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    for (off, stream) in buckets.iter().flatten() {
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&stream.to_le_bytes());
    }
    // (The names' table's next index, `niMac`: none.)
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&feature::VC140.to_le_bytes());
    out
}

/// The named stream map's first capacity, as the reference
/// implementation's.
const NAMED_STREAMS_CAPACITY: u32 = 8;

/// The reference implementation's hash maps key a name by its hash's low
/// 16 bits (the named stream map), and an injected source by its virtual
/// name's offset's.
const HASH_16_BITS: u32 = 0xFFFF;

/// An injected source file of the PDB (`/NATVIS`'s): its names (offsets in
/// `/names`) and its contents' size and CRC, as `/src/headerblock` lists
/// it (`SrcHeaderOut`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SourceFile {
    /// Its name, as given.
    pub file: u32,
    /// Its object's (empty for `/NATVIS`'s).
    pub object: u32,
    /// Its virtual name: the name in lower case, its stream's name after
    /// `/src/files/` (and its key: one entry per virtual name).
    pub virtual_name: u32,
    /// The PDB's CRC-32 of its contents (`SigForPbCb`, from 0).
    pub sig: u32,
    /// Its size.
    pub size: u32,
}

pod! {
    /// `/src/headerblock`'s header (`SrcHeaderBlock`).
    struct SourceHeader {
        version: U32Le,
        /// The stream's length.
        size: U32Le,
        filetime: [u8; 8],
        age: U32Le,
        padding: [u8; 44],
    }

    /// An injected source file, as the map in `/src/headerblock` has it
    /// (`SrcHeaderOut`).
    struct SourceRecord {
        /// This record's length.
        size: U32Le,
        version: U32Le,
        crc: U32Le,
        file_size: U32Le,
        file: U32Le,
        object: U32Le,
        virtual_name: U32Le,
        /// How it is compressed (never), its flags, and what is reserved.
        rest: [u8; 12],
    }
}

/// `/src/headerblock`, as link.exe 14.52 writes it: a `SrcHeaderBlock`
/// (version 19980827, its size, `filetime`, the PDB's age, 44 bytes of
/// zeros), then a map of each file's 40-byte `SrcHeaderOut` by its virtual
/// name: the reference implementation's `Map<NI, SHO>` (its size, its
/// capacity, the present and deleted bits, then each present bucket's key
/// and value). The map starts with one bucket and, once its count reaches
/// two thirds of them and one, grows to twice that, as the reference
/// implementation's does; a key's bucket is its low 16 bits modulo the
/// capacity, probing on. A later file of a virtual name replaces the
/// earlier's.
pub fn source_header_block(age: u32, filetime: u64, files: &[SourceFile]) -> Vec<u8> {
    let load_max = |capacity: usize| capacity * 2 / 3 + 1;
    let mut buckets: Vec<Option<SourceFile>> = vec![None; 1];
    let mut count = 0usize;
    let place = |buckets: &mut Vec<Option<SourceFile>>, f: SourceFile| -> bool {
        let n = buckets.len();
        let mut i = (f.virtual_name & HASH_16_BITS) as usize % n;
        loop {
            match &mut buckets[i] {
                Some(e) if e.virtual_name == f.virtual_name => {
                    *e = f;
                    return false;
                }
                Some(_) => i = (i + 1) % n,
                slot @ None => {
                    *slot = Some(f);
                    return true;
                }
            }
        }
    };
    for &f in files {
        if !place(&mut buckets, f) {
            continue;
        }
        count += 1;
        if count >= load_max(buckets.len()) {
            // (Rehashed in bucket order.)
            let size = 2 * load_max(buckets.len());
            let old = std::mem::replace(&mut buckets, vec![None; size]);
            for e in old.into_iter().flatten() {
                place(&mut buckets, e);
            }
        }
    }
    let mut map = Vec::new();
    map.extend_from_slice(&u32::try_from(count).expect("small").to_le_bytes());
    map.extend_from_slice(&u32::try_from(buckets.len()).expect("small").to_le_bytes());
    let words = buckets.len().div_ceil(32);
    map.extend_from_slice(&u32::try_from(words).expect("small").to_le_bytes());
    for w in 0..words {
        let mut v = 0u32;
        for b in 0..32 {
            if buckets.get(w * 32 + b).is_some_and(Option::is_some) {
                v |= 1 << b;
            }
        }
        map.extend_from_slice(&v.to_le_bytes());
    }
    map.extend_from_slice(&0u32.to_le_bytes()); // no deleted bits
    for f in buckets.iter().flatten() {
        map.extend_from_slice(&f.virtual_name.to_le_bytes());
        map.extend_from_slice(as_bytes(&SourceRecord {
            size: crate::n32(size_of::<SourceRecord>()).into(),
            version: SOURCE_VERSION.into(),
            crc: f.sig.into(),
            file_size: f.size.into(),
            file: f.file.into(),
            object: f.object.into(),
            virtual_name: f.virtual_name.into(),
            rest: [0; 12],
        }));
    }
    let size = size_of::<SourceHeader>() + map.len();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(as_bytes(&SourceHeader {
        version: SOURCE_VERSION.into(),
        size: crate::n32(size).into(),
        filetime: filetime.to_le_bytes(),
        age: age.into(),
        padding: [0; 44],
    }));
    out.extend(map);
    out
}

/// Where `/src/headerblock` has the PDB's age.
pub(crate) const SOURCE_HEADER_AGE: usize = std::mem::offset_of!(SourceHeader, age);

/// The injected sources' version (`srcverOne`).
const SOURCE_VERSION: u32 = 19_980_827;

/// The type records' hash buckets (`NumHashBuckets`).
pub const TPI_BUCKETS: u32 = 0x3FFFF;

fn is_anonymous(name: &[u8]) -> bool {
    name == b"<unnamed-tag>"
        || name == b"__unnamed"
        || name.ends_with(b"::<unnamed-tag>")
        || name.ends_with(b"::__unnamed")
}

/// A class's, structure's, union's, or enum's properties, name, and unique
/// name (`record` whole); `None` for other records.
pub fn tag(record: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let (props, name, rest) = tag_parts(record)?;
    let unique = memchr::memchr(0, rest).map_or(&[][..], |e| &rest[..e]);
    Some((props, name, unique))
}

/// A class's, structure's, union's, or enum's name (`record` whole), as
/// [`tag`] gives it, without looking for its unique name.
pub fn tag_name(record: &[u8]) -> Option<&[u8]> {
    tag_parts(record).map(|(_, name, _)| name)
}

/// Whether `record` (whole) is a class, structure, union, or enum whose
/// name, as [`tag_name`] would give it, is the one `name` starts with (up
/// to its first NUL, or all of it if it has none). Compared without first
/// looking for either name's end.
pub fn tag_named(record: &[u8], name: &[u8]) -> bool {
    tag_props_and_rest(record).is_some_and(|(_, rest)| same_name(name, rest))
}

/// Whether the name `a` starts with (up to its first NUL, or all of it)
/// is the one `b` starts with (up to its first NUL; none if `b` has no
/// NUL): eight bytes at a time.
fn same_name(a: &[u8], b: &[u8]) -> bool {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGHS: u64 = 0x8080_8080_8080_8080;
    let (mut a, mut b) = (a, b);
    while let (Some((x, a_rest)), Some((y, b_rest))) =
        (a.split_first_chunk::<8>(), b.split_first_chunk::<8>())
    {
        let (x, y) = (u64::from_le_bytes(*x), u64::from_le_bytes(*y));
        // The lowest set bit is exactly the first NUL's (higher ones may
        // be false).
        let zeros = x.wrapping_sub(ONES) & !x & HIGHS;
        if x != y {
            // Equal only if both ended (at the same NUL) before they
            // differ.
            return zeros != 0 && zeros.trailing_zeros() < (x ^ y).trailing_zeros();
        }
        if zeros != 0 {
            return true;
        }
        (a, b) = (a_rest, b_rest);
    }
    let mut i = 0;
    loop {
        let x = a.get(i).copied().unwrap_or(0);
        let Some(&y) = b.get(i) else {
            return false;
        };
        if x != y {
            return false;
        }
        if x == 0 {
            return true;
        }
        i += 1;
    }
}

/// A type or symbol record's length and kind, before its body.
const RECORD_HEADER: usize = 4;

/// The bytes of a class's (structure's, interface's) body before its size:
/// member count, properties, field list, derivation list, vtable shape.
const CLASS_FIXED: usize = 2 + 2 + 4 + 4 + 4;

/// The bytes of a union's body before its size: member count, properties,
/// field list.
const UNION_FIXED: usize = 2 + 2 + 4;

/// The bytes of an enum's body before its name: member count, properties,
/// underlying type, field list.
const ENUM_FIXED: usize = 2 + 2 + 4 + 4;

/// A tag record's properties and its bytes from its name on (its name,
/// NUL-terminated, then its unique name, if it has one).
pub fn tag_props_and_rest(record: &[u8]) -> Option<(u16, &[u8])> {
    let kind = u16::from_le_bytes([*record.get(2)?, *record.get(3)?]);
    let body = &record[RECORD_HEADER..];
    let fixed = match kind {
        leaf::LF_CLASS | leaf::LF_STRUCTURE | leaf::LF_INTERFACE => CLASS_FIXED,
        leaf::LF_UNION => UNION_FIXED,
        leaf::LF_ENUM => ENUM_FIXED,
        _ => return None,
    };
    // (After the member count.)
    let props = u16::from_le_bytes([*body.get(2)?, *body.get(3)?]);
    let mut r = turbonop_core::Reader::new(body.get(fixed..)?);
    if kind != leaf::LF_ENUM {
        turbonop_codeview::types::read_numeric(&mut r).ok()?;
    }
    Some((props, r.remaining()))
}

/// A tag record's properties, name, and what follows the name.
fn tag_parts(record: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let (props, rest) = tag_props_and_rest(record)?;
    let end = memchr::memchr(0, rest)?;
    Some((props, &rest[..end], &rest[end + 1..]))
}

/// A type record's hash, as the TPI hash stream keys it: a UDT by its
/// name (or unique name), a source-line record by its UDT's index, every
/// other record by the CRC of its bytes. `record` is the whole record
/// (length and kind first).
pub fn type_hash(record: &[u8]) -> u32 {
    if record.len() < RECORD_HEADER {
        return hash_record(record);
    }
    let kind = u16::from_le_bytes([record[2], record[3]]);
    let body = &record[RECORD_HEADER..];
    if matches!(kind, leaf::LF_UDT_SRC_LINE | leaf::LF_UDT_MOD_SRC_LINE) {
        // (Its UDT's index, first in it.)
        return hash_v1(body.get(..size_of::<u32>()).unwrap_or(body));
    }
    if let Some((props, name, unique)) = tag(record) {
        let forward = props & prop::FWDREF != 0;
        let scoped = props & prop::SCOPED != 0;
        let has_unique = props & prop::HAS_UNIQUE_NAME != 0;
        let anon = has_unique && is_anonymous(name);
        if !forward && !scoped && !anon {
            return hash_v1(name);
        }
        if !forward && has_unique && !anon {
            return hash_v1(unique);
        }
    }
    hash_record(record)
}

/// How many bytes of records the hash stream has an index offset for.
const INDEX_EVERY: usize = 8192;

/// A hash value's length in a hash stream.
const HASH_VALUE: u32 = 4;

/// Where a hash stream's parts are: `values` bytes of hash values, `index`
/// of index offsets after them, and no hash adjustments (said to be between
/// the two).
fn buffers(values: u32, index: u32) -> [EmbeddedBuf; 3] {
    let buffer = |offset: u32, length: u32| EmbeddedBuf {
        offset: offset.into(),
        length: length.into(),
    };
    [buffer(0, values), buffer(values, index), buffer(values, 0)]
}

/// A TPI or IPI stream's header and hash stream as the last PDB's
/// (`old_head`: its stream's header; `old_index`: its hash stream's
/// index offsets) with `records` appended (their offsets in them, and
/// their hashes): the new header; the new hash stream's bytes after the
/// old values (the new values, then the index offsets: the old, and one
/// each 8 KB on, as if the records had been written with the old); and how
/// many of the old hash stream's first bytes (its values) are kept, not
/// read. `None` if the old streams aren't ones this writes (values first,
/// the index after them, no adjusters).
pub fn tpi_streams_appended(
    old_head: &[u8],
    old_index: &[u8],
    records: &[u8],
    offsets: &[u32],
    hashes: &[u32],
) -> Option<(Vec<u8>, Vec<u8>, usize)> {
    let mut head: TpiHeader = *read_at(old_head, 0).ok()?;
    let values_len = head.hash_value_buffer.length.get();
    if head.version.get() != VERSION_V80
        || head.header_size.get() as usize != size_of::<TpiHeader>()
        || head.hash_key_size.get() != HASH_VALUE
        || head.num_hash_buckets.get() != TPI_BUCKETS
        || head.hash_value_buffer.offset.get() != 0
        || head.index_offset_buffer.offset.get() != values_len
        || head.index_offset_buffer.length.get() as usize != old_index.len()
        || head.hash_adj_buffer.length.get() != 0
    {
        return None;
    }
    let (end, bytes) = (head.type_index_end.get(), head.type_record_bytes.get());
    let values_len = values_len as usize;
    // The values after the old: each new record's bucket.
    let mut tail = Vec::with_capacity(4 * hashes.len() + old_index.len() + 64);
    for &h in hashes {
        tail.extend_from_slice(&(h % TPI_BUCKETS).to_le_bytes());
    }
    let values = u32::try_from(values_len + tail.len()).ok()?;
    let mut index_offsets = old_index.to_vec();
    let mut size = bytes as usize;
    for (i, &o) in offsets.iter().enumerate() {
        let next = offsets.get(i + 1).map_or(records.len(), |&n| n as usize);
        let len = next - o as usize;
        if (size + len) / INDEX_EVERY > size / INDEX_EVERY {
            index_offsets.extend_from_slice(as_bytes(&TypeIndexOffset {
                type_index: end.checked_add(u32::try_from(i).ok()?)?.into(),
                offset: bytes.checked_add(o)?.into(),
            }));
        }
        size += len;
    }
    tail.extend_from_slice(&index_offsets);
    head.type_index_end = end.checked_add(u32::try_from(offsets.len()).ok()?)?.into();
    head.type_record_bytes = bytes
        .checked_add(u32::try_from(records.len()).ok()?)?
        .into();
    let index_len = u32::try_from(index_offsets.len()).ok()?;
    [
        head.hash_value_buffer,
        head.index_offset_buffer,
        head.hash_adj_buffer,
    ] = buffers(values, index_len);
    Some((as_bytes(&head).to_vec(), tail, values_len))
}

/// A TPI's (or IPI's) stream and its hash stream: the stream's header
/// (its records follow it), and the hash stream (each record's bucket, of
/// `hashes`, then an offset every 8 KB).
pub fn tpi_streams(
    records_len: usize,
    offsets: &[u32],
    hashes: &[u32],
    hash_stream: u16,
) -> (Vec<u8>, Vec<u8>) {
    let index_offsets = tpi_index_offsets(records_len, offsets);
    let mut hash = Vec::with_capacity(hashes.len() * 4 + index_offsets.len());
    for &h in hashes {
        hash.extend_from_slice(&(h % TPI_BUCKETS).to_le_bytes());
    }
    let head = tpi_head_of(
        records_len,
        offsets.len(),
        hash.len(),
        index_offsets.len(),
        hash_stream,
    );
    hash.extend_from_slice(&index_offsets);
    (head, hash)
}

/// [`tpi_streams`]' header alone, before the records' hashes are known
/// (it needs only how many there are).
pub fn tpi_head(records_len: usize, offsets: &[u32], hash_stream: u16) -> Vec<u8> {
    let index_len = tpi_index_offsets(records_len, offsets).len();
    tpi_head_of(
        records_len,
        offsets.len(),
        HASH_VALUE as usize * offsets.len(),
        index_len,
        hash_stream,
    )
}

/// The hash stream's index offsets: (type index, offset) at the first
/// record and each 8 KB.
fn tpi_index_offsets(records_len: usize, offsets: &[u32]) -> Vec<u8> {
    let mut index_offsets = Vec::new();
    let mut size = 0usize;
    for (i, &o) in offsets.iter().enumerate() {
        let next = offsets.get(i + 1).map_or(records_len, |&n| n as usize);
        let len = next - o as usize;
        if (size + len) / INDEX_EVERY > size / INDEX_EVERY || i == 0 {
            index_offsets.extend_from_slice(as_bytes(&TypeIndexOffset {
                type_index: (TypeIndex::FIRST_NON_SIMPLE + crate::n32(i)).into(),
                offset: o.into(),
            }));
        }
        size += len;
    }
    index_offsets
}

/// A TPI's header: `count` records of `records_len` bytes, its hash
/// stream's values `values_len` bytes and its index offsets `index_len`.
fn tpi_head_of(
    records_len: usize,
    count: usize,
    values_len: usize,
    index_len: usize,
    hash_stream: u16,
) -> Vec<u8> {
    let values = u32::try_from(values_len).expect("small");
    let [hash_value_buffer, index_offset_buffer, hash_adj_buffer] =
        buffers(values, crate::n32(index_len));
    as_bytes(&TpiHeader {
        version: VERSION_V80.into(),
        header_size: crate::n32(size_of::<TpiHeader>()).into(),
        type_index_begin: TypeIndex::FIRST_NON_SIMPLE.into(),
        type_index_end: (TypeIndex::FIRST_NON_SIMPLE + crate::n32(count)).into(),
        type_record_bytes: u32::try_from(records_len).expect("under 4 GB").into(),
        hash_stream_index: hash_stream.into(),
        hash_aux_stream_index: SN_NIL.into(),
        hash_key_size: HASH_VALUE.into(),
        num_hash_buckets: TPI_BUCKETS.into(),
        hash_value_buffer,
        index_offset_buffer,
        hash_adj_buffer,
    })
    .to_vec()
}

#[cfg(test)]
mod tests {
    use super::{same_name, tpi_streams, tpi_streams_appended};
    use std::mem::offset_of;
    use turbonop_pdb::tpi::TpiHeader;

    /// A last TPI whose header counts so many records or bytes that more
    /// can't be counted isn't one to append to: not a panic.
    #[test]
    fn a_full_type_stream_is_not_appended_to() {
        let records = [6u8, 0, 0x01, 0x10, 0, 0, 0, 0];
        let (head, hash) = tpi_streams(records.len(), &[0], &[7], 6);
        let index = &hash[4..];
        assert!(tpi_streams_appended(&head, index, &records, &[0], &[7]).is_some());
        for field in [
            offset_of!(TpiHeader, type_index_end),
            offset_of!(TpiHeader, type_record_bytes),
        ] {
            let mut full = head.clone();
            full[field..field + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(
                tpi_streams_appended(&full, index, &records, &[0], &[7]).is_none(),
                "{field}"
            );
        }
    }

    /// The plain definition `same_name` is compared with.
    fn slow(a: &[u8], b: &[u8]) -> bool {
        let a = &a[..a.iter().position(|&c| c == 0).unwrap_or(a.len())];
        b.iter()
            .position(|&c| c == 0)
            .is_some_and(|end| &b[..end] == a)
    }

    #[test]
    fn same_name_is_the_plain_comparison() {
        // Every pair of short strings over a few bytes (NUL among them),
        // at lengths around the eight-byte steps.
        let alphabet = [0u8, b'a', b'b', 0x80, 0xFF];
        let mut cases: Vec<Vec<u8>> = vec![Vec::new()];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for len in 1..=19 {
            for _ in 0..40 {
                let v = (0..len)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        alphabet[(state % 5) as usize]
                    })
                    .collect();
                cases.push(v);
            }
        }
        // And equal names, with and without what follows.
        for len in [0, 1, 7, 8, 9, 15, 16, 17] {
            let name: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
            let mut z = name.clone();
            z.push(0);
            cases.push(name.clone());
            cases.push(z.clone());
            z.extend_from_slice(b"\xF3\xF2\xF1");
            cases.push(z);
        }
        for a in &cases {
            for b in &cases {
                assert_eq!(same_name(a, b), slow(a, b), "{a:?} {b:?}");
            }
        }
    }
}
