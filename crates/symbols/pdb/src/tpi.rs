//! The TPI (types, stream 2) and IPI (ids, stream 4) streams, and their hash
//! streams.
//!
//! Records are stored back to back, so finding type index N means walking
//! from the start. The hash stream has an index of (type index, offset)
//! pairs every few KB; a lookup binary-searches it and walks from there. The
//! hash stream also gives each record's hash bucket, so a lookup by name
//! only has to look at records in the name's bucket.

use std::sync::OnceLock;

use turbonop_core::{Error, ErrorKind, Reader, Result, U16Le, U32Le, pod, read_at, read_slice_at};

use crate::hash::hash_v1;
use crate::msf::{Msf, Run, SN_NIL, StreamData};
use turbonop_codeview::types::{TypeIndex, TypeRecord, TypeSource, leaf};

pod! {
    /// A range of the hash stream: its offset and length.
    #[derive(Debug)]
    pub struct EmbeddedBuf {
        pub offset: U32Le,
        pub length: U32Le,
    }

    /// A TPI or IPI stream's header: its version, its type indexes and
    /// record bytes, and where its hash stream's parts are.
    #[derive(Debug)]
    pub struct TpiHeader {
        pub version: U32Le,
        pub header_size: U32Le,
        pub type_index_begin: U32Le,
        pub type_index_end: U32Le,
        pub type_record_bytes: U32Le,
        pub hash_stream_index: U16Le,
        pub hash_aux_stream_index: U16Le,
        pub hash_key_size: U32Le,
        pub num_hash_buckets: U32Le,
        pub hash_value_buffer: EmbeddedBuf,
        pub index_offset_buffer: EmbeddedBuf,
        pub hash_adj_buffer: EmbeddedBuf,
    }

    /// An entry of the hash stream's index: a record's type index and its
    /// offset among the records.
    #[derive(Debug)]
    pub struct TypeIndexOffset {
        pub type_index: U32Le,
        pub offset: U32Le,
    }
}

/// The stream's version, since Visual C++ 8.0.
pub const VERSION_V80: u32 = 20_040_203;

/// The size of each hash value the hash stream gives a record (the only
/// size read).
pub const HASH_KEY_SIZE: u32 = 4;

/// The least a record takes: its length and its kind. (A header's count of
/// records is no bound on what to allocate: the bytes, over this, are.)
const MIN_RECORD_SIZE: usize = 4;

/// The least each part of a stream walked in parts at once holds.
const MIN_PARALLEL_PART: usize = 4 << 20;

/// The most records `TypeStream::record` walks from an index entry before
/// finding every record's offset instead (MSVC indexes every 8 KB).
const MAX_RECORDS_WALKED: u32 = 4096;

/// How many lookups walk from the hash stream's index before every
/// record's offset is found (4 bytes a record) for the rest.
const MAX_WALKING_LOOKUPS: u32 = 256;
/// The most hash buckets indexed (MSVC uses 0x3FFFF).
const MAX_BUCKETS: usize = 1 << 20;

/// The most bytes [`LazyTypeStream::with_record`] reads for a record (from
/// the index entry before it to the next): MSVC and LLVM index every 8 KB.
const MAX_LAZY_READ: u32 = 1 << 20;

/// A TPI or IPI stream read a record at a time: its header and its hash
/// stream's index, then, for each lookup, only the records from the index
/// entry before it to the next (a few KB). For a few lookups in a large
/// PDB, whose type stream would take longer to read whole than they.
pub struct LazyTypeStream<'m, 'data> {
    msf: &'m Msf<'data>,
    stream: u32,
    header: TpiHeader,
    /// (type index, offset), sorted.
    index: Vec<(u32, u32)>,
}

impl<'m, 'data> LazyTypeStream<'m, 'data> {
    /// Stream `stream` (the TPI or IPI) of `msf`, and its hash stream's
    /// index.
    pub fn new(msf: &'m Msf<'data>, stream: u32) -> Result<Self> {
        let header = read_header(msf, stream)?;
        let hash = u32::from(header.hash_stream_index.get());
        let b = &header.index_offset_buffer;
        let mut index = Vec::new();
        if hash != u32::from(SN_NIL) && msf.stream_size(hash).is_some() {
            let data = msf.read(hash, u64::from(b.offset.get()), u64::from(b.length.get()))?;
            let n = (data.len() / size_of::<TypeIndexOffset>()) as u64;
            let entries: &[TypeIndexOffset] = read_slice_at(&data, 0, n).unwrap_or(&[]);
            index = entries
                .iter()
                .map(|e| (e.type_index.get(), e.offset.get()))
                .collect();
            // (A hostile index out of order is no index.)
            if !index.is_sorted() {
                index.clear();
            }
        }
        Ok(Self {
            msf,
            stream,
            header,
            index,
        })
    }

    /// Reads record `ti` and gives it to `f`: `None` if there is no such
    /// record, or reaching it would mean reading more than a megabyte (a
    /// stream without an index).
    pub fn with_record<R>(&self, ti: TypeIndex, f: impl FnOnce(TypeRecord<'_>) -> R) -> Option<R> {
        let (begin, end) = (
            self.header.type_index_begin.get(),
            self.header.type_index_end.get(),
        );
        if ti.0 < begin || ti.0 >= end {
            return None;
        }
        let i = self.index.partition_point(|e| e.0 <= ti.0);
        let (mut cur, from) = i.checked_sub(1).map_or((begin, 0), |i| self.index[i]);
        let to = self
            .index
            .get(i)
            .map_or(self.header.type_record_bytes.get(), |e| e.1);
        let len = to.checked_sub(from).filter(|&n| n <= MAX_LAZY_READ)?;
        let start = u64::from(self.header.header_size.get()) + u64::from(from);
        let data = self.msf.read(self.stream, start, u64::from(len)).ok()?;
        let mut r = Reader::new(&data);
        loop {
            let rec = TypeRecord::read(&mut r).ok()?;
            if cur == ti.0 {
                return Some(f(rec));
            }
            cur = cur.checked_add(1)?;
        }
    }
}

/// Every record of stream `stream` (the TPI or IPI) of `msf`, whole (its
/// length, kind and data), in order, read where it lies: borrowed from the
/// file when its bytes are in one run of contiguous blocks (almost all of
/// them), copied only when they cross into a block elsewhere. The stream
/// is never gathered whole (a compiler's PDB's are scattered: gathering
/// them copies every byte). Records stop at the first that doesn't fit.
pub fn whole_records_in_place<'data>(
    msf: &Msf<'data>,
    stream: u32,
) -> Result<Vec<StreamData<'data>>> {
    let mut out = Vec::new();
    walk_whole(msf, stream, |r| match r {
        Whole::Expect(count) => out.reserve(count),
        Whole::InFile(_, b) => out.push(StreamData::Borrowed(b)),
        Whole::Copied(c) => out.push(c),
    })?;
    Ok(out)
}

/// A type stream's records, whole, each one 4 bytes: where it lies in the
/// file, or (with [`PackedRecords::COPIED`] set) where it is in `copies`,
/// for a record that crosses into a block elsewhere. A record's length is
/// its first two bytes. (A `&[u8]` each would be 16 bytes: for the 100
/// million records of a large link's type servers, 1.2 GB more to touch.)
#[derive(Clone, Debug, Default)]
pub struct PackedRecords {
    /// Each record's offset: in the file, or in `copies`.
    pub offsets: Vec<u32>,
    /// The records that cross blocks, copied.
    pub copies: Vec<u8>,
}

impl PackedRecords {
    /// The bit of an offset that says it is in `copies`.
    pub const COPIED: u32 = 1 << 31;

    /// How many records.
    pub fn len(&self) -> usize {
        self.offsets.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    /// Record `i`, whole, of a PDB whose file is `file`.
    pub fn get<'a>(&'a self, file: &'a [u8], i: usize) -> Option<&'a [u8]> {
        let o = *self.offsets.get(i)?;
        let (from, at) = if o & Self::COPIED != 0 {
            (&self.copies[..], (o & !Self::COPIED) as usize)
        } else {
            (file, o as usize)
        };
        let len = usize::from(u16::from_le_bytes([*from.get(at)?, *from.get(at + 1)?])) + 2;
        from.get(at..at + len)
    }
}

/// [`whole_records_in_place`], packed ([`PackedRecords`]). Unsupported for
/// a file of 2 GB or more (its offsets don't fit).
pub fn whole_records_packed(msf: &Msf<'_>, stream: u32) -> Result<PackedRecords> {
    let (out, large) = match packed_in_parallel(msf, stream, MIN_PARALLEL_PART as u64)? {
        Some(done) => done,
        None => {
            let mut packer = Packer::default();
            walk_whole(msf, stream, |r| packer.take(r))?;
            (packer.out, packer.large)
        }
    };
    if large {
        return Err(Error::new(
            ErrorKind::Unsupported,
            0,
            "a PDB of 2 GB or more, packed",
        ));
    }
    Ok(out)
}

/// [`PackedRecords`] made a record at a time; `large` if an offset
/// didn't fit.
#[derive(Default)]
struct Packer {
    out: PackedRecords,
    large: bool,
}

impl Packer {
    fn take(&mut self, r: Whole<'_>) {
        let out = &mut self.out;
        match r {
            Whole::Expect(count) => out.offsets.reserve(count),
            Whole::InFile(at, _) => match u32::try_from(at) {
                Ok(o) if o & PackedRecords::COPIED == 0 => out.offsets.push(o),
                _ => self.large = true,
            },
            Whole::Copied(c) => match u32::try_from(out.copies.len()) {
                Ok(o) if o & PackedRecords::COPIED == 0 => {
                    out.offsets.push(o | PackedRecords::COPIED);
                    out.copies.extend_from_slice(&c);
                }
                _ => self.large = true,
            },
        }
    }

    /// `part`'s records after these.
    fn append(&mut self, part: Packer) {
        self.large |= part.large;
        let base = self.out.copies.len();
        let shifted = part.out.offsets.iter().map(|&o| {
            if o & PackedRecords::COPIED == 0 {
                Some(o)
            } else {
                u32::try_from(base + (o & !PackedRecords::COPIED) as usize)
                    .ok()
                    .filter(|o| o & PackedRecords::COPIED == 0)
                    .map(|o| o | PackedRecords::COPIED)
            }
        });
        for o in shifted {
            match o {
                Some(o) => self.out.offsets.push(o),
                None => self.large = true,
            }
        }
        self.out.copies.extend_from_slice(&part.out.copies);
    }
}

/// [`whole_records_packed`]'s walk, in parts at once: split where the hash
/// stream's index gives a record's offset. `None` if the stream is small,
/// or its index disagrees with the records (each part must end where the
/// next begins, with as many records as the index says): walked whole.
/// Parts of `min_part` bytes at least.
fn packed_in_parallel(
    msf: &Msf<'_>,
    stream: u32,
    min_part: u64,
) -> Result<Option<(PackedRecords, bool)>> {
    let threads = turbonop_par::threads();
    let Some((start, end, count)) = whole_bounds(msf, stream)? else {
        return Ok(None);
    };
    if threads < 2 || end - start < 2 * min_part {
        return Ok(None);
    }
    let lazy = LazyTypeStream::new(msf, stream)?;
    let begin = lazy.header.type_index_begin.get();
    let index = &lazy.index;
    let parts = usize::try_from((end - start) / min_part)
        .unwrap_or(usize::MAX)
        .clamp(2, threads * 4);
    let step = index.len().div_ceil(parts).max(1);
    // Starts (records before it, offset in the stream): the first record,
    // then index entries in order, within the stream.
    let mut starts: Vec<(usize, u64)> = vec![(0, start)];
    for &(ti, off) in index.iter().skip(step).step_by(step) {
        let &(n, at) = starts.last().expect("one");
        let (Some(k), at_now) = (ti.checked_sub(begin), start + u64::from(off)) else {
            return Ok(None);
        };
        let k = k as usize;
        if k <= n || k >= count || at_now <= at || at_now >= end {
            return Ok(None);
        }
        starts.push((k, at_now));
    }
    if starts.len() < 2 {
        return Ok(None);
    }
    let runs = msf.stream_runs(stream).unwrap_or_default();
    let bounds: Vec<(u64, usize, Option<u64>)> = starts
        .iter()
        .enumerate()
        .map(|(i, &(n, at))| {
            let next = starts.get(i + 1);
            (at, next.map_or(count, |s| s.0) - n, next.map(|s| s.1))
        })
        .collect();
    let walked = turbonop_par::map(&bounds, 1, |&(at, records, next)| {
        let mut part = Packer::default();
        part.out.offsets.reserve(records);
        let reached = walk_part(msf, stream, &runs, at, next.unwrap_or(end), end, |r| {
            part.take(r);
        });
        // (The last part: as the whole walk would end it.)
        let fits = match (reached, next) {
            (Ok(r), Some(n)) => r == n && part.out.offsets.len() == records,
            (Ok(_), None) => true,
            (Err(_), _) => false,
        };
        (part, fits)
    });
    let mut out = Packer::default();
    out.out
        .offsets
        .reserve(count.min(usize::try_from((end - start) / MIN_RECORD_SIZE as u64).unwrap_or(0)));
    for (part, fits) in walked {
        if !fits {
            return Ok(None);
        }
        out.append(part);
    }
    Ok(Some((out.out, out.large)))
}

/// A whole record as [`walk_whole`] finds it: in the file (its offset
/// there, and its bytes), or copied; first, how many there may be.
enum Whole<'data> {
    Expect(usize),
    InFile(u64, &'data [u8]),
    Copied(StreamData<'data>),
}

/// Walks the whole records of stream `stream` (see
/// [`whole_records_in_place`]): `each` is told how many there may be,
/// then given each one, in order.
fn walk_whole<'data>(
    msf: &Msf<'data>,
    stream: u32,
    mut each: impl FnMut(Whole<'data>),
) -> Result<()> {
    let Some((start, end, count)) = whole_bounds(msf, stream)? else {
        return Ok(());
    };
    // (Each record takes 4 bytes at least: the header is no bound on what
    // to allocate.)
    each(Whole::Expect(
        count.min((end - start) as usize / MIN_RECORD_SIZE),
    ));
    let runs = msf.stream_runs(stream).unwrap_or_default();
    walk_part(msf, stream, &runs, start, end, end, each).map(|_| ())
}

/// The header of stream `stream` (the TPI or IPI) of `msf`, read alone.
fn read_header(msf: &Msf<'_>, stream: u32) -> Result<TpiHeader> {
    let head = msf.read(stream, 0, size_of::<TpiHeader>() as u64)?;
    read_at::<TpiHeader>(&head, 0).copied()
}

/// Stream `stream`'s records: where they begin and end in it, and how
/// many its header says there are; `None` if there's no such stream.
fn whole_bounds(msf: &Msf<'_>, stream: u32) -> Result<Option<(u64, u64, usize)>> {
    if stream == u32::from(SN_NIL) || msf.stream_size(stream).is_none() {
        return Ok(None);
    }
    let header = read_header(msf, stream)?;
    let start = u64::from(header.header_size.get());
    let end = start + u64::from(header.type_record_bytes.get());
    // (A stream shorter than its header says is an error, as for
    // `TypeStream::parse`.)
    if u64::from(msf.stream_size(stream).unwrap_or(0)) < end {
        return Err(Error::new(ErrorKind::Truncated, 0, "type records"));
    }
    let count = header
        .type_index_end
        .get()
        .saturating_sub(header.type_index_begin.get());
    Ok(Some((start, end, count as usize)))
}

/// Walks stream `stream`'s whole records (its runs of blocks `runs`) from
/// offset `from`, those that begin before `until`, as far as `end`: gives
/// each to `each`. Where the walk stopped.
fn walk_part<'data>(
    msf: &Msf<'data>,
    stream: u32,
    runs: &[Run],
    from: u64,
    until: u64,
    end: u64,
    mut each: impl FnMut(Whole<'data>),
) -> Result<u64> {
    // The records are sliced from the run of blocks that holds them, read
    // once (when the file is mapped); one that crosses into the next run is
    // read on its own.
    let mut at = from;
    let mut run = runs.partition_point(|r| r.stream_end() <= at);
    // The current run: its offset in the stream, in the file, and its bytes.
    let mut current: Option<(u64, u64, &'data [u8])> = None;
    while at < until && at + 2 <= end {
        while run < runs.len() && runs[run].stream_end() <= at {
            run += 1;
            current = None;
        }
        if current.is_none()
            && let Some(r) = runs.get(run)
            && let Ok(StreamData::Borrowed(b)) = msf.file_bytes(r.file_offset, r.len)
        {
            current = Some((r.stream_offset, r.file_offset, b));
        }
        // (Where `n` bytes from `at` are in the current run: their offset
        // in the file, and the bytes.)
        let within = |n: u64| -> Option<(u64, &'data [u8])> {
            let (s, f, b) = current?;
            let o = usize::try_from(at - s).ok()?;
            Some((f + (at - s), b.get(o..o + usize::try_from(n).ok()?)?))
        };
        let len = match within(2) {
            Some((_, b)) => [b[0], b[1]],
            None => {
                let l = msf.read(stream, at, 2)?;
                if l.len() < 2 {
                    break;
                }
                [l[0], l[1]]
            }
        };
        let whole = 2 + u64::from(u16::from_le_bytes(len));
        if at + whole > end {
            break;
        }
        match within(whole) {
            Some((f, b)) => each(Whole::InFile(f, b)),
            None => {
                let r = msf.read(stream, at, whole)?;
                if r.len() as u64 != whole {
                    break;
                }
                each(Whole::Copied(r));
            }
        }
        at += whole;
    }
    Ok(at)
}

/// The offsets of up to `count` records of `records` from offset `at`
/// (one past a record that doesn't read: as far as a walk gets), where the
/// walk ended, and whether every record read.
fn walk(records: &[u8], at: usize, count: usize) -> (Vec<u32>, usize, bool) {
    let rest = records.get(at..).unwrap_or(&[]);
    // (Each record takes 4 bytes at least: the header's count of them is no
    // bound on what to allocate.)
    let mut out = Vec::with_capacity(count.min(rest.len() / MIN_RECORD_SIZE));
    let mut r = Reader::new(rest);
    while !r.is_empty() && out.len() < count {
        out.push((at + r.position()) as u32);
        if TypeRecord::read(&mut r).is_err() {
            return (out, at + r.position(), false);
        }
    }
    (out, at + r.position(), true)
}

/// A TPI or IPI stream.
pub struct TypeStream<'s> {
    header: TpiHeader,
    /// The type records (the stream after its header).
    records: StreamData<'s>,
    hash: StreamData<'s>,
    /// Lazily built: offset of every record.
    offsets: OnceLock<Vec<u32>>,
    /// How many lookups have walked from the hash stream's index (after
    /// [`MAX_WALKING_LOOKUPS`] of them, every record's offset is found once).
    walks: std::sync::atomic::AtomicU32,
    /// Lazily built: records by hash bucket (CSR layout).
    buckets: OnceLock<(Vec<u32>, Vec<u32>)>,
}

impl std::fmt::Debug for TypeStream<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypeStream")
            .field("header", &self.header)
            .finish()
    }
}

impl<'s> TypeStream<'s> {
    /// Parses a type stream, given its contents and its hash stream's.
    pub fn parse(stream: StreamData<'s>, hash: StreamData<'s>) -> Result<Self> {
        if stream.is_empty() {
            let header = *turbonop_core::from_bytes::<TpiHeader>(&[0u8; size_of::<TpiHeader>()])
                .expect("as many bytes as a header");
            return Ok(Self::of(header, StreamData::Borrowed(&[]), hash));
        }
        let header: TpiHeader = *read_at::<TpiHeader>(&stream, 0)?;
        let start = header.header_size.get() as usize;
        let len = header.type_record_bytes.get() as usize;
        let end = start
            .checked_add(len)
            .filter(|&end| end <= stream.len())
            .ok_or(Error::new(ErrorKind::Truncated, 0, "type records"))?;
        let records = match stream {
            StreamData::Borrowed(b) => StreamData::Borrowed(&b[start..end]),
            // (In place: a large stream isn't copied a second time.)
            StreamData::Owned(mut v) => {
                v.truncate(end);
                v.drain(..start);
                StreamData::Owned(v)
            }
        };
        Ok(Self::of(header, records, hash))
    }

    /// A stream of `header`'s records, read apart from it (`records`: the
    /// `type_record_bytes` after its `header_size`).
    pub fn from_records(
        header: TpiHeader,
        records: StreamData<'s>,
        hash: StreamData<'s>,
    ) -> Result<Self> {
        if records.len() != header.type_record_bytes.get() as usize {
            return Err(Error::new(ErrorKind::Truncated, 0, "type records"));
        }
        Ok(Self::of(header, records, hash))
    }

    /// The stream of `header`, its `records` and its `hash` stream, nothing
    /// of it found yet.
    fn of(header: TpiHeader, records: StreamData<'s>, hash: StreamData<'s>) -> Self {
        Self {
            header,
            records,
            hash,
            offsets: OnceLock::new(),
            walks: std::sync::atomic::AtomicU32::new(0),
            buckets: OnceLock::new(),
        }
    }

    /// The stream's header.
    pub fn header(&self) -> &TpiHeader {
        &self.header
    }

    /// The first type index.
    pub fn begin(&self) -> TypeIndex {
        TypeIndex(self.header.type_index_begin.get())
    }

    /// One past the last type index.
    pub fn end(&self) -> TypeIndex {
        TypeIndex(self.header.type_index_end.get())
    }

    /// How many records the header says there are.
    pub fn len(&self) -> usize {
        (self.end().0.saturating_sub(self.begin().0)) as usize
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Iterates over all records in order (as far as the last type index
    /// there is).
    pub fn iter(&self) -> impl Iterator<Item = (TypeIndex, TypeRecord<'_>)> + '_ {
        let mut r = Reader::new(&self.records);
        let mut next = Some(self.begin().0);
        std::iter::from_fn(move || {
            let ti = next?;
            let rec = TypeRecord::read(&mut r).ok()?;
            next = ti.checked_add(1);
            Some((TypeIndex(ti), rec))
        })
    }

    /// Iterates over all records in order, each whole (its length, kind
    /// and data, as the stream holds it), without copying.
    pub fn whole_records(&self) -> impl Iterator<Item = &[u8]> + '_ {
        let bytes: &[u8] = &self.records;
        let mut at = 0usize;
        std::iter::from_fn(move || {
            let len = bytes.get(at..at + 2)?;
            let end = at + 2 + usize::from(u16::from_le_bytes([len[0], len[1]]));
            let whole = bytes.get(at..end)?;
            at = end;
            Some(whole)
        })
    }

    fn index_offsets(&self) -> &[TypeIndexOffset] {
        let b = &self.header.index_offset_buffer;
        read_slice_at(
            &self.hash,
            u64::from(b.offset.get()),
            u64::from(b.length.get()) / size_of::<TypeIndexOffset>() as u64,
        )
        .unwrap_or(&[])
    }

    /// The record for `ti`, using the hash stream's index to seek near it.
    pub fn record(&self, ti: TypeIndex) -> Option<TypeRecord<'_>> {
        if ti < self.begin() || ti >= self.end() {
            return None;
        }
        if let Some(offsets) = self.offsets.get() {
            // The table is short if a malformed record ended the walk.
            let off = *offsets.get((ti.0 - self.begin().0) as usize)?;
            return TypeRecord::read(&mut Reader::new(self.records.get(off as usize..)?)).ok();
        }
        let index = self.index_offsets();
        let i = index.partition_point(|e| e.type_index.get() <= ti.0);
        let (mut cur, off) = match i.checked_sub(1).map(|i| &index[i]) {
            Some(e) => (e.type_index.get(), e.offset.get() as usize),
            None => (self.begin().0, 0),
        };
        // Far from the nearest index entry (a stream whose index is sparse,
        // or missing), or after many lookups (dumping every type): every
        // record's offset, found once, rather than a walk per lookup.
        let walks = self
            .walks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .saturating_add(1);
        if ti.0 - cur.min(ti.0) > MAX_RECORDS_WALKED || walks > MAX_WALKING_LOOKUPS {
            let off = *self.build_offsets().get((ti.0 - self.begin().0) as usize)?;
            return TypeRecord::read(&mut Reader::new(self.records.get(off as usize..)?)).ok();
        }
        let mut r = Reader::new(self.records.get(off..)?);
        loop {
            let rec = TypeRecord::read(&mut r).ok()?;
            if cur == ti.0 {
                return Some(rec);
            }
            cur += 1;
        }
    }

    /// Builds (once) the offset of every record, for O(1) lookups.
    pub fn build_offsets(&self) -> &[u32] {
        let offsets: &Vec<u32> = turbonop_par::once(&self.offsets, || {
            self.offsets_in_parallel()
                .unwrap_or_else(|| self.walk_offsets())
        });
        offsets
    }

    /// Every record's offset, walked from the first.
    fn walk_offsets(&self) -> Vec<u32> {
        walk(&self.records, 0, self.len()).0
    }

    /// Every record's offset, the stream walked in parts at once: split
    /// where the hash stream's index gives a record's offset. `None` if
    /// the stream is small, or its index disagrees with the records (each
    /// part must end where the next begins).
    fn offsets_in_parallel(&self) -> Option<Vec<u32>> {
        let threads = turbonop_par::threads();
        if threads < 2 || self.records.len() < 2 * MIN_PARALLEL_PART {
            return None;
        }
        let (begin, len) = (self.begin().0, self.len());
        let index = self.index_offsets();
        let parts = (self.records.len() / MIN_PARALLEL_PART).clamp(2, threads * 4);
        let step = index.len().div_ceil(parts).max(1);
        // Starts (records before it, offset): the first record, then index
        // entries in order, within the stream.
        let mut starts: Vec<(usize, usize)> = vec![(0, 0)];
        for e in index.iter().skip(step).step_by(step) {
            let (ti, off) = (e.type_index.get(), e.offset.get() as usize);
            let &(n, at) = starts.last()?;
            let k = ti.checked_sub(begin)? as usize;
            if k <= n || k >= len || off <= at || off >= self.records.len() {
                return None;
            }
            starts.push((k, off));
        }
        let bounds: Vec<(usize, usize, usize)> = starts
            .iter()
            .enumerate()
            .map(|(i, &(n, at))| {
                let count = starts.get(i + 1).map_or(len, |s| s.0) - n;
                (at, count, starts.get(i + 1).map_or(usize::MAX, |s| s.1))
            })
            .collect();
        let walked = turbonop_par::map(&bounds, 1, |&(at, count, next)| {
            let (offsets, end, whole) = walk(&self.records, at, count);
            (offsets, next == usize::MAX || (whole && end == next))
        });
        let mut out = Vec::with_capacity(len.min(self.records.len() / MIN_RECORD_SIZE));
        for (offsets, fits) in walked {
            if !fits {
                return None;
            }
            out.extend(offsets);
        }
        Some(out)
    }

    /// Each record's hash bucket, from the hash stream.
    pub fn hash_values(&self) -> &[U32Le] {
        let b = &self.header.hash_value_buffer;
        if self.header.hash_key_size.get() != HASH_KEY_SIZE {
            return &[];
        }
        read_slice_at(
            &self.hash,
            u64::from(b.offset.get()),
            u64::from(b.length.get()) / size_of::<U32Le>() as u64,
        )
        .unwrap_or(&[])
    }

    fn bucket_index(&self) -> &(Vec<u32>, Vec<u32>) {
        self.buckets.get_or_init(|| {
            // (Buckets past those a table could fill aren't allocated: a
            // value naming one is left out, as one past `n` is.)
            let n = (self.header.num_hash_buckets.get() as usize).min(MAX_BUCKETS);
            let values = self.hash_values();
            // (Values past the last type index there is name no type.)
            let begin = self.begin().0;
            let values = &values[..values.len().min((u32::MAX - begin) as usize + 1)];
            let mut starts = vec![0u32; n + 1];
            for v in values {
                if let Some(s) = starts.get_mut(v.get() as usize + 1) {
                    *s += 1;
                }
            }
            for i in 0..n {
                starts[i + 1] += starts[i];
            }
            let mut fill = starts.clone();
            let mut members = vec![0u32; values.len()];
            for (i, v) in values.iter().enumerate() {
                // (Only the buckets counted above: `fill` has one more
                // entry than there are buckets.)
                if (v.get() as usize) >= n {
                    continue;
                }
                if let Some(slot) = fill.get_mut(v.get() as usize) {
                    members[*slot as usize] = begin + i as u32;
                    *slot += 1;
                }
            }
            (starts, members)
        })
    }

    /// The type indexes in the hash bucket of `name`.
    pub fn bucket_for_name(&self, name: &[u8]) -> &[u32] {
        let n = self.header.num_hash_buckets.get();
        if n == 0 {
            return &[];
        }
        let (starts, members) = self.bucket_index();
        let b = (hash_v1(name) % n) as usize;
        let (Some(&from), Some(&to)) = (starts.get(b), starts.get(b + 1)) else {
            return &[];
        };
        members.get(from as usize..to as usize).unwrap_or(&[])
    }

    /// Finds a user-defined type (class, struct, union, enum, interface) by
    /// name or unique name, preferring a full definition to a forward
    /// reference.
    pub fn find_udt(&self, name: &str) -> Option<TypeIndex> {
        let mut forward = None;
        for &ti in self.bucket_for_name(name.as_bytes()) {
            let Some(rec) = self.record(TypeIndex(ti)) else {
                continue;
            };
            let Some(udt) = rec.udt() else { continue };
            if udt.name == name.as_bytes() || udt.unique_name == Some(name.as_bytes()) {
                if udt.is_forward_ref() {
                    forward.get_or_insert(TypeIndex(ti));
                } else {
                    return Some(TypeIndex(ti));
                }
            }
        }
        // Forward references are hashed by record contents, not name; fall
        // back to a scan for them.
        forward.or_else(|| {
            self.iter().find_map(|(ti, rec)| {
                let udt = rec.udt()?;
                (udt.name == name.as_bytes()).then_some(ti)
            })
        })
    }

    /// Resolves a forward reference to its definition (by unique name, or
    /// name), as debuggers do.
    pub fn resolve_forward(&self, ti: TypeIndex) -> TypeIndex {
        let Some(record) = self.record(ti) else {
            return ti;
        };
        let Some(udt) = record.udt() else {
            return ti;
        };
        if !udt.is_forward_ref() {
            return ti;
        }
        let key = udt.unique_name.unwrap_or(udt.name);
        // A definition is hashed by its unique name only if it is scoped or
        // anonymous; otherwise by its name. Look in both buckets.
        let buckets = [Some(key), udt.unique_name.map(|_| udt.name)];
        for name in buckets.into_iter().flatten() {
            for &cand in self.bucket_for_name(name) {
                let Some(rec) = self.record(TypeIndex(cand)) else {
                    continue;
                };
                let Some(d) = rec.udt() else { continue };
                if leaf::same_udt_family(rec.kind, record.kind)
                    && !d.is_forward_ref()
                    && (d.unique_name.unwrap_or(d.name) == key)
                {
                    return TypeIndex(cand);
                }
            }
        }
        ti
    }
}

impl TypeSource for TypeStream<'_> {
    fn record(&self, ti: TypeIndex) -> Option<TypeRecord<'_>> {
        TypeStream::record(self, ti)
    }

    fn resolve_forward(&self, ti: TypeIndex) -> TypeIndex {
        TypeStream::resolve_forward(self, ti)
    }

    fn records(&self) -> Box<dyn Iterator<Item = (TypeIndex, TypeRecord<'_>)> + '_> {
        // Index every record first, so the lookups callers make while
        // iterating don't walk.
        self.build_offsets();
        Box::new(self.iter())
    }
}

/// Reads the TPI/IPI header's hash stream index.
pub fn hash_stream_of(stream: &[u8]) -> Option<u32> {
    let h: &TpiHeader = read_at(stream, 0).ok()?;
    let s = h.hash_stream_index.get();
    (s != SN_NIL).then_some(u32::from(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use turbonop_codeview::types::prop;

    const BUCKETS: u32 = 4096;

    /// An `LF_STRUCTURE` named `name`, with unique name `unique`, of
    /// `size` bytes, a forward reference if `forward`.
    fn structure(name: &str, unique: &str, size: u16, forward: bool) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0u16.to_le_bytes()); // member count
        let property = prop::HAS_UNIQUE_NAME | if forward { prop::FWDREF } else { 0 };
        body.extend_from_slice(&property.to_le_bytes());
        body.extend_from_slice(&[0; 12]); // field list, derived, vshape
        body.extend_from_slice(&size.to_le_bytes()); // numeric leaf (< 0x8000)
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(unique.as_bytes());
        body.push(0);
        while (body.len() + 2) % 4 != 0 {
            body.push(0xF1);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&u16::try_from(body.len() + 2).unwrap().to_le_bytes());
        out.extend_from_slice(&leaf::LF_STRUCTURE.to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// A type stream of `records` (from 0x1000) with their hash buckets.
    fn stream(records: &[Vec<u8>], buckets: &[u32]) -> (Vec<u8>, Vec<u8>) {
        let bytes: Vec<u8> = records.concat();
        let mut header = Vec::new();
        for v in [
            VERSION_V80,
            size_of::<TpiHeader>() as u32,
            0x1000,
            0x1000 + records.len() as u32,
            bytes.len() as u32,
        ] {
            header.extend_from_slice(&v.to_le_bytes());
        }
        header.extend_from_slice(&1u16.to_le_bytes()); // hash stream
        header.extend_from_slice(&SN_NIL.to_le_bytes());
        for v in [
            HASH_KEY_SIZE,
            BUCKETS,
            0,
            4 * buckets.len() as u32,
            0,
            0,
            0,
            0,
        ] {
            header.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(header.len(), size_of::<TpiHeader>());
        header.extend_from_slice(&bytes);
        let hash: Vec<u8> = buckets.iter().flat_map(|b| b.to_le_bytes()).collect();
        (header, hash)
    }

    /// A type stream of `records` (from 0x1000), its hash stream (number
    /// 1) holding only `index`'s (type index, offset) pairs.
    fn indexed(records: &[Vec<u8>], index: &[(u32, u32)]) -> (Vec<u8>, Vec<u8>) {
        let bytes: Vec<u8> = records.concat();
        let mut header = Vec::new();
        for v in [
            VERSION_V80,
            size_of::<TpiHeader>() as u32,
            0x1000,
            0x1000 + records.len() as u32,
            bytes.len() as u32,
        ] {
            header.extend_from_slice(&v.to_le_bytes());
        }
        header.extend_from_slice(&1u16.to_le_bytes());
        header.extend_from_slice(&SN_NIL.to_le_bytes());
        let len = 8 * index.len() as u32;
        for v in [HASH_KEY_SIZE, BUCKETS, 0, 0, 0, len, 0, 0] {
            header.extend_from_slice(&v.to_le_bytes());
        }
        header.extend_from_slice(&bytes);
        let hash = index
            .iter()
            .flat_map(|&(ti, off)| ti.to_le_bytes().into_iter().chain(off.to_le_bytes()))
            .collect();
        (header, hash)
    }

    /// Every record's offset, found in parts at once (a stream of more
    /// than 8 MB), is what one walk finds: with the index right, wrong
    /// (an offset off by 4, or a record's offset given to the next), out of
    /// order, and with the stream cut short mid-record.
    #[test]
    fn offsets_in_parts_are_one_walks() {
        let name = "N".repeat(90);
        let records: Vec<Vec<u8>> = (0..100_000)
            .map(|i| structure(&format!("{name}{i}"), "", 4, false))
            .collect();
        let mut index = Vec::new();
        let mut at = 0u32;
        for (i, r) in records.iter().enumerate() {
            if i % 80 == 0 {
                index.push((0x1000 + i as u32, at));
            }
            at += r.len() as u32;
        }
        assert!(at > 9 << 20);
        let mut off_by_four = index.clone();
        off_by_four[600].1 += 4;
        let mut next_records = index.clone();
        next_records[300].0 += 1;
        let mut reversed = index.clone();
        reversed.reverse();
        for (case, index) in [
            index.clone(),
            off_by_four,
            next_records,
            reversed,
            Vec::new(),
        ]
        .iter()
        .enumerate()
        {
            let (whole, hash) = indexed(&records, index);
            for cut in [0, 7] {
                let mut tpi = whole[..whole.len() - cut].to_vec();
                // (The header's count of record bytes, cut too.)
                let n = u32::try_from(tpi.len() - 56).unwrap();
                tpi[16..20].copy_from_slice(&n.to_le_bytes());
                let s = TypeStream::parse(StreamData::Borrowed(&tpi), StreamData::Borrowed(&hash))
                    .unwrap();
                let want = s.walk_offsets();
                assert_eq!(want.len(), records.len(), "case {case}, cut {cut}");
                assert_eq!(s.build_offsets(), &want[..], "case {case}, cut {cut}");
                if case == 0 && cut == 0 && turbonop_par::threads() > 1 {
                    assert!(s.offsets_in_parallel().is_some());
                }
            }
        }
    }

    /// Records read lazily (a few KB of a stream at a time) are the
    /// records read from the whole stream: with an index (in a fragmented
    /// stream), without one, and with a hostile one (out of order: no
    /// index).
    #[test]
    fn lazy_records_are_the_records() {
        let records: Vec<Vec<u8>> = (0..300)
            .map(|i| structure(&format!("S{i}"), &format!(".?AUS{i}@@"), i as u16, false))
            .collect();
        let mut offsets = Vec::new();
        let mut at = 0u32;
        for (i, r) in records.iter().enumerate() {
            if i % 37 == 0 {
                offsets.push((0x1000 + i as u32, at));
            }
            at += r.len() as u32;
        }
        let mut shuffled = offsets.clone();
        shuffled.reverse();
        for index in [offsets.clone(), Vec::new(), shuffled] {
            let (tpi, hash) = indexed(&records, &index);
            // (Stream 1, the hash stream, is laid out backwards.)
            let file = crate::msf::tests::build(&[&tpi, &hash]);
            let msf = Msf::parse(&file).unwrap();
            let lazy = LazyTypeStream::new(&msf, 0).unwrap();
            let whole =
                TypeStream::parse(msf.stream(0).unwrap(), StreamData::Borrowed(&[])).unwrap();
            for ti in 0x1000..0x1000 + 300 {
                let want = whole
                    .record(TypeIndex(ti))
                    .map(|r| (r.kind, r.data.to_vec()));
                let got = lazy.with_record(TypeIndex(ti), |r| (r.kind, r.data.to_vec()));
                assert_eq!(got, want, "{ti:#x}");
            }
            for ti in [0, 0xFFF, 0x1000 + 300, u32::MAX] {
                assert!(lazy.with_record(TypeIndex(ti), |_| ()).is_none());
            }
        }
        // Truncated: no record, no panic.
        let (tpi, hash) = indexed(&records, &offsets);
        let file = crate::msf::tests::build(&[&tpi[..tpi.len() / 2], &hash]);
        let msf = Msf::parse(&file).unwrap();
        let lazy = LazyTypeStream::new(&msf, 0).unwrap();
        assert!(lazy.with_record(TypeIndex(0x1000 + 299), |_| ()).is_none());
        assert!(LazyTypeStream::new(&msf, 7).is_err());
    }

    /// Records packed in parts at once are those packed in one walk, from
    /// a fragmented stream (records crossing blocks, copied): with the
    /// index right, wrong (an offset off by 4, a record's offset given to
    /// the next), out of order, none, and with the stream cut short.
    #[test]
    fn records_packed_in_parts_are_one_walks() {
        let records: Vec<Vec<u8>> = (0..300)
            .map(|i| structure(&format!("S{i}"), &format!(".?AUS{i}@@"), i as u16, false))
            .collect();
        let mut index = Vec::new();
        let mut at = 0u32;
        for (i, r) in records.iter().enumerate() {
            if i % 37 == 0 {
                index.push((0x1000 + i as u32, at));
            }
            at += r.len() as u32;
        }
        let mut off_by_four = index.clone();
        off_by_four[3].1 += 4;
        let mut next_records = index.clone();
        next_records[2].0 += 1;
        let mut reversed = index.clone();
        reversed.reverse();
        let ordered = index.clone();
        for (case, index) in [ordered, off_by_four, next_records, reversed, Vec::new()]
            .iter()
            .enumerate()
        {
            for cut in [0, 7] {
                let (whole, hash) = indexed(&records, index);
                let mut tpi = whole[..whole.len() - cut].to_vec();
                let n = u32::try_from(tpi.len() - 56).unwrap();
                tpi[16..20].copy_from_slice(&n.to_le_bytes());
                // (The hash stream is stream 0; the records', stream 1,
                // fragmented.)
                tpi[20..22].copy_from_slice(&0u16.to_le_bytes());
                let file = crate::msf::tests::build(&[&hash, &tpi]);
                let msf = Msf::parse(&file).unwrap();
                let mut one = Packer::default();
                walk_whole(&msf, 1, |r| one.take(r)).unwrap();
                assert!(
                    one.out
                        .offsets
                        .iter()
                        .any(|o| o & PackedRecords::COPIED != 0),
                    "case {case}: no record crosses blocks"
                );
                let parts = packed_in_parallel(&msf, 1, 64).unwrap();
                if let Some((out, large)) = &parts {
                    assert!(!large);
                    assert_eq!(out.offsets, one.out.offsets, "case {case}, cut {cut}");
                    assert_eq!(out.copies, one.out.copies, "case {case}, cut {cut}");
                }
                if case == 0 && turbonop_par::threads() > 1 {
                    assert!(parts.is_some(), "cut {cut}");
                }
                if case == 1 || case == 2 {
                    assert!(parts.is_none(), "case {case}");
                }
                let packed = whole_records_packed(&msf, 1).unwrap();
                assert_eq!(packed.offsets, one.out.offsets);
            }
        }
    }

    /// A stream whose first type index is the last there is: iterating
    /// its records ends at the last index, not past it.
    #[test]
    fn records_end_at_the_last_type_index() {
        let records = [
            structure("A", ".?AUA@@", 4, false),
            structure("B", ".?AUB@@", 4, false),
        ];
        let (mut tpi, hash) = stream(&records, &[1, 2]);
        tpi[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        let types =
            TypeStream::parse(StreamData::Borrowed(&tpi), StreamData::Borrowed(&hash)).unwrap();
        let indexes: Vec<TypeIndex> = types.iter().map(|(ti, _)| ti).collect();
        assert_eq!(indexes, [TypeIndex(u32::MAX)]);
    }

    /// Hash values past the last type index there is name no type.
    #[test]
    fn hash_values_past_the_last_type_index_name_none() {
        let records = [
            structure("A", ".?AUA@@", 4, false),
            structure("B", ".?AUB@@", 4, false),
        ];
        let bucket = hash_v1(b"B") % BUCKETS;
        let (mut tpi, hash) = stream(&records, &[bucket, bucket]);
        tpi[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        let types =
            TypeStream::parse(StreamData::Borrowed(&tpi), StreamData::Borrowed(&hash)).unwrap();
        assert!(!types.bucket_for_name(b"B").contains(&0));
        assert!(types.bucket_for_name(b"B").contains(&u32::MAX));
    }

    /// A header and records whose sizes sum past what a 32-bit target's
    /// `usize` holds are a truncated stream (not an overflow).
    #[test]
    fn records_past_32_bits_are_truncated() {
        let (mut tpi, hash) = stream(&[structure("A", "", 4, false)], &[1]);
        tpi[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        tpi[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(
            TypeStream::parse(StreamData::Borrowed(&tpi), StreamData::Borrowed(&hash)).is_err()
        );
    }

    #[test]
    fn forward_references_resolve_through_either_bucket() {
        let bucket = |s: &str| hash_v1(s.as_bytes()) % BUCKETS;
        // A definition hashed by its name (unscoped types are), and one
        // hashed by its unique name; forward references hash by contents
        // (here, bucket 7).
        let records = [
            structure("Plain", ".?AUPlain@@", 0, true),
            structure("Plain", ".?AUPlain@@", 125, false),
            structure("Scoped", ".?AUScoped@x@@", 0, true),
            structure("Scoped", ".?AUScoped@x@@", 16, false),
        ];
        let buckets = [7, bucket("Plain"), 7, bucket(".?AUScoped@x@@")];
        let (tpi, hash) = stream(&records, &buckets);
        let types =
            TypeStream::parse(StreamData::Borrowed(&tpi), StreamData::Borrowed(&hash)).unwrap();
        assert_eq!(types.resolve_forward(TypeIndex(0x1000)), TypeIndex(0x1001));
        assert_eq!(types.resolve_forward(TypeIndex(0x1002)), TypeIndex(0x1003));
        // Definitions and non-UDTs resolve to themselves.
        assert_eq!(types.resolve_forward(TypeIndex(0x1001)), TypeIndex(0x1001));
        assert_eq!(types.resolve_forward(TypeIndex(0x0074)), TypeIndex(0x0074));
        // A forward reference with no definition stays.
        let (tpi, hash) = stream(&records[..1], &buckets[..1]);
        let types =
            TypeStream::parse(StreamData::Borrowed(&tpi), StreamData::Borrowed(&hash)).unwrap();
        assert_eq!(types.resolve_forward(TypeIndex(0x1000)), TypeIndex(0x1000));
    }

    /// A header's counts (of types, of hash buckets) bound nothing that is
    /// allocated; hash values out of range, and a stream with no index, are
    /// handled; lookups stay fast.
    #[test]
    fn hostile_headers_and_hashes() {
        let n = 20_000;
        let records: Vec<Vec<u8>> = (0..n)
            .map(|i| structure(&format!("T{i}"), &format!(".?AUT{i}@@"), 4, false))
            .collect();
        // Hash values: many equal to the bucket count (out of range), the
        // rest in range.
        let buckets: Vec<u32> = (0..n as u32)
            .map(|i| if i % 2 == 0 { BUCKETS } else { i % BUCKETS })
            .collect();
        let (mut tpi, hash) = stream(&records, &buckets);
        // As is: values equal to the bucket count.
        let types =
            TypeStream::parse(StreamData::Borrowed(&tpi), StreamData::Borrowed(&hash)).unwrap();
        assert!(types.find_udt("T7").is_some());
        // Type index end: 4 billion; hash buckets: 4 billion.
        tpi[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        tpi[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        let types =
            TypeStream::parse(StreamData::Borrowed(&tpi), StreamData::Borrowed(&hash)).unwrap();
        let _ = types.bucket_for_name(b"T7");
        let _ = types.find_udt("T7");
        // No index offsets: each lookup of a late record would walk them all.
        let start = std::time::Instant::now();
        for i in (0..n as u32).rev() {
            assert!(types.record(TypeIndex(0x1000 + i)).is_some());
        }
        assert!(types.record(TypeIndex(0x1000 + n as u32)).is_none());
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
        assert!(types.build_offsets().len() == n);
    }
}
