//! A type stream's records whole, each with its length and kind, for a
//! program that takes all of them: walked in parts, at once.

use super::*;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tpi::tests::{indexed, structure};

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
}
