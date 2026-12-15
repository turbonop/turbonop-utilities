//! The kept records made: each copied, padded, its indices the new ones.

use super::merged::{IndexMap, RecordsOut, Stream, TypeTags, tag_hash};
use super::records::{kind_of, object_record_len, source_index_at};
use super::{Place, Source, Winner, winner_record};
use crate::msf::TooLarge;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};
use turbonop_codeview::type_refs::{self, Ref};
use turbonop_codeview::types::leaf;

/// The first padding byte (`LF_PAD0`): one so many bytes before a record's
/// end is so much more.
#[allow(clippy::cast_possible_truncation)]
const PAD: u8 = leaf::LF_PAD0 as u8;

/// The most bytes a TPI's or IPI's records may be: with their header, a
/// stream under 4 GB (a stream's length is a `u32`, and `u32::MAX` says
/// that it is nil).
pub const MOST_RECORD_BYTES: u64 =
    u32::MAX as u64 - 1 - size_of::<turbonop_pdb::tpi::TpiHeader>() as u64;

/// Where each of records of `sizes` is, one after another, and their
/// length; an error if they are more than [`MOST_RECORD_BYTES`] (`what`
/// they are, "type" or "id", for it).
fn offsets_of(sizes: &[u32], what: &str) -> Result<(Vec<u32>, u32), TooLarge> {
    let mut offsets = Vec::with_capacity(sizes.len());
    let mut at = 0u64;
    for &z in sizes {
        // (Truncated past 4 GB: then refused, below.)
        #[allow(clippy::cast_possible_truncation)]
        offsets.push(at as u32);
        at += u64::from(z);
    }
    let total = u32::try_from(at)
        .ok()
        .filter(|_| at <= MOST_RECORD_BYTES)
        .ok_or_else(|| {
            TooLarge(format!(
                "its {what} records are {at} bytes, more than the {MOST_RECORD_BYTES} a stream holds"
            ))
        })?;
    Ok((offsets, total))
}

/// Makes records: what their sources are, and their new indices.
pub(super) struct Writer<'x> {
    pub sources: &'x [&'x Source<'x>],
    pub maps: &'x [IndexMap],
}

impl Writer<'_> {
    /// Whether source `s` is a known one: its records are written already.
    fn is_known(&self, s: u32) -> bool {
        matches!(self.sources[s as usize], Source::Known { .. })
    }

    /// How many of `list` a known source has.
    pub fn known_count(&self, list: &[Winner]) -> u32 {
        crate::n32(
            turbonop_par::map_chunks(list, 1 << 16, |part| {
                vec![
                    part.iter()
                        .filter(|w| self.is_known(w.place.source))
                        .count(),
                ]
            })
            .into_iter()
            .sum::<usize>(),
        )
    }

    /// The record of `p` made into `dst`, its padded length: its hash.
    fn make(&self, p: &Place, dst: &mut [u8], refs: &mut Vec<Ref>) -> u32 {
        let r = winner_record(self.sources, p);
        dst[..r.len()].copy_from_slice(r);
        // Padding (LF_PAD3, LF_PAD2, LF_PAD1), and the length.
        let n = dst.len();
        let pad = n - r.len();
        for (q, b) in dst[r.len()..].iter_mut().enumerate() {
            *b = PAD + u8::try_from(pad - q).expect("small");
        }
        let len = u16::try_from(n - 2).expect("a length its source's record could have");
        dst[..2].copy_from_slice(&len.to_le_bytes());
        let kind = kind_of(r);
        refs.clear();
        if type_refs::refs(kind, &r[4..], refs).is_ok() {
            let map = &self.maps[p.source as usize];
            for f in refs.iter() {
                let o = 4 + f.offset as usize;
                let ti = source_index_at(dst, o);
                let id = match self.sources[p.source as usize] {
                    Source::Object(_) | Source::Prefixed { .. } => false,
                    Source::Pdb { .. } | Source::Known { .. } => f.id,
                };
                dst[o..o + 4].copy_from_slice(&map.map(ti, id).to_le_bytes());
            }
        }
        crate::streams::type_hash(dst)
    }

    /// The type winners' records (`list`), and their tags' names' hashes:
    /// given to `out` as they're made, if there is one, not held.
    pub fn types(
        &self,
        list: &[Winner],
        out: Option<&dyn RecordsOut>,
    ) -> Result<(Stream, TypeTags), TooLarge> {
        let placed = Placed::new(self, list, "type")?;
        let tags = TagRuns(Some(Mutex::default()));
        let (records, hashes) = match out {
            Some(out) => (Vec::new(), placed.make_into(self, out, &tags)),
            None => placed.make(self, &tags),
        };
        let tags = tags.table(placed.places.len());
        Ok((placed.stream(records, hashes), tags))
    }

    /// The id winners' records (`list`).
    pub fn ids(&self, list: &[Winner]) -> Result<Stream, TooLarge> {
        let placed = Placed::new(self, list, "id")?;
        let (records, hashes) = placed.make(self, &TagRuns(None));
        Ok(placed.stream(records, hashes))
    }
}

/// The tags' names' hashes, if they're wanted, in runs of records as they're
/// made on each thread ([`TypeTags::from_runs`]).
struct TagRuns(Option<Mutex<Vec<TagRun>>>);

/// Records that are tags, each with its name's hash, in order.
type TagRun = Vec<(u32, u128)>;

impl TagRuns {
    /// Record `k`'s tag's name's hash, if it is a tag, added to `found`.
    fn look(&self, k: usize, record: &[u8], found: &mut TagRun) {
        if self.0.is_some()
            && let Some(t) = tag_hash(record)
        {
            found.push((crate::n32(k), t));
        }
    }

    /// A run of records' added.
    fn add(&self, run: TagRun) {
        if let Some(runs) = &self.0
            && !run.is_empty()
        {
            runs.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(run);
        }
    }

    /// The table of them, for `n` records.
    fn table(self, n: usize) -> TypeTags {
        let runs = self.0.map(Mutex::into_inner);
        let runs = runs.map(|r| r.unwrap_or_else(PoisonError::into_inner));
        TypeTags::from_runs(n, runs.unwrap_or_default())
    }
}

/// Where a stream's records go.
struct Placed {
    /// Each record's source's.
    places: Vec<Place>,
    /// Each one's padded size, and its offset.
    sizes: Vec<u32>,
    offsets: Vec<u32>,
    /// All their bytes.
    total: u32,
}

impl Placed {
    /// The records of `list`, but a known source's, one after another
    /// (`what` they are: "type" or "id"); an error if they are more than
    /// [`MOST_RECORD_BYTES`]. (Found on every core: each size read from its
    /// source's record.)
    fn new(writer: &Writer<'_>, list: &[Winner], what: &str) -> Result<Placed, TooLarge> {
        let places: Vec<Place> = turbonop_par::map_chunks(list, 1 << 16, |part| {
            let mut out = Vec::with_capacity(part.len());
            let places = part.iter().map(|w| w.place);
            out.extend(places.filter(|p| !writer.is_known(p.source)));
            out
        });
        // (An object's records' lengths from where each starts, their
        // bytes not read: they're read once, as they're made.)
        let sizes: Vec<u32> = turbonop_par::map(&places, 1 << 14, |p| {
            let source = writer.sources[p.source as usize];
            let len = match source {
                Source::Object(_) | Source::Prefixed { .. } => {
                    object_record_len(source, p.index as usize).expect("a winner's record")
                }
                _ => winner_record(writer.sources, p).len(),
            };
            crate::n32(padded(len))
        });
        let (offsets, total) = offsets_of(&sizes, what)?;
        Ok(Placed {
            places,
            sizes,
            offsets,
            total,
        })
    }

    /// The records made, held, and their hashes; their tags' added to
    /// `tags`.
    fn make(&self, writer: &Writer<'_>, tags: &TagRuns) -> (Vec<u8>, Vec<u32>) {
        let n = self.places.len();
        let mut records = vec![0u8; self.total as usize];
        let mut hashes = vec![0u32; n];
        // Chunks of records, each given its part of the buffer.
        const CHUNK: usize = 2048;
        let mut parts: Vec<(usize, &mut [u8], &mut [u32])> = Vec::new();
        let mut rest: &mut [u8] = &mut records;
        let mut hrest: &mut [u32] = &mut hashes;
        let mut start = 0usize;
        while start < n {
            let end = (start + CHUNK).min(n);
            let bytes = self.offsets.get(end).map_or(self.total, |&o| o) - self.offsets[start];
            let (mine, tail) = rest.split_at_mut(bytes as usize);
            let (hm, htail) = hrest.split_at_mut(end - start);
            parts.push((start, mine, hm));
            rest = tail;
            hrest = htail;
            start = end;
        }
        turbonop_par::for_each_chunk_mut(&mut parts, 1, |ps| {
            let mut refs = Vec::new();
            let mut found = Vec::new();
            for (start, out, hs) in ps.iter_mut() {
                let mut at = 0usize;
                for (j, h) in hs.iter_mut().enumerate() {
                    let k = *start + j;
                    let size = self.sizes[k] as usize;
                    let dst = &mut out[at..at + size];
                    *h = writer.make(&self.places[k], dst, &mut refs);
                    tags.look(k, dst, &mut found);
                    at += size;
                }
            }
            tags.add(found);
        });
        drop(parts);
        (records, hashes)
    }

    /// The records made into `out`, and their hashes; their tags' added to
    /// `tags`.
    fn make_into(&self, writer: &Writer<'_>, out: &dyn RecordsOut, tags: &TagRuns) -> Vec<u32> {
        let n = self.places.len();
        // (Each run's records made where it is written: those
        // that cross its ends made whole apart, each hashed
        // (and its tag found) by the run it starts in.)
        let hashes: Vec<AtomicU32> = (0..n).map(|_| AtomicU32::new(0)).collect();
        out.records(self.total as usize, &self.offsets, &|from, dst| {
            let end = from + dst.len();
            let mut k = self
                .offsets
                .partition_point(|&o| o as usize <= from)
                .saturating_sub(1);
            let (mut refs, mut whole, mut found) = (Vec::new(), Vec::new(), Vec::new());
            while k < n && (self.offsets[k] as usize) < end {
                let (o, size) = (self.offsets[k] as usize, self.sizes[k] as usize);
                let h = if o >= from && o + size <= end {
                    let d = &mut dst[o - from..o - from + size];
                    let h = writer.make(&self.places[k], d, &mut refs);
                    tags.look(k, d, &mut found);
                    h
                } else {
                    whole.clear();
                    whole.resize(size, 0);
                    let h = writer.make(&self.places[k], &mut whole, &mut refs);
                    let (a, b) = (o.max(from), (o + size).min(end));
                    dst[a - from..b - from].copy_from_slice(&whole[a - o..b - o]);
                    if o >= from {
                        tags.look(k, &whole, &mut found);
                    }
                    h
                };
                if o >= from {
                    hashes[k].store(h, Ordering::Relaxed);
                }
                k += 1;
            }
            tags.add(found);
        });
        hashes.into_iter().map(AtomicU32::into_inner).collect()
    }

    /// The stream of the `records` (none, if they aren't held) and their
    /// `hashes`.
    fn stream(self, records: Vec<u8>, hashes: Vec<u32>) -> Stream {
        Stream {
            records,
            offsets: self.offsets,
            hashes,
            sources: self.places.iter().map(|p| p.source).collect(),
        }
    }
}

/// How many bytes a record of `len` bytes takes in a stream: padded to a
/// multiple of 4, but for the longest a record can be (its length 0xFFFF),
/// whose padded length its 16 bits couldn't say: as it is.
fn padded(len: usize) -> usize {
    const LONGEST: usize = 2 + u16::MAX as usize;
    if len == LONGEST {
        len
    } else {
        len.next_multiple_of(4)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records of more than [`MOST_RECORD_BYTES`] are too large for a type
    /// stream (theirs and their header under 4 GB); as many fit.
    #[test]
    fn type_records_fit_a_stream() {
        let most = u32::try_from(MOST_RECORD_BYTES).unwrap();
        let (offsets, total) = offsets_of(&[8, most - 16, 8], "type").unwrap();
        assert_eq!((offsets, total), (vec![0, 8, most - 8], most));
        assert!(offsets_of(&[8, most - 16, 12], "type").is_err());
        // (65,536 records of 65,536 bytes: 4 GB.)
        let Err(TooLarge(why)) = offsets_of(&vec![1 << 16; 1 << 16], "id") else {
            panic!("4 GB of records fit");
        };
        assert!(why.contains("id records are 4294967296 bytes"), "{why}");
    }
}
