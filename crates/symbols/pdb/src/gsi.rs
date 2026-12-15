//! The global (GSI) and public (PSI) symbol hash tables.
//!
//! Both index records in the symbol record stream by name: 4096 buckets,
//! keyed by `hash_v1(name) % 4096`. The publics stream adds an address map:
//! the public symbols sorted by section and offset.

use turbonop_core::{Error, ErrorKind, I32Le, Reader, Result, U32Le, pod, read_at};

use crate::hash::hash_v1;
use turbonop_codeview::symbols::{Symbol, SymbolRecord};

/// How many buckets a table has.
pub const BUCKETS: usize = 4096;
/// A table's signature, in its header.
pub const GSI_SIGNATURE: u32 = 0xFFFF_FFFF;
/// A table's version, in its header.
pub const GSI_V70: u32 = crate::VERSION_TAG + 19_990_810;
/// The size of a record as the buckets' offsets count them: as in the
/// memory of a 32-bit program.
pub const COUNTED_RECORD: u32 = 12;

/// The bitmap of non-empty buckets: one bit for each, and one more, in
/// 32-bit words.
const BITMAP_WORDS: usize = (BUCKETS + 1).div_ceil(u32::BITS as usize);

pod! {
    /// A symbol hash's header: its signature and version, and the sizes
    /// of its records and buckets.
    #[derive(Debug)]
    pub struct GsiHeader {
        pub signature: U32Le,
        pub version: U32Le,
        pub records_size: U32Le,
        pub buckets_size: U32Le,
    }

    /// A hash record: the offset (plus one) of a symbol in the record stream.
    #[derive(Debug)]
    pub struct HashRecord {
        pub offset: I32Le,
        pub cref: I32Le,
    }

    /// The publics stream's header: the sizes of its hash, address map
    /// and incremental-link thunk table, then the hash follows.
    #[derive(Debug)]
    pub struct PsiHeader {
        pub sym_hash_size: U32Le,
        pub addr_map_size: U32Le,
        pub num_thunks: U32Le,
        pub size_of_thunk: U32Le,
        pub isect_thunk_table: turbonop_core::U16Le,
        pub padding: turbonop_core::U16Le,
        pub off_thunk_table: U32Le,
        pub num_sections: U32Le,
    }
}

/// A name-to-symbol hash table over the symbol record stream.
#[derive(Debug)]
pub struct SymbolHash<'s> {
    records: &'s [HashRecord],
    /// For each bucket, the index of its first record (`records.len()` if
    /// empty), plus a sentinel.
    starts: Vec<u32>,
}

impl<'s> SymbolHash<'s> {
    /// The hash in `data`. An empty stream, or a header with no records
    /// and no buckets (link.exe's globals, when no module has any), is an
    /// empty hash.
    pub fn parse(data: &'s [u8]) -> Result<Self> {
        let empty = || Self {
            records: &[],
            starts: vec![0; BUCKETS + 1],
        };
        if data.is_empty() {
            return Ok(empty());
        }
        let header: &GsiHeader = read_at(data, 0)?;
        if header.signature.get() != GSI_SIGNATURE || header.version.get() != GSI_V70 {
            return Err(Error::new(ErrorKind::Unsupported, 0, "GSI hash version"));
        }
        let mut r = Reader::new(data);
        r.skip(size_of::<GsiHeader>())?;
        let records: &[HashRecord] =
            r.read_slice(header.records_size.get() as usize / size_of::<HashRecord>())?;
        let buckets = r.bytes(header.buckets_size.get() as usize)?;
        if records.is_empty() && buckets.is_empty() {
            return Ok(empty());
        }
        // A bitmap of non-empty buckets (4097 bits, padded to u32s), then
        // one offset per non-empty bucket. Offsets count 12-byte in-memory
        // records, so divide by 12 to get an index.
        let mut bucket_reader = Reader::new(buckets);
        let bitmap: &[U32Le] = bucket_reader.read_slice(BITMAP_WORDS)?;
        let present = |b: usize| bitmap[b / 32].get() & (1 << (b % 32)) != 0;
        let mut starts = vec![records.len() as u32; BUCKETS + 1];
        for b in (0..BUCKETS).filter(|&b| present(b)) {
            starts[b] = bucket_reader.u32_le()? / COUNTED_RECORD;
        }
        // Empty buckets start where the next non-empty one does.
        for b in (0..BUCKETS).rev() {
            if !present(b) {
                starts[b] = starts[b + 1];
            }
        }
        Ok(Self { records, starts })
    }

    /// The hash's records, bucket by bucket.
    pub fn records(&self) -> &'s [HashRecord] {
        self.records
    }

    /// Each bucket's first record's index (`records().len()` past the
    /// last), and a sentinel: 4097 of them.
    pub fn starts(&self) -> &[u32] {
        &self.starts
    }

    /// Offsets (into the symbol record stream) of the symbols in `name`'s
    /// bucket. (A record whose offset is zero or less names none.)
    pub fn bucket(&self, name: &[u8]) -> impl Iterator<Item = u32> + '_ {
        let b = hash_v1(name) as usize % BUCKETS;
        let (s, e) = (self.starts[b] as usize, self.starts[b + 1] as usize);
        self.records
            .get(s..e.min(self.records.len()))
            .unwrap_or(&[])
            .iter()
            .filter_map(|r| u32::try_from(r.offset.get()).ok()?.checked_sub(1))
    }
}

/// The publics stream: a name hash and an address map.
#[derive(Debug)]
pub struct PublicsStream<'s> {
    pub header: &'s PsiHeader,
    pub hash: SymbolHash<'s>,
    address_map: &'s [U32Le],
}

impl<'s> PublicsStream<'s> {
    /// The publics stream `data`: its header, hash and address map.
    pub fn parse(data: &'s [u8]) -> Result<Self> {
        let header: &PsiHeader = read_at(data, 0)?;
        let hash_start = size_of::<PsiHeader>();
        let truncated = || Error::new(ErrorKind::Truncated, 0, "PSI");
        let hash_end = hash_start
            .checked_add(header.sym_hash_size.get() as usize)
            .ok_or_else(truncated)?;
        let hash = SymbolHash::parse(data.get(hash_start..hash_end).ok_or_else(truncated)?)?;
        let address_map = turbonop_core::read_slice_at(
            data,
            hash_end as u64,
            u64::from(header.addr_map_size.get()) / size_of::<U32Le>() as u64,
        )?;
        Ok(Self {
            header,
            hash,
            address_map,
        })
    }

    /// Offsets of the public symbols, sorted by address.
    pub fn address_map(&self) -> &'s [U32Le] {
        self.address_map
    }
}

/// Looks up a public symbol by `section:offset`: the nearest public at or
/// before the address. `records` is the symbol record stream.
pub fn public_at<'r>(
    publics: &PublicsStream<'_>,
    records: &'r [u8],
    section: u16,
    offset: u32,
) -> Option<(SymbolRecord<'r>, u32)> {
    let key = |off: &U32Le| -> Option<(u16, u32)> {
        match symbol_at(records, off.get())?.parse().ok()? {
            Symbol::Public {
                segment, offset, ..
            } => Some((segment, offset)),
            _ => None,
        }
    };
    let map = publics.address_map();
    let i = map.partition_point(|o| key(o).is_some_and(|k| k <= (section, offset)));
    let off = map.get(i.checked_sub(1)?)?;
    let (seg, start) = key(off)?;
    (seg == section)
        .then(|| (symbol_at(records, off.get()), offset - start))
        .and_then(|(s, d)| Some((s?, d)))
}

/// The symbol record at `offset` in a record stream.
pub fn symbol_at(records: &[u8], offset: u32) -> Option<SymbolRecord<'_>> {
    turbonop_codeview::symbols::SymbolIter::new(records.get(offset as usize..)?, offset).next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_stream_is_an_empty_hash() {
        let hash = SymbolHash::parse(&[]).unwrap();
        assert!(hash.records().is_empty());
        assert_eq!(hash.starts().len(), BUCKETS + 1);
        assert_eq!(hash.bucket(b"main").count(), 0);
    }

    #[test]
    fn a_header_alone_is_an_empty_hash() {
        let mut data = Vec::new();
        data.extend_from_slice(&GSI_SIGNATURE.to_le_bytes());
        data.extend_from_slice(&GSI_V70.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        let hash = SymbolHash::parse(&data).unwrap();
        assert!(hash.records().is_empty());
        assert_eq!(hash.bucket(b"main").count(), 0);
    }

    /// A hash whose one record, in `name`'s bucket, has offset `offset`.
    fn hash_of_one(name: &[u8], offset: i32) -> Vec<u8> {
        let bitmap_words = BITMAP_WORDS;
        let mut data = Vec::new();
        data.extend_from_slice(&GSI_SIGNATURE.to_le_bytes());
        data.extend_from_slice(&GSI_V70.to_le_bytes());
        data.extend_from_slice(&8u32.to_le_bytes());
        data.extend_from_slice(&u32::try_from(bitmap_words * 4 + 4).unwrap().to_le_bytes());
        data.extend_from_slice(&offset.to_le_bytes());
        data.extend_from_slice(&1i32.to_le_bytes());
        let bucket = hash_v1(name) as usize % BUCKETS;
        let mut bitmap = vec![0u32; bitmap_words];
        bitmap[bucket / 32] |= 1 << (bucket % 32);
        for word in bitmap {
            data.extend_from_slice(&word.to_le_bytes());
        }
        data.extend_from_slice(&0u32.to_le_bytes());
        data
    }

    /// A record's offset (one past it in the record stream) that is zero
    /// or negative names no record.
    #[test]
    fn a_record_offset_of_zero_or_less_names_none() {
        for offset in [i32::MIN, -1, 0] {
            let data = hash_of_one(b"main", offset);
            let hash = SymbolHash::parse(&data).unwrap();
            assert_eq!(hash.records().len(), 1);
            assert_eq!(hash.bucket(b"main").count(), 0, "{offset}");
        }
        let data = hash_of_one(b"main", 5);
        let hash = SymbolHash::parse(&data).unwrap();
        assert_eq!(hash.bucket(b"main").collect::<Vec<_>>(), [4]);
    }

    /// A symbol hash's size past what a 32-bit target's `usize` holds
    /// is a truncated stream (not an overflow).
    #[test]
    fn a_publics_hash_past_32_bits_is_truncated() {
        let mut data = vec![0u8; size_of::<PsiHeader>()];
        data[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(PublicsStream::parse(&data).is_err());
    }
}
