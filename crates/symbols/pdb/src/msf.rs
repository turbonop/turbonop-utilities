//! The Multi-Stream File (MSF) container.
//!
//! An MSF divides the file into fixed-size blocks. A directory lists, for
//! each numbered stream, its size and the blocks that hold it. Streams are
//! usually laid out contiguously by the linker; those are borrowed straight
//! from the file. Fragmented streams are gathered into an owned buffer.
//!
//! The file is its bytes (mapped), or a [`Source`] that reads them by range
//! as they are asked for (where nothing can be mapped: WebAssembly), whose
//! streams are read whole when asked for, one at a time: what a command
//! doesn't read of the file is never read.

use std::borrow::Cow;

use turbonop_core::{Error, ErrorKind, Result, Source, U32Le, pod, read_at, read_slice_at};

/// The file: its bytes, or a source that reads them by range.
#[derive(Clone, Copy)]
enum Bytes<'data> {
    Mapped(&'data [u8]),
    Read(&'data dyn Source),
}

impl std::fmt::Debug for Bytes<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Bytes::Mapped(d) => write!(f, "Mapped({} bytes)", d.len()),
            Bytes::Read(s) => write!(f, "Read({} bytes)", s.len()),
        }
    }
}

impl<'data> Bytes<'data> {
    fn len(&self) -> u64 {
        match self {
            Bytes::Mapped(d) => <[u8]>::len(d) as u64,
            Bytes::Read(s) => s.len(),
        }
    }

    /// `len` bytes at `offset`: borrowed from the mapped file, or read.
    fn get(&self, offset: u64, len: u64) -> Result<Cow<'data, [u8]>> {
        match *self {
            Bytes::Mapped(d) => turbonop_core::bytes_at(d, offset, len).map(Cow::Borrowed),
            Bytes::Read(s) => {
                let short = || Error::new(ErrorKind::Truncated, offset, "MSF block");
                if offset.checked_add(len).is_none_or(|end| end > s.len()) {
                    return Err(short());
                }
                let mut out = vec![0u8; usize::try_from(len).map_err(|_| short())?];
                if s.fill(offset, &mut out) {
                    Ok(Cow::Owned(out))
                } else {
                    Err(short())
                }
            }
        }
    }

    /// Fills `dest` with the bytes at `offset`.
    fn copy(&self, offset: u64, dest: &mut [u8]) -> Result<()> {
        match *self {
            Bytes::Mapped(d) => {
                dest.copy_from_slice(turbonop_core::bytes_at(d, offset, dest.len() as u64)?);
                Ok(())
            }
            Bytes::Read(s) => {
                if s.fill(offset, dest) {
                    Ok(())
                } else {
                    Err(Error::new(ErrorKind::Truncated, offset, "MSF block"))
                }
            }
        }
    }
}

/// The signature of an MSF 7.00 ("big MSF") file.
pub const MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

/// The start of the signature of an MSF 2.00 file (an old-format PDB,
/// which isn't read).
pub const OLD_MAGIC: &[u8] = b"Microsoft C/C++ program database 2.00";

pod! {
    /// The superblock: block 0, which says how the file is laid out.
    #[derive(Debug)]
    pub struct SuperBlock {
        /// [`MAGIC`].
        pub magic: [u8; 32],
        /// The size of each block (one of [`BLOCK_SIZES`]).
        pub block_size: U32Le,
        /// Which of the two free block maps is current (1 or 2).
        pub free_block_map_block: U32Le,
        /// How many blocks the file has.
        pub num_blocks: U32Le,
        /// The stream directory's size.
        pub num_directory_bytes: U32Le,
        /// Unused.
        pub unknown: U32Le,
        /// The block holding the list of the directory's blocks.
        pub block_map_addr: U32Le,
    }
}

/// A stream's size and its blocks (as a range of the directory).
#[derive(Clone, Copy, Debug)]
struct StreamEntry {
    size: u32,
    first_block: usize,
    block_count: usize,
}

/// A run of a stream's blocks that lie together in the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    /// Where the run starts in the stream.
    pub stream_offset: u64,
    /// Where it starts in the file.
    pub file_offset: u64,
    /// How many of the stream's bytes it holds.
    pub len: u64,
}

impl Run {
    /// Where the run ends in the stream.
    #[inline]
    pub fn stream_end(&self) -> u64 {
        self.stream_offset + self.len
    }
}

/// A parsed MSF file.
#[derive(Debug)]
pub struct Msf<'data> {
    data: Bytes<'data>,
    block_size: u32,
    directory: Cow<'data, [u8]>,
    /// Offset in `directory` of the first block index.
    blocks_start: usize,
    streams: Vec<Option<StreamEntry>>,
}

/// A stream's contents.
pub type StreamData<'data> = Cow<'data, [u8]>;

/// The stream index that means "no stream" (msf.h's `snNil`).
pub const SN_NIL: u16 = 0xFFFF;

/// The block (page) sizes an MSF may use.
pub const BLOCK_SIZES: [u32; 7] = [512, 1024, 2048, 4096, 8192, 16384, 32768];

/// The block sizes link.exe (14.52) writes a PDB in: its `/PDBPAGESIZE`'s.
pub const LINK_BLOCK_SIZES: [u32; 4] = [DEFAULT_BLOCK_SIZE, 8192, 16384, 32768];

/// The block size of link.exe's PDBs without `/PDBPAGESIZE`, and of its
/// stripped PDBs (`/PDBSTRIPPED`) whatever it says.
pub const DEFAULT_BLOCK_SIZE: u32 = 4096;

/// The most blocks an MSF file may have, of any block size: MSVC's MSF
/// numbers blocks below 2^20 and grows a file to at most one block fewer.
/// (link.exe 14.52 fails with LNK1140 a PDB that needs more, leaving it
/// at exactly this many blocks; DIA didn't open one of 1,153,063 blocks
/// of 8192 bytes, whose every stream was in order.) So a
/// file of 4096-byte blocks is at most 4,294,963,200 bytes, one of 8192
/// 8,589,926,400, of 16384 17,179,852,800 and of 32768 34,359,705,600
/// ([`max_file_len`]).
pub const MAX_BLOCKS: u32 = (1 << 20) - 1;

/// The longest an MSF file of blocks of `block_size` bytes may be:
/// [`MAX_BLOCKS`] of them.
pub const fn max_file_len(block_size: u32) -> u64 {
    MAX_BLOCKS as u64 * block_size as u64
}

/// The size the stream directory gives a nil stream: one that isn't there.
pub const NIL_STREAM_SIZE: u32 = u32::MAX;

/// The two free block maps' places in each interval of block-size blocks:
/// a map's blocks are 1 and 1 + block size, 1 + 2 * block size... (the
/// first map's) and 2, 2 + block size... (the second's). The superblock
/// names the map that is the file's.
pub const FREE_BLOCK_MAPS: [u32; 2] = [1, 2];

/// How many blocks start each interval of block-size blocks before its
/// data: the superblock's place (block 0, in the first) and the two free
/// block maps'.
pub const BLOCKS_BEFORE_DATA: u32 = 3;

/// The size of each of the directory's words: its stream count, each
/// stream's size, and each block number.
const DIRECTORY_WORD: usize = size_of::<U32Le>();

impl<'data> Msf<'data> {
    /// The MSF whose (mapped) bytes are `data`: its superblock and
    /// stream directory read.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Self::of(Bytes::Mapped(data))
    }

    /// The MSF a source reads (by range: a file not mapped).
    pub fn parse_source(source: &'data dyn Source) -> Result<Self> {
        Self::of(Bytes::Read(source))
    }

    /// The MSF of `data`: its superblock and stream directory read.
    fn of(data: Bytes<'data>) -> Result<Self> {
        let head = data.get(0, size_of::<SuperBlock>() as u64)?;
        let super_block: &SuperBlock = read_at(&head, 0)?;
        if &super_block.magic != MAGIC {
            return Err(Error::new(ErrorKind::BadMagic, 0, "MSF superblock"));
        }
        let block_size = super_block.block_size.get();
        if !BLOCK_SIZES.contains(&block_size) {
            return Err(Error::new(
                ErrorKind::Malformed,
                std::mem::offset_of!(SuperBlock, block_size) as u64,
                "MSF block size",
            ));
        }
        let directory_bytes = super_block.num_directory_bytes.get();
        // Each block of the file holds one stream's bytes, once: nothing
        // is larger than the file, and the streams together hold no more
        // blocks than it has. (A hostile block list that names one block
        // over and over could otherwise ask for gigabytes.)
        let file_blocks = data.len().div_ceil(u64::from(block_size));
        if u64::from(directory_bytes) > data.len() {
            return Err(Error::new(
                ErrorKind::Malformed,
                std::mem::offset_of!(SuperBlock, num_directory_bytes) as u64,
                "MSF directory larger than the file",
            ));
        }
        let directory_blocks = directory_bytes.div_ceil(block_size);
        let map_offset = u64::from(super_block.block_map_addr.get()) * u64::from(block_size);
        let list_bytes = data.get(
            map_offset,
            u64::from(directory_blocks) * DIRECTORY_WORD as u64,
        )?;
        let directory_block_list: &[U32Le] =
            read_slice_at(&list_bytes, 0, u64::from(directory_blocks))?;
        let directory = gather(data, block_size, directory_block_list, directory_bytes)?;

        let count = read_at::<U32Le>(&directory, 0)?.get() as usize;
        let sizes: &[U32Le] = read_slice_at(&directory, DIRECTORY_WORD as u64, count as u64)?;
        let mut streams = Vec::with_capacity(count);
        let blocks_start = DIRECTORY_WORD + count * DIRECTORY_WORD;
        let mut next = 0usize;
        for size in sizes {
            let size = size.get();
            if size == NIL_STREAM_SIZE {
                streams.push(None);
                continue;
            }
            let block_count = size.div_ceil(block_size) as usize;
            streams.push(Some(StreamEntry {
                size,
                first_block: next,
                block_count,
            }));
            // (Checked as it is summed: on a 32-bit target, the sum of
            // every stream's blocks could overflow.)
            next = next
                .checked_add(block_count)
                .filter(|&n| n as u64 <= file_blocks)
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::Malformed,
                        0,
                        "MSF streams hold more blocks than the file",
                    )
                })?;
        }
        // The block list must fit in the directory.
        read_slice_at::<U32Le>(&directory, blocks_start as u64, next as u64)?;
        Ok(Self {
            data,
            block_size,
            directory,
            blocks_start,
            streams,
        })
    }

    /// The size of the file's blocks.
    #[inline]
    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    /// The file's length in bytes.
    #[inline]
    pub fn file_len(&self) -> u64 {
        self.data.len()
    }

    /// How many streams the directory lists (nil ones too).
    #[inline]
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// The size of stream `index`, or `None` if it does not exist (or is nil).
    pub fn stream_size(&self, index: u32) -> Option<u32> {
        self.streams
            .get(index as usize)
            .copied()
            .flatten()
            .map(|s| s.size)
    }

    /// The blocks of stream `index`.
    pub fn stream_blocks(&self, index: u32) -> Option<&[U32Le]> {
        let s = self.streams.get(index as usize).copied().flatten()?;
        read_slice_at(
            &self.directory,
            (self.blocks_start + s.first_block * DIRECTORY_WORD) as u64,
            s.block_count as u64,
        )
        .ok()
    }

    /// Stream `index`'s blocks as runs that lie together in the file, in
    /// order, the last one cut at the stream's end.
    pub fn stream_runs(&self, index: u32) -> Option<Vec<Run>> {
        let size = u64::from(self.stream_size(index)?);
        let blocks = self.stream_blocks(index)?;
        let block_bytes = u64::from(self.block_size);
        let mut runs: Vec<Run> = Vec::new();
        for (i, b) in blocks.iter().enumerate() {
            let at = i as u64 * block_bytes;
            if at >= size {
                break;
            }
            let len = block_bytes.min(size - at);
            let file = u64::from(b.get()) * block_bytes;
            match runs.last_mut() {
                Some(r) if r.file_offset + r.len == file => r.len += len,
                _ => runs.push(Run {
                    stream_offset: at,
                    file_offset: file,
                    len,
                }),
            }
        }
        Some(runs)
    }

    /// `len` bytes of the file at `offset`: borrowed when it is mapped.
    pub fn file_bytes(&self, offset: u64, len: u64) -> Result<Cow<'data, [u8]>> {
        self.data.get(offset, len)
    }

    /// The contents of stream `index`: borrowed from the file if its blocks
    /// are contiguous, otherwise gathered into an owned buffer.
    pub fn stream(&self, index: u32) -> Result<StreamData<'data>> {
        let what = "MSF stream";
        let size = self.stream_size(index).ok_or(Error::new(
            ErrorKind::Malformed,
            u64::from(index),
            what,
        ))?;
        let blocks = self.stream_blocks(index).ok_or(Error::new(
            ErrorKind::Malformed,
            u64::from(index),
            what,
        ))?;
        gather(self.data, self.block_size, blocks, size)
    }

    /// Bytes `[from, to)` of stream `index` (fewer at its end), as
    /// [`Msf::stream`] would give them: borrowed if contiguous, else
    /// gathered (on every core, if large).
    pub fn stream_range(&self, index: u32, from: usize, to: usize) -> Result<StreamData<'data>> {
        let what = "MSF stream";
        let bad = || Error::new(ErrorKind::Malformed, u64::from(index), what);
        let size = self.stream_size(index).ok_or_else(bad)?;
        let blocks = self.stream_blocks(index).ok_or_else(bad)?;
        gather_range(self.data, self.block_size, blocks, size, from, to)
    }

    /// Like `stream`, but a missing or nil stream is empty.
    pub fn stream_or_empty(&self, index: u32) -> Result<StreamData<'data>> {
        if index == u32::from(SN_NIL) || self.stream_size(index).is_none() {
            return Ok(Cow::Borrowed(&[]));
        }
        self.stream(index)
    }

    /// `len` bytes of stream `index` from `offset` (fewer at its end), and
    /// nothing more of it: borrowed from the file if they are in one block
    /// (or contiguous blocks), else gathered.
    pub fn read(&self, index: u32, offset: u64, len: u64) -> Result<StreamData<'data>> {
        let what = "MSF stream";
        let bad = || Error::new(ErrorKind::Malformed, u64::from(index), what);
        let size = u64::from(self.stream_size(index).ok_or_else(bad)?);
        let blocks = self.stream_blocks(index).ok_or_else(bad)?;
        let end = offset.saturating_add(len).min(size);
        if offset >= end {
            return Ok(Cow::Borrowed(&[]));
        }
        let block_bytes = u64::from(self.block_size);
        let block = |at: u64| -> Result<u64> {
            let b = blocks
                .get(usize::try_from(at / block_bytes).map_err(|_| bad())?)
                .ok_or_else(bad)?;
            Ok(u64::from(b.get()) * block_bytes + at % block_bytes)
        };
        // Within one run of contiguous blocks: borrowed.
        let first = offset / block_bytes;
        let last = (end - 1) / block_bytes;
        let run = (first..last).all(|i| {
            let (a, b) = (blocks.get(i as usize), blocks.get(i as usize + 1));
            matches!((a, b), (Some(a), Some(b)) if b.get() == a.get().wrapping_add(1))
        });
        if run {
            return self.data.get(block(offset)?, end - offset);
        }
        let mut out = vec![0u8; usize::try_from(end - offset).map_err(|_| bad())?];
        let mut at = offset;
        while at < end {
            let take = (block_bytes - at % block_bytes).min(end - at);
            let d = usize::try_from(at - offset).map_err(|_| bad())?;
            self.data.copy(block(at)?, &mut out[d..d + take as usize])?;
            at += take;
        }
        Ok(Cow::Owned(out))
    }
}

/// Assembles `size` bytes from `blocks`, borrowing when they are contiguous.
fn gather<'data>(
    data: Bytes<'data>,
    block_size: u32,
    blocks: &[U32Le],
    size: u32,
) -> Result<StreamData<'data>> {
    gather_range(data, block_size, blocks, size, 0, size as usize)
}

/// Bytes `[from, to)` of the `size` bytes of `blocks` (fewer, if the
/// stream ends first), borrowing when they are contiguous. A stream with
/// fewer blocks than its size needs reads as the blocks it has.
fn gather_range<'data>(
    data: Bytes<'data>,
    block_size: u32,
    blocks: &[U32Le],
    size: u32,
    from: usize,
    to: usize,
) -> Result<StreamData<'data>> {
    let block_bytes = u64::from(block_size);
    let Some(first) = blocks.first() else {
        return Ok(Cow::Borrowed(&[]));
    };
    let contiguous = blocks
        .windows(2)
        .all(|w| w[1].get() == w[0].get().wrapping_add(1));
    if contiguous {
        let to = to.min(size as usize);
        let from = from.min(to);
        let start = u64::from(first.get()) * block_bytes + from as u64;
        return data.get(start, (to - from) as u64);
    }
    let block = block_bytes as usize;
    if block == 0 {
        return Ok(Cow::Borrowed(&[]));
    }
    let count = (size as usize).div_ceil(block).min(blocks.len());
    let blocks = &blocks[..count];
    let to = to.min(size as usize).min(count.saturating_mul(block));
    let from = from.min(to);
    let mut out = vec![0u8; to - from];
    // Copies the stream's bytes from offset `at` into `dest`: a block at a
    // time from the mapped file; from a source, each run of adjacent
    // blocks at once (a source's read is a call to make, not a copy).
    let read = matches!(data, Bytes::Read(_));
    let copy = |dest: &mut [u8], mut at: usize| -> Result<()> {
        let mut d = 0;
        while d < dest.len() {
            let (b, within) = (at / block, at % block);
            let mut take = (block - within).min(dest.len() - d);
            let src = u64::from(blocks[b].get()) * block_bytes + within as u64;
            if read {
                let mut next = b + 1;
                while d + take < dest.len()
                    && next < blocks.len()
                    && blocks[next].get() == blocks[next - 1].get().wrapping_add(1)
                {
                    take += block.min(dest.len() - d - take);
                    next += 1;
                }
            }
            data.copy(src, &mut dest[d..d + take])?;
            d += take;
            at += take;
        }
        Ok(())
    };
    // A large stream (a big program's types: hundreds of megabytes) is
    // copied by every core: the copy is bound by the page faults of
    // reading the mapped file, which run in parallel.
    const PARALLEL_COPY_MIN: usize = 8 << 20;
    // (A source reads one range at a time: no use in threads.)
    let threads = match data {
        Bytes::Mapped(_) => std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
        Bytes::Read(_) => 1,
    };
    if out.len() < PARALLEL_COPY_MIN || threads < 2 {
        copy(&mut out, from)?;
    } else {
        // (Parts of whole blocks, but for the first's start.)
        let per = out.len().div_ceil(threads).div_ceil(block) * block;
        std::thread::scope(|scope| {
            let handles: Vec<_> = out
                .chunks_mut(per)
                .enumerate()
                .map(|(k, d)| scope.spawn(move || copy(d, from + k * per)))
                .collect();
            handles
                .into_iter()
                .try_for_each(|h| h.join().unwrap_or(Ok(())))
        })?;
    }
    Ok(Cow::Owned(out))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds an MSF with the given streams. Stream 1 is deliberately
    /// fragmented (its blocks are written in reverse order).
    pub fn build(streams: &[&[u8]]) -> Vec<u8> {
        const BS: usize = 512;
        let mut blocks: Vec<Vec<u8>> = vec![vec![0; BS], vec![0; BS], vec![0; BS]]; // super, fpm1, fpm2
        let mut lists: Vec<Vec<u32>> = Vec::new();
        for (i, s) in streams.iter().enumerate() {
            let mut chunk_blocks: Vec<u32> = Vec::new();
            let chunks: Vec<&[u8]> = s.chunks(BS).collect();
            let order: Vec<usize> = if i == 1 {
                (0..chunks.len()).rev().collect()
            } else {
                (0..chunks.len()).collect()
            };
            let base = blocks.len();
            for _ in 0..chunks.len() {
                blocks.push(vec![0; BS]);
            }
            let mut assigned = vec![0u32; chunks.len()];
            for (slot, &c) in order.iter().enumerate() {
                assigned[c] = (base + slot) as u32;
                blocks[base + slot][..chunks[c].len()].copy_from_slice(chunks[c]);
            }
            chunk_blocks.extend(assigned);
            lists.push(chunk_blocks);
        }
        let mut dir = Vec::new();
        dir.extend_from_slice(&(streams.len() as u32).to_le_bytes());
        for s in streams {
            dir.extend_from_slice(&(s.len() as u32).to_le_bytes());
        }
        for l in &lists {
            for b in l {
                dir.extend_from_slice(&b.to_le_bytes());
            }
        }
        let dir_block = blocks.len() as u32;
        let mut d = vec![0; BS];
        d[..dir.len()].copy_from_slice(&dir);
        blocks.push(d);
        let map_block = blocks.len() as u32;
        let mut m = vec![0; BS];
        m[..4].copy_from_slice(&dir_block.to_le_bytes());
        blocks.push(m);
        let mut sb = vec![0u8; BS];
        sb[..32].copy_from_slice(MAGIC);
        sb[32..36].copy_from_slice(&(BS as u32).to_le_bytes());
        sb[36..40].copy_from_slice(&1u32.to_le_bytes());
        sb[40..44].copy_from_slice(&(blocks.len() as u32).to_le_bytes());
        sb[44..48].copy_from_slice(&(dir.len() as u32).to_le_bytes());
        sb[52..56].copy_from_slice(&map_block.to_le_bytes());
        blocks[0] = sb;
        blocks.concat()
    }

    #[test]
    fn streams_contiguous_and_fragmented() {
        let a: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let b: Vec<u8> = (0..1500u32).map(|i| (i * 7) as u8).collect();
        let file = build(&[&a, &b, &[]]);
        let msf = Msf::parse(&file).unwrap();
        assert_eq!(msf.stream_count(), 3);
        let s0 = msf.stream(0).unwrap();
        assert!(matches!(s0, Cow::Borrowed(_)));
        assert_eq!(&*s0, &a[..]);
        let s1 = msf.stream(1).unwrap();
        assert!(matches!(s1, Cow::Owned(_)));
        assert_eq!(&*s1, &b[..]);
        assert!(msf.stream(2).unwrap().is_empty());
        assert!(msf.stream(3).is_err());
    }

    /// Ranges of a stream: within a block, across contiguous ones
    /// (borrowed), across a fragmented stream's (gathered), clipped at its
    /// end, and nothing past it.
    #[test]
    fn ranges_of_streams() {
        let a: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let b: Vec<u8> = (0..1500u32).map(|i| (i * 7) as u8).collect();
        let file = build(&[&a, &b]);
        let msf = Msf::parse(&file).unwrap();
        for (index, data) in [(0u32, &a), (1, &b)] {
            for (at, len) in [
                (0u64, 10u64),
                (500, 30),
                (510, 4),
                (0, 1000),
                (300, 5000),
                (999, 1),
            ] {
                let got = msf.read(index, at, len).unwrap();
                let end = (at + len).min(data.len() as u64) as usize;
                assert_eq!(&*got, &data[at as usize..end], "{index} {at} {len}");
            }
            assert!(msf.read(index, 5000, 10).unwrap().is_empty());
            assert!(msf.read(index, u64::MAX, u64::MAX).unwrap().is_empty());
        }
        // Within one block of the fragmented stream: borrowed; across two
        // of its blocks: gathered.
        assert!(matches!(msf.read(1, 0, 100).unwrap(), Cow::Borrowed(_)));
        assert!(matches!(msf.read(1, 500, 30).unwrap(), Cow::Owned(_)));
        assert!(matches!(msf.read(0, 500, 30).unwrap(), Cow::Borrowed(_)));
        assert!(msf.read(9, 0, 1).is_err());
    }

    /// Read by range (a source, as where nothing is mapped): every stream,
    /// range, and read the same as from the bytes, fragmented or not.
    #[test]
    fn a_source_reads_as_the_bytes() {
        let a: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let b: Vec<u8> = (0..5000u32).map(|i| (i * 7) as u8).collect();
        let c: Vec<u8> = (0..3u32).map(|i| i as u8).collect();
        let file = build(&[&a, &b, &c]);
        let mapped = Msf::parse(&file).unwrap();
        let source: &dyn Source = &file;
        let read = Msf::parse_source(source).unwrap();
        assert_eq!(read.stream_count(), mapped.stream_count());
        for i in 0..mapped.stream_count() as u32 {
            assert_eq!(read.stream(i).unwrap(), mapped.stream(i).unwrap(), "{i}");
            for (from, to) in [(0, 10), (100, 2000), (511, 513), (4000, 9000)] {
                assert_eq!(
                    read.stream_range(i, from, to).unwrap(),
                    mapped.stream_range(i, from, to).unwrap(),
                    "{i}: {from}..{to}"
                );
            }
            for (at, len) in [(0, 1), (500, 30), (1000, 1100), (4990, 50)] {
                assert_eq!(
                    read.read(i, at, len).unwrap(),
                    mapped.read(i, at, len).unwrap(),
                    "{i}: {at}+{len}"
                );
            }
        }
        // (A truncated source fails as the bytes do.)
        let short = file[..file.len() - 600].to_vec();
        let short: &dyn Source = &short;
        assert_eq!(
            Msf::parse_source(short).is_err(),
            Msf::parse(&file[..file.len() - 600]).is_err()
        );
    }

    #[test]
    fn nothing_larger_than_the_file() {
        let a = [1u8; 600];
        let file = build(&[&a]);
        assert!(Msf::parse(&file).is_ok());
        let u32_at = |f: &[u8], at: usize| u32::from_le_bytes(f[at..at + 4].try_into().unwrap());
        let map = u32_at(&file, 52) as usize * 512;
        let dir = u32_at(&file, map) as usize * 512;
        // A stream that says it is 1 MB (2048 blocks: more than the file
        // has, so its block list would name some again).
        let mut big = file.clone();
        big[dir + 4..dir + 8].copy_from_slice(&(1u32 << 20).to_le_bytes());
        assert!(Msf::parse(&big).is_err());
        // A directory larger than the file.
        let mut big = file.clone();
        big[44..48].copy_from_slice(&u32::try_from(file.len() + 1).unwrap().to_le_bytes());
        assert!(Msf::parse(&big).is_err());
    }

    #[test]
    fn rejects_garbage() {
        assert!(Msf::parse(&[0; 100]).is_err());
        let a = [1u8; 600];
        let file = build(&[&a]);
        for len in 0..file.len() {
            let _ = Msf::parse(&file[..len]).map(|m| m.stream(0).map(|s| s.len()));
        }
    }

    /// Streams whose blocks, summed, are past what a 32-bit target's
    /// `usize` holds (513 of 4 GB, in blocks of 512 bytes) are more than
    /// the file has (not an overflow).
    #[test]
    fn stream_blocks_summed_past_32_bits() {
        const BLOCK: usize = 512;
        let streams = 513;
        let mut directory = Vec::new();
        directory.extend_from_slice(&u32::try_from(streams).unwrap().to_le_bytes());
        for _ in 0..streams {
            directory.extend_from_slice(&(u32::MAX - 1).to_le_bytes());
        }
        // The superblock and the free block maps, the directory, then the
        // block that lists the directory's blocks.
        let directory_blocks = directory.len().div_ceil(BLOCK);
        let first = 3;
        let map = first + directory_blocks;
        let mut file = vec![0u8; (map + 1) * BLOCK];
        file[..32].copy_from_slice(MAGIC);
        file[32..36].copy_from_slice(&u32::try_from(BLOCK).unwrap().to_le_bytes());
        file[36..40].copy_from_slice(&1u32.to_le_bytes());
        file[40..44].copy_from_slice(&u32::try_from(map + 1).unwrap().to_le_bytes());
        file[44..48].copy_from_slice(&u32::try_from(directory.len()).unwrap().to_le_bytes());
        file[52..56].copy_from_slice(&u32::try_from(map).unwrap().to_le_bytes());
        file[first * BLOCK..first * BLOCK + directory.len()].copy_from_slice(&directory);
        for k in 0..directory_blocks {
            let at = map * BLOCK + 4 * k;
            file[at..at + 4].copy_from_slice(&u32::try_from(first + k).unwrap().to_le_bytes());
        }
        assert!(Msf::parse(&file).is_err());
    }
}
