//! An existing file turned into another in place.

use super::parts::{
    ALL_FREE, Allocator, BLOCKS_PER_MAP_BYTE, FIRST_FREE_MAP, SECOND_FREE_MAP, SUPERBLOCK,
    SUPERBLOCK_LEN, Superblock, block_count, block_map, copy_block, directory, directory_blocks,
    fill_blocks, first_mapped, is_free_map, stream_len,
};
use super::{Layout, Pieces, TooLarge, starts};
use std::borrow::Cow;
use turbonop_pdb::msf::NIL_STREAM_SIZE;

/// A stream of the file an update makes ([`Update::new`]): one of the old
/// file's, as it is or appended to, or new bytes.
#[derive(Clone, Debug)]
pub enum NewStream<'a> {
    /// The old file's stream of this number, as it is, in its blocks:
    /// nothing of it is written. (A nil old stream stays nil.)
    Keep(u32),
    /// The old file's stream `old`, its first `head.len()` bytes replaced
    /// by `head` (a header rewritten: a TPI stream's end index and record
    /// bytes, say) and `tail` appended. Its whole blocks are kept, but
    /// for those `head` falls in and its last partial block (when `tail`
    /// isn't empty), which are copied into new blocks with their new
    /// bytes (the old blocks are left as they are); `tail`'s other bytes go
    /// into new blocks.
    Append {
        /// The old stream's number.
        old: u32,
        /// The bytes that replace the old stream's first bytes.
        head: &'a [u8],
        /// The bytes appended, in pieces.
        tail: Pieces<'a>,
    },
    /// The old file's stream `old`, bytes of it rewritten in place (`edits`:
    /// each one's offset and its new bytes, sorted, apart, within the old
    /// stream), and `tail` appended: [`NewStream::Append`] with edits
    /// anywhere. Only the blocks an edit falls in, the last partial one
    /// (when `tail` isn't empty) and the tail's are written.
    Edit {
        /// The old stream's number.
        old: u32,
        /// Each edit: where, and its bytes.
        edits: Vec<(usize, &'a [u8])>,
        /// The bytes appended, in pieces.
        tail: Pieces<'a>,
    },
    /// The old file's stream `old`, its first `head.len()` bytes replaced
    /// by `head`, its bytes from `keep` on dropped, and `tail` written after
    /// them: [`NewStream::Append`] of a shorter stream. The old bytes before
    /// `keep` are neither read nor compared: their whole blocks are kept. A
    /// hash stream's values are kept so, the new ones and its index written
    /// after them.
    Splice {
        old: u32,
        head: &'a [u8],
        keep: usize,
        tail: Pieces<'a>,
    },
    /// New bytes, in pieces, written into new blocks.
    Fresh(Pieces<'a>),
    /// New bytes, in pieces, for the old file's stream `old`: each block
    /// whose bytes are the old stream's block's at that place kept (not
    /// written), the others written into new blocks. For a stream made
    /// again whole that mostly hasn't changed (a DBI stream).
    Replace {
        /// The old stream's number.
        old: u32,
        /// The new bytes, in pieces.
        pieces: Pieces<'a>,
    },
}

/// An old stream's bytes, as a new stream has them.
pub(super) struct Edited<'s, 'a> {
    /// The old stream's number.
    pub old: u32,
    /// How many of its bytes are kept (if it has as many).
    pub keep: usize,
    /// The bytes rewritten: each edit's offset and bytes, in order, apart.
    pub edits: Cow<'s, [(usize, &'a [u8])]>,
    /// The bytes after them, in pieces.
    pub tail: &'s Pieces<'a>,
}

impl<'a> NewStream<'a> {
    /// The old stream this is with some of its bytes changed, if it is one
    /// appended to, edited, or spliced (a head is an edit at its start).
    pub(super) fn edited(&self) -> Option<Edited<'_, 'a>> {
        let (old, keep, edits, tail) = match self {
            NewStream::Append { old, head, tail } => {
                (*old, usize::MAX, Cow::Owned(vec![(0, *head)]), tail)
            }
            NewStream::Splice {
                old,
                head,
                keep,
                tail,
            } => (*old, *keep, Cow::Owned(vec![(0, *head)]), tail),
            NewStream::Edit { old, edits, tail } => {
                (*old, usize::MAX, Cow::Borrowed(&edits[..]), tail)
            }
            NewStream::Keep(_) | NewStream::Fresh(_) | NewStream::Replace { .. } => return None,
        };
        Some(Edited {
            old,
            keep,
            edits,
            tail,
        })
    }
}

impl Edited<'_, '_> {
    /// An error if the edits aren't in order, apart, within the `len` bytes
    /// kept.
    pub fn check(&self, len: usize) -> Result<(), UpdateError> {
        let mut end = 0usize;
        for &(at, bytes) in &*self.edits {
            if at < end || at + bytes.len() > len {
                return Err(UpdateError::HeadTooLong {
                    stream: self.old,
                    head: at + bytes.len(),
                    len: u32::try_from(len).unwrap_or(u32::MAX),
                });
            }
            end = at + bytes.len();
        }
        Ok(())
    }
}

/// The old streams named so far: each once (two new streams can't share
/// its blocks).
pub(super) struct Named(Vec<bool>);

impl Named {
    /// None yet, of `streams`.
    pub fn none_of(streams: usize) -> Named {
        Named(vec![false; streams])
    }

    /// Stream `s` named; an error if there is none, or it was before.
    pub fn name(&mut self, s: u32) -> Result<(), UpdateError> {
        let seen = self
            .0
            .get_mut(s as usize)
            .ok_or(UpdateError::NoSuchStream(s))?;
        if std::mem::replace(seen, true) {
            return Err(UpdateError::StreamUsedTwice(s));
        }
        Ok(())
    }
}

/// Why an update can't be made.
#[derive(Debug)]
pub enum UpdateError {
    /// The old file isn't an MSF file that can be read.
    Old(turbonop_core::Error),
    /// The old file's superblock names neither free block map 1 nor 2.
    BadFreeBlockMap(u32),
    /// The old file's stream uses a block of the free block map the update
    /// would write (no MSF writer does that).
    FreeBlockMapInUse(u32),
    /// A stream's block lies (partly) outside the old file.
    OutsideFile(u32),
    /// The old file has no stream of this number.
    NoSuchStream(u32),
    /// The old stream is nil: there is nothing to append to.
    NilStream(u32),
    /// The old stream is named by more than one new stream (two streams
    /// would share its blocks).
    StreamUsedTwice(u32),
    /// The head is longer than the old stream it replaces bytes of.
    HeadTooLong {
        /// The old stream's number.
        stream: u32,
        /// The head's length.
        head: usize,
        /// The old stream's length.
        len: u32,
    },
    /// The new streams don't fit.
    TooLarge(TooLarge),
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpdateError::Old(e) => write!(f, "the old MSF file: {e}"),
            UpdateError::BadFreeBlockMap(n) => write!(
                f,
                "the old MSF file's superblock names free block map {n} (not 1 or 2)"
            ),
            UpdateError::FreeBlockMapInUse(b) => write!(
                f,
                "the old MSF file's stream uses block {b}, a free block map's"
            ),
            UpdateError::OutsideFile(s) => {
                write!(f, "the old MSF file's stream {s} lies outside the file")
            }
            UpdateError::NoSuchStream(s) => write!(f, "the old MSF file has no stream {s}"),
            UpdateError::NilStream(s) => {
                write!(
                    f,
                    "the old MSF file's stream {s} is nil: nothing to append to"
                )
            }
            UpdateError::StreamUsedTwice(s) => {
                write!(f, "the old MSF file's stream {s} is named twice")
            }
            UpdateError::HeadTooLong { stream, head, len } => write!(
                f,
                "a head of {head} bytes for the old MSF file's stream {stream} of {len} bytes"
            ),
            UpdateError::TooLarge(TooLarge(why)) => f.write_str(why),
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<TooLarge> for UpdateError {
    fn from(why: TooLarge) -> UpdateError {
        UpdateError::TooLarge(why)
    }
}

/// Bytes to write into the file at an offset: one of an update's
/// ([`Update::writes`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    /// The file offset.
    pub offset: u64,
    /// The bytes.
    pub bytes: Vec<u8>,
}

/// A part of a new stream's bytes: new bytes, or a range of an old
/// stream's.
#[derive(Clone, Copy)]
enum Segment<'a> {
    New(&'a [u8]),
    Old {
        stream: u32,
        from: usize,
        len: usize,
    },
}

impl Segment<'_> {
    fn len(&self) -> usize {
        match *self {
            Segment::New(bytes) => bytes.len(),
            Segment::Old { len, .. } => len,
        }
    }
}

/// What a new block of an update holds.
#[derive(Clone, Copy)]
enum NewBlock {
    /// The new free block map's block, of the blocks from the given one
    /// (each byte 8 blocks).
    FreeMap(u32),
    /// The other free block map's block (the old file's map, in a block
    /// past its end: all free).
    OtherFreeMap,
    /// A stream's block: the stream, the block's offset in it.
    Stream(u32, usize),
    /// The directory's block: its offset in it.
    Directory(usize),
    /// The directory's block map.
    DirectoryMap,
}

/// An existing MSF file turned into another in place: the old file's
/// streams kept in their blocks, or appended to, and new streams, so that
/// only what changed is written ([`Update::writes`]).
///
/// The update is crash safe: no block the old file uses (its streams',
/// its directory's and its block map's, its free block map's) is written,
/// but the superblock, last. Rewritten blocks (an appended stream's head
/// and last partial block) are copied into new blocks. New blocks lie past
/// the old file's end; the free block map the old superblock doesn't name
/// is the new file's, written whole; the new superblock names it. Until
/// the superblock is written, the file is the old one (its new blocks
/// past its end, or in its free blocks, unused), so an update cut short
/// leaves the old file whole.
///
/// Blocks within the old file that it doesn't use (no stream's, nor its
/// directory's or block map's: those of streams an update before dropped
/// or rewrote) are new blocks first, in order; the file grows only for
/// what doesn't fit in them.
pub struct Update<'a> {
    old: &'a [u8],
    block_size: u32,
    /// The first block past the old file: where new blocks start.
    old_end: u32,
    /// The new file's blocks.
    num_blocks: u32,
    /// The new file's free block map (1 or 2: the one the old file's
    /// superblock doesn't name).
    free_map: u32,
    /// Each new block's, from `old_end`.
    new_blocks: Vec<NewBlock>,
    /// The old file's free blocks used, each with what it holds, in order.
    reused: Vec<(u32, NewBlock)>,
    /// The old streams' blocks (empty where nil).
    old_blocks: Vec<Vec<u32>>,
    /// Each new stream's bytes, as segments, and where each starts.
    segments: Vec<Vec<Segment<'a>>>,
    starts: Vec<Vec<usize>>,
    lens: Vec<usize>,
    directory: Vec<u8>,
    map: Vec<u8>,
    map_block: u32,
    /// The new free block map's bytes: a set bit is a free block.
    free: Vec<u8>,
    layout: Layout,
}

impl<'a> Update<'a> {
    /// The update that turns `old` (an MSF file's bytes) into the file of
    /// `streams`, with the old file's block size. Each old stream may be
    /// named once (two streams never share blocks); those not named are
    /// dropped, their blocks free. New stream 0's blocks are free in the
    /// new free block map, as MSVC counts them (stream 0 is the directory
    /// before last), so it is best empty (`Fresh(vec![])`) or `Keep(0)`.
    pub fn new(old: &'a [u8], streams: &[NewStream<'a>]) -> Result<Update<'a>, UpdateError> {
        let file = OldFile::read(old)?;
        let (block_size, old_end, free_map) = (file.block_size, file.end, file.other_free_map);
        let mut new = Streams {
            old: &file,
            alloc: Allocator {
                reuse: file.free.clone().into_iter(),
                next: old_end,
                block_size,
            },
            named: Named::none_of(file.blocks.len()),
            sizes: Vec::with_capacity(streams.len()),
            blocks: Vec::with_capacity(streams.len()),
            segments: Vec::with_capacity(streams.len()),
            written: Vec::new(),
        };
        for stream in streams {
            new.add(stream)?;
        }
        let Streams {
            mut alloc,
            sizes,
            mut blocks,
            segments,
            written,
            ..
        } = new;
        let directory = directory(&sizes, &blocks)?;
        let dir_blocks = alloc.many(directory_blocks(&directory, block_size)?);
        let map_block = alloc.one();
        let num_blocks = block_count(u64::from(alloc.next), block_size)?;

        // What each new block holds: the free block maps' blocks among
        // them, then the streams', the directory's and its block map.
        let mut new_blocks: Vec<NewBlock> = (old_end..num_blocks)
            .map(|k| {
                if k % block_size == free_map {
                    NewBlock::FreeMap(first_mapped(k, block_size))
                } else {
                    NewBlock::OtherFreeMap
                }
            })
            .collect();
        let mut reused: Vec<(u32, NewBlock)> = Vec::new();
        let mut put = |b: u32, what: NewBlock| {
            if b < old_end {
                reused.push((b, what));
            } else {
                new_blocks[(b - old_end) as usize] = what;
            }
        };
        for &(b, s, at) in &written {
            put(b, NewBlock::Stream(s, at));
        }
        for (i, &b) in dir_blocks.iter().enumerate() {
            put(b, NewBlock::Directory(i * block_size as usize));
        }
        put(map_block, NewBlock::DirectoryMap);
        reused.sort_unstable_by_key(|&(b, _)| b);

        // The new free block map: the new file's streams', directory's and
        // block map's blocks used. Stream 0's are free, as MSVC's MSF counts
        // them (it holds the directory before last: space to reuse), and
        // DIA opens only a file whose map is exactly that.
        let live = blocks.iter().skip(1).flatten().chain(&dir_blocks);
        let free = free_blocks(num_blocks, block_size, live.copied().chain([map_block]));
        let map = block_map(&dir_blocks);
        let starts = segments.iter().map(|s| starts(s, Segment::len)).collect();
        let lens = segments
            .iter()
            .map(|s| s.iter().map(Segment::len).sum())
            .collect();
        blocks.push(dir_blocks);
        Ok(Update {
            old,
            block_size,
            old_end,
            num_blocks,
            free_map,
            new_blocks,
            reused,
            old_blocks: file.blocks,
            segments,
            starts,
            lens,
            directory,
            map,
            map_block,
            free,
            layout: Layout { block_size, blocks },
        })
    }

    /// The new file's size (never less than the old one's blocks).
    pub fn len(&self) -> u64 {
        u64::from(self.num_blocks) * u64::from(self.block_size)
    }

    /// Whether the new file is empty (never: it has a superblock).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Where each new stream is (and, last, the new directory).
    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// The new superblock (the rest of block 0 stays as it was).
    pub fn superblock(&self) -> [u8; SUPERBLOCK_LEN] {
        Superblock {
            block_size: self.block_size,
            free_map: self.free_map,
            num_blocks: self.num_blocks,
            directory_len: self.directory.len(),
            map_block: self.map_block,
        }
        .bytes()
    }

    /// The writes that turn the old file into the new one, to be made in
    /// order (the file first grown to [`Update::len`]): the new free block
    /// map's blocks among the old file's, then every new block past the old
    /// file's end in one write (filled on every core), and last the
    /// superblock, which switches the file from the old streams to the new.
    /// For the update to be crash safe, everything before the superblock
    /// must be on disk before it is written (a flush between them).
    pub fn writes(&self) -> Vec<Write> {
        let block_size = self.block_size as usize;
        let mut writes = Vec::new();
        let mut k = self.free_map;
        while k < self.old_end {
            let mut bytes = vec![0u8; block_size];
            self.fill_free_map(first_mapped(k, self.block_size), &mut bytes);
            writes.push(Write {
                offset: u64::from(k) * block_size as u64,
                bytes,
            });
            k += self.block_size;
        }
        // The old file's free blocks reused: a write per run of them in a
        // row (filled on every core).
        let mut runs: Vec<&[(u32, NewBlock)]> = Vec::new();
        let mut from = 0;
        for i in 1..=self.reused.len() {
            if i == self.reused.len() || self.reused[i].0 != self.reused[i - 1].0 + 1 {
                runs.push(&self.reused[from..i]);
                from = i;
            }
        }
        let filled: Vec<Write> = turbonop_par::map_balanced(&runs, 1, |run| {
            let mut bytes = vec![0u8; run.len() * block_size];
            for ((_, what), block) in run.iter().zip(bytes.chunks_mut(block_size)) {
                self.fill_block(what, block);
            }
            Write {
                offset: u64::from(run[0].0) * block_size as u64,
                bytes,
            }
        });
        writes.extend(filled);
        if self.num_blocks > self.old_end {
            let mut bytes = vec![0u8; (self.num_blocks - self.old_end) as usize * block_size];
            fill_blocks(&mut bytes, block_size, |i, block| {
                self.fill_block(&self.new_blocks[i], block);
            });
            writes.push(Write {
                offset: u64::from(self.old_end) * block_size as u64,
                bytes,
            });
        }
        writes.push(Write {
            offset: 0,
            bytes: self.superblock().to_vec(),
        });
        writes
    }

    /// Writes the new free block map's bytes from block `first`'s bit into
    /// `dst` (all free past the file).
    fn fill_free_map(&self, first: u32, dst: &mut [u8]) {
        let free = (self.free.get((first / BLOCKS_PER_MAP_BYTE) as usize..)).unwrap_or_default();
        let have = free.len().min(dst.len());
        dst[..have].copy_from_slice(&free[..have]);
        dst[have..].fill(ALL_FREE);
    }

    /// Writes a block that holds `what` into `dst`.
    fn fill_block(&self, what: &NewBlock, dst: &mut [u8]) {
        let n = match *what {
            NewBlock::FreeMap(first) => {
                self.fill_free_map(first, dst);
                dst.len()
            }
            NewBlock::OtherFreeMap => {
                dst.fill(ALL_FREE);
                dst.len()
            }
            NewBlock::Stream(s, at) => {
                let s = s as usize;
                let n = (self.lens[s] - at).min(dst.len());
                self.copy_stream(s, at, &mut dst[..n]);
                n
            }
            NewBlock::Directory(at) => copy_block(&self.directory, at, dst),
            NewBlock::DirectoryMap => copy_block(&self.map, 0, dst),
        };
        dst[n..].fill(0);
    }

    /// Copies new stream `s`'s bytes from `at` into `dst`, as many as it
    /// holds.
    fn copy_stream(&self, s: usize, mut at: usize, dst: &mut [u8]) {
        let (segments, starts) = (&self.segments[s], &self.starts[s]);
        let mut k = starts
            .partition_point(|&start| start <= at)
            .saturating_sub(1);
        let mut done = 0;
        while done < dst.len() && k < segments.len() {
            let within = at - starts[k];
            let n = segments[k]
                .len()
                .saturating_sub(within)
                .min(dst.len() - done);
            match segments[k] {
                Segment::New(bytes) => {
                    dst[done..done + n].copy_from_slice(&bytes[within..within + n]);
                }
                Segment::Old { stream, from, .. } => {
                    self.copy_old(stream, from + within, &mut dst[done..done + n]);
                }
            }
            done += n;
            at += n;
            k += 1;
        }
    }

    /// Copies old stream `stream`'s bytes from `at` into `dst`.
    fn copy_old(&self, stream: u32, mut at: usize, dst: &mut [u8]) {
        let block_size = self.block_size as usize;
        let blocks = &self.old_blocks[stream as usize];
        let mut done = 0;
        while done < dst.len() {
            let take = (block_size - at % block_size).min(dst.len() - done);
            let from = blocks[at / block_size] as usize * block_size + at % block_size;
            dst[done..done + take].copy_from_slice(&self.old[from..from + take]);
            done += take;
            at += take;
        }
    }
}

/// The old file an update is of, read.
struct OldFile<'a> {
    bytes: &'a [u8],
    block_size: u32,
    /// Its streams' sizes ([`NIL_STREAM_SIZE`]: nil) and blocks (none where nil).
    sizes: Vec<u32>,
    blocks: Vec<Vec<u32>>,
    /// The first block past every one it has or uses.
    end: u32,
    /// Its blocks that it doesn't use, in order.
    free: Vec<u32>,
    /// The free block map its superblock doesn't name (1 or 2).
    other_free_map: u32,
}

impl<'a> OldFile<'a> {
    /// The MSF file `old` read.
    fn read(old: &'a [u8]) -> Result<OldFile<'a>, UpdateError> {
        use turbonop_core::{U32Le, read_at, read_slice_at};
        let msf = turbonop_pdb::msf::Msf::parse(old).map_err(UpdateError::Old)?;
        let sb: &turbonop_pdb::msf::SuperBlock = read_at(old, 0).map_err(UpdateError::Old)?;
        let block_size = msf.block_size();
        let old_map = sb.free_block_map_block.get();
        let free_map = match old_map {
            FIRST_FREE_MAP => SECOND_FREE_MAP,
            SECOND_FREE_MAP => FIRST_FREE_MAP,
            _ => return Err(UpdateError::BadFreeBlockMap(old_map)),
        };
        let stream_count =
            u32::try_from(msf.stream_count()).map_err(|_| TooLarge("too many streams".into()))?;
        let old_blocks: Vec<Vec<u32>> = (0..stream_count)
            .map(|s| {
                msf.stream_blocks(s)
                    .map(|b| b.iter().map(|b| b.get()).collect())
                    .unwrap_or_default()
            })
            .collect();
        // The old directory's blocks, listed in its block map.
        let dir_count = sb.num_directory_bytes.get().div_ceil(block_size);
        let old_map_block = sb.block_map_addr.get();
        let list = msf
            .file_bytes(
                u64::from(old_map_block) * u64::from(block_size),
                u64::from(dir_count) * size_of::<U32Le>() as u64,
            )
            .map_err(UpdateError::Old)?;
        let dir_blocks: Vec<u32> = read_slice_at::<U32Le>(&list, 0, u64::from(dir_count))
            .map_err(UpdateError::Old)?
            .iter()
            .map(|b| b.get())
            .collect();
        // New blocks start past every block the old file has: every one it
        // uses is among them, or it is damaged (its directory's and block
        // map's are: they were read).
        let old_end = block_count(old.len().div_ceil(block_size as usize) as u64, block_size)?;
        if sb.num_blocks.get() > old_end {
            return Err(UpdateError::Old(turbonop_core::Error::new(
                turbonop_core::ErrorKind::Truncated,
                old.len() as u64,
                "MSF blocks",
            )));
        }
        for (s, blocks) in (0..).zip(&old_blocks) {
            if blocks.iter().any(|&b| b >= old_end) {
                return Err(UpdateError::OutsideFile(s));
            }
        }
        let in_use = old_blocks.iter().flatten().chain(&dir_blocks);
        if let Some(&b) = in_use
            .chain([&old_map_block])
            .find(|&&b| b % block_size == free_map)
        {
            return Err(UpdateError::FreeBlockMapInUse(b));
        }

        // (The blocks within the old file it doesn't use: the superblock,
        // the free block maps', its streams', its directory's and block
        // map's are used. A stream's blocks past its bytes are used too:
        // the old file names them.)
        let mut used = vec![false; old_end as usize];
        used[SUPERBLOCK as usize] = true;
        used[old_map_block as usize] = true;
        for &b in old_blocks.iter().flatten().chain(&dir_blocks) {
            used[b as usize] = true;
        }
        let reuse: Vec<u32> = (0..old_end)
            .filter(|&b| !used[b as usize] && !is_free_map(b, block_size))
            .collect();
        Ok(OldFile {
            bytes: old,
            block_size,
            sizes: (0..stream_count)
                .map(|s| msf.stream_size(s).unwrap_or(NIL_STREAM_SIZE))
                .collect(),
            blocks: old_blocks,
            end: old_end,
            free: reuse,
            other_free_map: free_map,
        })
    }

    /// How many blocks `len` bytes take.
    fn blocks_for(&self, len: usize) -> usize {
        len.div_ceil(self.block_size as usize)
    }

    /// The blocks of stream `s`'s first `len` bytes; an error if any of
    /// those bytes lies outside the file.
    fn blocks_of(&self, s: u32, len: usize) -> Result<&[u32], UpdateError> {
        let block_size = self.block_size as usize;
        let mine = &self.blocks[s as usize][..self.blocks_for(len)];
        for (i, &b) in mine.iter().enumerate() {
            let used = (len - i * block_size).min(block_size);
            if b as usize * block_size + used > self.bytes.len() {
                return Err(UpdateError::OutsideFile(s));
            }
        }
        Ok(mine)
    }
}

/// An update's streams, as they are given blocks, one after another.
struct Streams<'o, 'a> {
    old: &'o OldFile<'a>,
    alloc: Allocator,
    named: Named,
    /// Each one's size ([`NIL_STREAM_SIZE`]: nil), blocks, and bytes.
    sizes: Vec<u32>,
    blocks: Vec<Vec<u32>>,
    segments: Vec<Vec<Segment<'a>>>,
    /// The blocks to write: (block, stream, offset in it).
    written: Vec<(u32, u32, usize)>,
}

impl<'a> Streams<'_, 'a> {
    /// The next stream added.
    fn add(&mut self, stream: &NewStream<'a>) -> Result<(), UpdateError> {
        let old = self.old;
        match stream {
            NewStream::Keep(s) => {
                self.named.name(*s)?;
                self.sizes.push(old.sizes[*s as usize]);
                self.blocks.push(old.blocks[*s as usize].clone());
                self.segments.push(Vec::new());
            }
            NewStream::Replace { old: s, pieces } => {
                self.named.name(*s)?;
                let size = stream_len(pieces.iter().map(|p| p.len()).sum())?;
                let mine = &old.blocks[*s as usize];
                let same = same_blocks(old, mine, pieces, size as usize);
                self.place(size, |i| same[i].then(|| mine[i]));
                self.segments.push(all_new(pieces));
            }
            NewStream::Fresh(pieces) => {
                let size = stream_len(pieces.iter().map(|p| p.len()).sum())?;
                self.place(size, |_| None);
                self.segments.push(all_new(pieces));
            }
            NewStream::Append { .. } | NewStream::Splice { .. } | NewStream::Edit { .. } => {
                if let Some(edited) = stream.edited() {
                    self.edit(&edited)?;
                }
            }
        }
        Ok(())
    }

    /// The next stream, of `size` bytes, given its blocks: each the old one
    /// `kept` gives for its place, or a new one, to write.
    fn place(&mut self, size: u32, kept: impl Fn(usize) -> Option<u32>) {
        let stream = crate::n32(self.blocks.len());
        let block_size = self.old.block_size as usize;
        let count = self.old.blocks_for(size as usize);
        let mut list = Vec::with_capacity(count);
        for i in 0..count {
            list.push(kept(i).unwrap_or_else(|| {
                let b = self.alloc.one();
                self.written.push((b, stream, i * block_size));
                b
            }));
        }
        self.sizes.push(size);
        self.blocks.push(list);
    }

    /// The next stream, an old one with some of its bytes changed: only the
    /// blocks an edit falls in, the last partial one (if there are bytes
    /// after it) and those after it are written.
    fn edit(&mut self, edited: &Edited<'_, 'a>) -> Result<(), UpdateError> {
        let (s, old) = (edited.old, self.old);
        self.named.name(s)?;
        let block_size = old.block_size as usize;
        let whole = old.sizes[s as usize];
        if whole == NIL_STREAM_SIZE {
            return Err(UpdateError::NilStream(s));
        }
        let len = edited.keep.min(whole as usize);
        edited.check(len)?;
        let mine = old.blocks_of(s, len)?;
        let tail_len: usize = edited.tail.iter().map(|p| p.len()).sum();
        let mut rewritten = vec![false; mine.len()];
        if tail_len > 0
            && !len.is_multiple_of(block_size)
            && let Some(last) = rewritten.last_mut()
        {
            *last = true;
        }
        for &(at, bytes) in edited.edits.iter().filter(|(_, b)| !b.is_empty()) {
            rewritten[at / block_size..=(at + bytes.len() - 1) / block_size].fill(true);
        }
        let size = stream_len(len + tail_len)?;
        self.place(size, |i| mine.get(i).copied().filter(|_| !rewritten[i]));
        // Its bytes: the edits', and the old ones between them.
        let mut parts = Vec::with_capacity(2 * edited.edits.len() + 1 + edited.tail.len());
        let mut from = 0usize;
        for &(at, bytes) in &*edited.edits {
            if at > from {
                parts.push(Segment::Old {
                    stream: s,
                    from,
                    len: at - from,
                });
            }
            parts.push(Segment::New(bytes));
            from = at + bytes.len();
        }
        if from < len {
            parts.push(Segment::Old {
                stream: s,
                from,
                len: len - from,
            });
        }
        parts.extend(edited.tail.iter().map(|p| Segment::New(p)));
        self.segments.push(parts);
        Ok(())
    }
}

/// A stream's bytes, all new: its `pieces`.
fn all_new<'a>(pieces: &Pieces<'a>) -> Vec<Segment<'a>> {
    pieces.iter().map(|p| Segment::New(p)).collect()
}

/// Which blocks of a stream of `len` bytes, `pieces`, have the bytes that
/// the old stream's blocks `mine` have at their places.
fn same_blocks(old: &OldFile<'_>, mine: &[u32], pieces: &Pieces<'_>, len: usize) -> Vec<bool> {
    let block_size = old.block_size as usize;
    let starts = starts(pieces, |p| p.len());
    turbonop_par::map_range(old.blocks_for(len), 64, |i| {
        let at = i * block_size;
        mine.get(i)
            .map(|&b| b as usize * block_size)
            .and_then(|from| old.bytes.get(from..from + block_size.min(len - at)))
            .is_some_and(|was| is_at(pieces, &starts, at, was))
    })
}

/// Whether the bytes of `pieces` from `at` are `bytes` (`starts`: where
/// each piece starts).
fn is_at(pieces: &[&[u8]], starts: &[usize], mut at: usize, mut bytes: &[u8]) -> bool {
    let mut k = starts.partition_point(|&s| s <= at).saturating_sub(1);
    while !bytes.is_empty() {
        let Some(piece) = pieces.get(k) else {
            return false;
        };
        let piece = &piece[at - starts[k]..];
        let n = piece.len().min(bytes.len());
        if piece[..n] != bytes[..n] {
            return false;
        }
        bytes = &bytes[n..];
        at += n;
        k += 1;
    }
    true
}

/// The free block map of a file of `num_blocks` blocks: a set bit is a free
/// block, every one but the superblock, the free block maps', and those
/// `used`.
fn free_blocks(num_blocks: u32, block_size: u32, used: impl Iterator<Item = u32>) -> Vec<u8> {
    let per_byte = BLOCKS_PER_MAP_BYTE;
    let mut free = vec![ALL_FREE; (num_blocks as usize).div_ceil(per_byte as usize)];
    let maps = (0..num_blocks).filter(|&b| is_free_map(b, block_size));
    for b in std::iter::once(SUPERBLOCK).chain(maps).chain(used) {
        free[(b / per_byte) as usize] &= !(1 << (b % per_byte));
    }
    free
}
