//! The MSF 7.00 container: streams laid out in blocks, the free block
//! map, the stream directory and its block map.
//!
//! Blocks are allocated in order (skipping the free block maps' blocks,
//! which repeat every block-size blocks), so each stream's blocks are
//! mostly contiguous; the file is then filled block by block on every
//! core.

/// The superblock's magic.
pub const MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

/// Why the streams don't fit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TooLarge(pub String);

/// Where each stream went, for patching after the file is built.
#[derive(Debug, Clone)]
pub struct Layout {
    /// The block size.
    pub block_size: u32,
    /// Per stream, its blocks.
    pub blocks: Vec<Vec<u32>>,
}

impl Layout {
    /// The file offset of byte `offset` of stream `stream`.
    pub fn file_offset(&self, stream: usize, offset: usize) -> usize {
        let bs = self.block_size as usize;
        self.blocks[stream][offset / bs] as usize * bs + offset % bs
    }
}

fn is_fpm(block: u32, bs: u32) -> bool {
    let m = block % bs;
    m == 1 || m == 2
}

/// The `i`th of the blocks a stream may have (from 0): the file's blocks
/// but the superblock and the free block maps', in order (3, 4, ...,
/// `bs`, `bs + 3`, ...).
pub fn data_block(block_size: u32, i: u32) -> u32 {
    let per = block_size - 2;
    (i / per) * block_size + 3 + i % per
}

/// A stream written ahead of the rest of its file ([`crate::Ahead`]): its
/// length, and its blocks, the [`data_block`]s from `first`, as many as
/// it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placed {
    pub first: u32,
    pub len: usize,
}

impl Placed {
    /// How many blocks it has.
    pub fn block_count(&self, block_size: u32) -> u32 {
        crate::n32(self.len.div_ceil(block_size as usize))
    }
}

/// A stream's bytes: pieces, one after another (a stream's header and its
/// records, say, without copying them together first).
pub type Pieces<'a> = Vec<&'a [u8]>;

/// Copies the bytes of `pieces` from `at` into `dst`, as many as it
/// holds (`starts`: where each piece starts in the stream).
pub(crate) fn copy_from(pieces: &[&[u8]], starts: &[usize], mut at: usize, dst: &mut [u8]) {
    let mut k = starts.partition_point(|&s| s <= at).saturating_sub(1);
    let mut done = 0;
    while done < dst.len() && k < pieces.len() {
        let p = pieces[k];
        let o = at - starts[k];
        let n = p.len().saturating_sub(o).min(dst.len() - done);
        dst[done..done + n].copy_from_slice(&p[o..o + n]);
        done += n;
        at += n;
        k += 1;
    }
}

/// What a block of the file holds.
#[derive(Clone, Copy)]
enum Block {
    /// The superblock.
    Super,
    /// A free block map's block: the first map's, of the blocks from the
    /// given one (each byte 8 blocks), or the second's (all free).
    FirstMap(u32),
    SecondMap,
    /// A stream's block: the stream, the block's offset in it.
    Stream(u32, usize),
    /// The directory's block: its offset in it.
    Directory(usize),
    /// The directory's block map.
    Map,
    /// A stream's block written already ([`Placed`]): left as it is.
    Ahead,
}

/// The MSF file for streams of given lengths: where each block goes, the
/// directory and its block map. [`Plan::fill`] then writes any part of
/// the file, given the streams' bytes, so a file can be written straight
/// into its place (a mapping of the output) rather than built first.
pub struct Plan {
    block_size: u32,
    blocks: Vec<Block>,
    directory: Vec<u8>,
    map: Vec<u8>,
    map_block: u32,
    lens: Vec<usize>,
    layout: Layout,
}

impl Plan {
    /// The file for streams of lengths `lens` (stream 0 is the old
    /// directory, usually empty), with blocks of `block_size` bytes (4096;
    /// larger for files over 4 GB of blocks... the directory's block map
    /// must fit one block).
    pub fn new(lens: &[usize], block_size: u32) -> Result<Plan, TooLarge> {
        Plan::with_placed(lens, &[], 0, block_size)
    }

    /// [`Plan::new`], some streams written already (`placed`, by stream:
    /// those `Some`), in the first `used` data blocks ([`data_block`]):
    /// the others' blocks after them.
    pub fn with_placed(
        lens: &[usize],
        placed: &[Option<Placed>],
        used: u32,
        block_size: u32,
    ) -> Result<Plan, TooLarge> {
        let bs = block_size;
        if bs < 3 {
            return Err(TooLarge(format!("a block size of {bs}")));
        }
        let mut next = data_block(bs, used);
        let mut alloc = |n: usize| -> Vec<u32> {
            let mut v = Vec::with_capacity(n);
            while v.len() < n {
                if !is_fpm(next, bs) {
                    v.push(next);
                }
                next += 1;
            }
            v
        };
        let per = |len: usize| len.div_ceil(bs as usize);
        let stream_blocks: Vec<Vec<u32>> = lens
            .iter()
            .enumerate()
            .map(|(s, &len)| match placed.get(s).copied().flatten() {
                Some(p) => (p.first..p.first + p.block_count(bs))
                    .map(|i| data_block(bs, i))
                    .collect(),
                None => alloc(per(len)),
            })
            .collect();
        let total_blocks: usize = stream_blocks.iter().map(Vec::len).sum();
        let mut directory = Vec::with_capacity(4 + 4 * lens.len() + 4 * total_blocks);
        let n = u32::try_from(lens.len()).map_err(|_| TooLarge("too many streams".into()))?;
        directory.extend_from_slice(&n.to_le_bytes());
        for &len in lens {
            let len = u32::try_from(len).map_err(|_| TooLarge("a stream over 4 GB".into()))?;
            directory.extend_from_slice(&len.to_le_bytes());
        }
        for b in stream_blocks.iter().flatten() {
            directory.extend_from_slice(&b.to_le_bytes());
        }
        let dir_blocks = alloc(per(directory.len()));
        if dir_blocks.len() * 4 > bs as usize {
            return Err(TooLarge(format!(
                "the stream directory needs {} blocks, more than a block of {bs} bytes can list (a larger /PDBPAGESIZE)",
                dir_blocks.len()
            )));
        }
        let map_block = alloc(1)[0];
        let num_blocks = next as usize;
        // What each block holds: every block is used (the free block maps
        // repeat every `bs` blocks: their first map's bytes in blocks 1,
        // 1 + bs, ..., the second's in 2, 2 + bs, ...).
        let mut blocks = vec![Block::SecondMap; num_blocks];
        blocks[0] = Block::Super;
        for (k, b) in blocks.iter_mut().enumerate() {
            let k = u32::try_from(k).map_err(|_| TooLarge("too many blocks".into()))?;
            if k % bs == 1 {
                *b = Block::FirstMap((k / bs) * bs * 8);
            }
        }
        for (s, bl) in stream_blocks.iter().enumerate() {
            let ahead = placed.get(s).copied().flatten().is_some();
            for (i, &b) in bl.iter().enumerate() {
                blocks[b as usize] = if ahead {
                    Block::Ahead
                } else {
                    Block::Stream(crate::n32(s), i * bs as usize)
                };
            }
        }
        for (i, &b) in dir_blocks.iter().enumerate() {
            blocks[b as usize] = Block::Directory(i * bs as usize);
        }
        blocks[map_block as usize] = Block::Map;
        let map: Vec<u8> = dir_blocks.iter().flat_map(|b| b.to_le_bytes()).collect();
        let mut all = stream_blocks;
        all.push(dir_blocks);
        Ok(Plan {
            block_size: bs,
            blocks,
            directory,
            map,
            map_block,
            lens: lens.to_vec(),
            layout: Layout {
                block_size: bs,
                blocks: all,
            },
        })
    }

    /// The file's size.
    pub fn size(&self) -> usize {
        self.blocks.len() * self.block_size as usize
    }

    /// The block size.
    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    /// Where each stream went.
    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// The runs of blocks (first, count) not written already: every block
    /// but those of streams placed ahead.
    pub fn unwritten_runs(&self) -> Vec<(usize, usize)> {
        let mut runs: Vec<(usize, usize)> = Vec::new();
        for (b, what) in self.blocks.iter().enumerate() {
            if matches!(what, Block::Ahead) {
                continue;
            }
            match runs.last_mut() {
                Some((first, n)) if *first + *n == b => *n += 1,
                _ => runs.push((b, 1)),
            }
        }
        runs
    }

    /// Writes the file's bytes from `offset` (a multiple of the block size)
    /// into `dst`, every byte (what was there is overwritten), `streams`
    /// the streams' bytes (in pieces, of the lengths planned).
    pub fn fill(
        &self,
        streams: &[Pieces<'_>],
        starts: &[Vec<usize>],
        offset: usize,
        dst: &mut [u8],
    ) {
        let bs = self.block_size as usize;
        debug_assert_eq!(offset % bs, 0);
        for (i, dst) in dst.chunks_mut(bs).enumerate() {
            let b = offset / bs + i;
            let Some(&what) = self.blocks.get(b) else {
                dst.fill(0);
                continue;
            };
            let n = match what {
                Block::Super => {
                    let put = |dst: &mut [u8], at: usize, v: u32| {
                        dst[at..at + 4].copy_from_slice(&v.to_le_bytes());
                    };
                    dst[..32].copy_from_slice(MAGIC);
                    put(dst, 32, self.block_size);
                    put(dst, 36, 1);
                    put(dst, 40, crate::n32(self.blocks.len()));
                    put(dst, 44, crate::n32(self.directory.len()));
                    put(dst, 48, 0);
                    put(dst, 52, self.map_block);
                    56
                }
                Block::FirstMap(first) => {
                    // A set bit is a free block: only those past the end.
                    let total = self.blocks.len();
                    for (j, byte) in dst.iter_mut().enumerate() {
                        let from = first as usize + j * 8;
                        let mut v = 0u8;
                        for bit in 0..8 {
                            if from + bit >= total {
                                v |= 1 << bit;
                            }
                        }
                        *byte = v;
                    }
                    dst.len()
                }
                Block::SecondMap => {
                    dst.fill(0xFF);
                    dst.len()
                }
                Block::Stream(s, at) => {
                    let s = s as usize;
                    let n = (self.lens[s] - at).min(dst.len());
                    copy_from(&streams[s], &starts[s], at, &mut dst[..n]);
                    n
                }
                Block::Directory(at) => {
                    let n = (self.directory.len() - at).min(dst.len());
                    dst[..n].copy_from_slice(&self.directory[at..at + n]);
                    n
                }
                Block::Map => {
                    dst[..self.map.len()].copy_from_slice(&self.map);
                    self.map.len()
                }
                Block::Ahead => continue,
            };
            dst[n..].fill(0);
        }
    }
}

/// Where each piece of each stream starts in it.
pub fn piece_starts(streams: &[Pieces<'_>]) -> Vec<Vec<usize>> {
    streams
        .iter()
        .map(|p| {
            let mut at = 0;
            p.iter()
                .map(|piece| {
                    let s = at;
                    at += piece.len();
                    s
                })
                .collect()
        })
        .collect()
}

/// The MSF file holding `streams` (see [`Plan::new`]), each in pieces,
/// built in memory on every core.
pub fn write(streams: &[Pieces<'_>], block_size: u32) -> Result<(Vec<u8>, Layout), TooLarge> {
    let lens: Vec<usize> = streams
        .iter()
        .map(|p| p.iter().map(|piece| piece.len()).sum())
        .collect();
    let plan = Plan::new(&lens, block_size)?;
    let starts = piece_starts(streams);
    let mut out = vec![0u8; plan.size()];
    let part = 256 * block_size as usize;
    let mut parts: Vec<(usize, &mut [u8])> = out
        .chunks_mut(part)
        .enumerate()
        .map(|(i, c)| (i * part, c))
        .collect();
    turbonop_par::for_each_chunk_mut(&mut parts, 1, |ps| {
        for (at, dst) in ps.iter_mut() {
            plan.fill(streams, &starts, *at, dst);
        }
    });
    drop(parts);
    Ok((out, plan.layout.clone()))
}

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

/// Hands out blocks: first those of the old file it may reuse (in order),
/// then new ones in order from a first one, skipping the free block maps'
/// blocks (as [`Plan::new`] does).
struct Allocator {
    reuse: std::vec::IntoIter<u32>,
    next: u32,
    block_size: u32,
}

impl Allocator {
    fn one(&mut self) -> u32 {
        if let Some(b) = self.reuse.next() {
            return b;
        }
        while is_fpm(self.next, self.block_size) {
            self.next += 1;
        }
        self.next += 1;
        self.next - 1
    }

    fn many(&mut self, n: usize) -> Vec<u32> {
        (0..n).map(|_| self.one()).collect()
    }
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
        use turbonop_core::{U32Le, read_at, read_slice_at};
        let msf = turbonop_pdb::msf::Msf::parse(old).map_err(UpdateError::Old)?;
        let sb: &turbonop_pdb::msf::SuperBlock = read_at(old, 0).map_err(UpdateError::Old)?;
        let bs = msf.block_size();
        let old_map = sb.free_block_map_block.get();
        if old_map != 1 && old_map != 2 {
            return Err(UpdateError::BadFreeBlockMap(old_map));
        }
        let free_map = 3 - old_map;
        let stream_count = u32::try_from(msf.stream_count())
            .map_err(|_| UpdateError::TooLarge(TooLarge("too many streams".into())))?;
        let old_blocks: Vec<Vec<u32>> = (0..stream_count)
            .map(|s| {
                msf.stream_blocks(s)
                    .map(|b| b.iter().map(|b| b.get()).collect())
                    .unwrap_or_default()
            })
            .collect();
        // The old directory's blocks, listed in its block map.
        let dir_count = sb.num_directory_bytes.get().div_ceil(bs);
        let old_map_block = sb.block_map_addr.get();
        let list = msf
            .file_bytes(
                u64::from(old_map_block) * u64::from(bs),
                u64::from(dir_count) * 4,
            )
            .map_err(UpdateError::Old)?;
        let dir_blocks: Vec<u32> = read_slice_at::<U32Le>(&list, 0, u64::from(dir_count))
            .map_err(UpdateError::Old)?
            .iter()
            .map(|b| b.get())
            .collect();
        // New blocks start past every block the old file has or uses.
        let mut old_end = sb
            .num_blocks
            .get()
            .max(crate::n32(old.len().div_ceil(bs as usize)))
            .max(old_map_block + 1);
        for &b in old_blocks.iter().flatten().chain(&dir_blocks) {
            if b % bs == free_map {
                return Err(UpdateError::FreeBlockMapInUse(b));
            }
            old_end = old_end.max(b.saturating_add(1));
        }
        if old_map_block % bs == free_map {
            return Err(UpdateError::FreeBlockMapInUse(old_map_block));
        }

        // (The blocks within the old file it doesn't use: the superblock,
        // the free block maps', its streams', its directory's and block
        // map's are used. A stream's blocks past its bytes are used too:
        // the old file names them.)
        let mut used = vec![false; old_end as usize];
        used[0] = true;
        used[old_map_block as usize] = true;
        for &b in old_blocks.iter().flatten().chain(&dir_blocks) {
            used[b as usize] = true;
        }
        let reuse: Vec<u32> = (0..old_end)
            .filter(|&b| !used[b as usize] && !is_fpm(b, bs))
            .collect();
        let too_large = |why: &str| UpdateError::TooLarge(TooLarge(why.into()));
        let mut alloc = Allocator {
            reuse: reuse.into_iter(),
            next: old_end,
            block_size: bs,
        };
        let per = |len: usize| len.div_ceil(bs as usize);
        let mut named = vec![false; old_blocks.len()];
        let mut name = |s: u32| -> Result<(), UpdateError> {
            let seen = named
                .get_mut(s as usize)
                .ok_or(UpdateError::NoSuchStream(s))?;
            if std::mem::replace(seen, true) {
                return Err(UpdateError::StreamUsedTwice(s));
            }
            Ok(())
        };
        // Per new stream: its size (u32::MAX: nil), blocks, and bytes.
        let mut sizes = Vec::with_capacity(streams.len());
        let mut blocks: Vec<Vec<u32>> = Vec::with_capacity(streams.len());
        let mut segments: Vec<Vec<Segment<'a>>> = Vec::with_capacity(streams.len());
        // The new blocks of streams: (block, stream, offset in it).
        let mut written: Vec<(u32, u32, usize)> = Vec::new();
        for (index, stream) in streams.iter().enumerate() {
            let index = u32::try_from(index).map_err(|_| too_large("too many streams"))?;
            match stream {
                &NewStream::Keep(s) => {
                    name(s)?;
                    sizes.push(msf.stream_size(s).unwrap_or(u32::MAX));
                    blocks.push(old_blocks[s as usize].clone());
                    segments.push(Vec::new());
                }
                NewStream::Append { old: s, head, tail }
                | NewStream::Splice {
                    old: s, head, tail, ..
                } => {
                    let s = *s;
                    name(s)?;
                    let whole = msf.stream_size(s).ok_or(UpdateError::NilStream(s))?;
                    // (A splice's kept bytes: as much of the old stream as
                    // it keeps, no more than it has.)
                    let len = match stream {
                        NewStream::Splice { keep, .. } => {
                            u32::try_from(*keep).unwrap_or(u32::MAX).min(whole)
                        }
                        _ => whole,
                    };
                    if head.len() > len as usize {
                        return Err(UpdateError::HeadTooLong {
                            stream: s,
                            head: head.len(),
                            len,
                        });
                    }
                    let mine = &old_blocks[s as usize][..per(len as usize)];
                    // (The bytes read of it must be in the file.)
                    for (i, &b) in mine.iter().enumerate() {
                        let used = (len as usize - i * bs as usize).min(bs as usize);
                        if b as usize * bs as usize + used > old.len() {
                            return Err(UpdateError::OutsideFile(s));
                        }
                    }
                    let tail_len: usize = tail.iter().map(|p| p.len()).sum();
                    let new_len = len as usize + tail_len;
                    let partial = len % bs != 0;
                    let mut list = Vec::with_capacity(per(new_len));
                    for i in 0..per(new_len) {
                        let at = i * bs as usize;
                        let rewritten = i >= mine.len()
                            || at < head.len()
                            || (i + 1 == mine.len() && partial && tail_len > 0);
                        if rewritten {
                            let b = alloc.one();
                            written.push((b, index, at));
                            list.push(b);
                        } else {
                            list.push(mine[i]);
                        }
                    }
                    sizes.push(
                        u32::try_from(new_len)
                            .ok()
                            .filter(|&n| n != u32::MAX)
                            .ok_or_else(|| too_large("a stream over 4 GB"))?,
                    );
                    blocks.push(list);
                    let mut parts = vec![
                        Segment::New(head),
                        Segment::Old {
                            stream: s,
                            from: head.len(),
                            len: len as usize - head.len(),
                        },
                    ];
                    parts.extend(tail.iter().map(|p| Segment::New(p)));
                    segments.push(parts);
                }
                NewStream::Edit {
                    old: s,
                    edits,
                    tail,
                } => {
                    let s = *s;
                    name(s)?;
                    let len = msf.stream_size(s).ok_or(UpdateError::NilStream(s))? as usize;
                    // (The edits in order, apart, within the old stream.)
                    let mut end = 0usize;
                    for &(at, bytes) in edits {
                        if at < end || at + bytes.len() > len {
                            return Err(UpdateError::HeadTooLong {
                                stream: s,
                                head: at + bytes.len(),
                                len: u32::try_from(len).unwrap_or(u32::MAX),
                            });
                        }
                        end = at + bytes.len();
                    }
                    let bsz = bs as usize;
                    let mine = &old_blocks[s as usize][..per(len)];
                    for (i, &b) in mine.iter().enumerate() {
                        let used = (len - i * bsz).min(bsz);
                        if b as usize * bsz + used > old.len() {
                            return Err(UpdateError::OutsideFile(s));
                        }
                    }
                    let tail_len: usize = tail.iter().map(|p| p.len()).sum();
                    let new_len = len + tail_len;
                    let partial = !len.is_multiple_of(bsz);
                    let mut touched = vec![false; per(new_len)];
                    for &(at, bytes) in edits {
                        if bytes.is_empty() {
                            continue;
                        }
                        for t in &mut touched[at / bsz..=(at + bytes.len() - 1) / bsz] {
                            *t = true;
                        }
                    }
                    let mut list = Vec::with_capacity(per(new_len));
                    for (i, &t) in touched.iter().enumerate() {
                        let rewritten = t
                            || i >= mine.len()
                            || (i + 1 == mine.len() && partial && tail_len > 0);
                        if rewritten {
                            let b = alloc.one();
                            written.push((b, index, i * bsz));
                            list.push(b);
                        } else {
                            list.push(mine[i]);
                        }
                    }
                    sizes.push(
                        u32::try_from(new_len)
                            .ok()
                            .filter(|&n| n != u32::MAX)
                            .ok_or_else(|| too_large("a stream over 4 GB"))?,
                    );
                    blocks.push(list);
                    let mut parts = Vec::with_capacity(2 * edits.len() + 1 + tail.len());
                    let mut from = 0usize;
                    for &(at, bytes) in edits {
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
                    parts.extend(tail.iter().map(|p| Segment::New(p)));
                    segments.push(parts);
                }
                NewStream::Replace { old: s, pieces } => {
                    let s = *s;
                    name(s)?;
                    let len: usize = pieces.iter().map(|p| p.len()).sum();
                    sizes.push(
                        u32::try_from(len)
                            .ok()
                            .filter(|&n| n != u32::MAX)
                            .ok_or_else(|| too_large("a stream over 4 GB"))?,
                    );
                    let mine = &old_blocks[s as usize];
                    // (Each new block's bytes against the old one's there:
                    // the same, kept; else written anew.)
                    let bsz = bs as usize;
                    let same: Vec<bool> = turbonop_par::map_range(per(len), 64, |i| {
                        let Some(&b) = mine.get(i) else {
                            return false;
                        };
                        let at = i * bsz;
                        let n = bsz.min(len - at);
                        let Some(was) = old.get(b as usize * bsz..b as usize * bsz + n) else {
                            return false;
                        };
                        // (The new bytes there, across pieces.)
                        let mut k = 0usize;
                        let mut off = 0usize;
                        for p in pieces {
                            if off + p.len() <= at {
                                off += p.len();
                                continue;
                            }
                            let from = at.saturating_sub(off);
                            let take = (p.len() - from).min(n - k);
                            if p[from..from + take] != was[k..k + take] {
                                return false;
                            }
                            k += take;
                            off += p.len();
                            if k == n {
                                break;
                            }
                        }
                        k == n
                    });
                    let mut list = Vec::with_capacity(per(len));
                    for (i, &keep) in same.iter().enumerate() {
                        if keep {
                            list.push(mine[i]);
                        } else {
                            let b = alloc.one();
                            written.push((b, index, i * bsz));
                            list.push(b);
                        }
                    }
                    blocks.push(list);
                    segments.push(pieces.iter().map(|p| Segment::New(p)).collect());
                }
                NewStream::Fresh(pieces) => {
                    let len: usize = pieces.iter().map(|p| p.len()).sum();
                    sizes.push(
                        u32::try_from(len)
                            .ok()
                            .filter(|&n| n != u32::MAX)
                            .ok_or_else(|| too_large("a stream over 4 GB"))?,
                    );
                    let list = alloc.many(per(len));
                    for (i, &b) in list.iter().enumerate() {
                        written.push((b, index, i * bs as usize));
                    }
                    blocks.push(list);
                    segments.push(pieces.iter().map(|p| Segment::New(p)).collect());
                }
            }
        }

        let total_blocks: usize = blocks.iter().map(Vec::len).sum();
        let mut directory = Vec::with_capacity(4 + 4 * streams.len() + 4 * total_blocks);
        directory.extend_from_slice(&crate::n32(streams.len()).to_le_bytes());
        for size in &sizes {
            directory.extend_from_slice(&size.to_le_bytes());
        }
        for b in blocks.iter().flatten() {
            directory.extend_from_slice(&b.to_le_bytes());
        }
        let new_dir_blocks = alloc.many(per(directory.len()));
        if new_dir_blocks.len() * 4 > bs as usize {
            return Err(too_large(&format!(
                "the stream directory needs {} blocks, more than a block of {bs} bytes can list (a larger /PDBPAGESIZE)",
                new_dir_blocks.len()
            )));
        }
        let map_block = alloc.one();
        let num_blocks = alloc.next;

        // What each new block holds: the free block maps' blocks among
        // them, then the streams', the directory's and its block map.
        let mut new_blocks: Vec<NewBlock> = (old_end..num_blocks)
            .map(|k| {
                if k % bs == free_map {
                    NewBlock::FreeMap((k / bs) * bs * 8)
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
        for (i, &b) in new_dir_blocks.iter().enumerate() {
            put(b, NewBlock::Directory(i * bs as usize));
        }
        put(map_block, NewBlock::DirectoryMap);
        reused.sort_unstable_by_key(|&(b, _)| b);

        // The new free block map: every block free but the superblock, the
        // free block maps' blocks, and the new file's streams', directory's
        // and block map's. Stream 0's blocks are free, as MSVC's MSF counts
        // them (it holds the directory before last: space to reuse), and
        // DIA opens only a file whose map is exactly that.
        let mut free = vec![0xFFu8; (num_blocks as usize).div_ceil(8)];
        let mut take = |b: u32| free[b as usize / 8] &= !(1 << (b % 8));
        take(0);
        for k in 0..num_blocks {
            if is_fpm(k, bs) {
                take(k);
            }
        }
        for &b in blocks.iter().skip(1).flatten().chain(&new_dir_blocks) {
            take(b);
        }
        take(map_block);

        let map: Vec<u8> = new_dir_blocks
            .iter()
            .flat_map(|b| b.to_le_bytes())
            .collect();
        let lens: Vec<usize> = segments
            .iter()
            .map(|s| s.iter().map(Segment::len).sum())
            .collect();
        let starts: Vec<Vec<usize>> = segments
            .iter()
            .map(|s| {
                let mut at = 0;
                s.iter()
                    .map(|p| {
                        let start = at;
                        at += p.len();
                        start
                    })
                    .collect()
            })
            .collect();
        let mut all = blocks;
        all.push(new_dir_blocks);
        Ok(Update {
            old,
            block_size: bs,
            old_end,
            num_blocks,
            free_map,
            new_blocks,
            reused,
            old_blocks,
            segments,
            starts,
            lens,
            directory,
            map,
            map_block,
            free,
            layout: Layout {
                block_size: bs,
                blocks: all,
            },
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

    /// The new superblock: its 56 bytes (the rest of block 0 as it was).
    pub fn superblock(&self) -> [u8; 56] {
        let mut sb = [0u8; 56];
        let put = |sb: &mut [u8; 56], at: usize, v: u32| {
            sb[at..at + 4].copy_from_slice(&v.to_le_bytes());
        };
        sb[..32].copy_from_slice(MAGIC);
        put(&mut sb, 32, self.block_size);
        put(&mut sb, 36, self.free_map);
        put(&mut sb, 40, self.num_blocks);
        put(&mut sb, 44, crate::n32(self.directory.len()));
        put(&mut sb, 48, 0);
        put(&mut sb, 52, self.map_block);
        sb
    }

    /// The writes that turn the old file into the new one, to be made in
    /// order (the file first grown to [`Update::len`]): the new free block
    /// map's blocks among the old file's, then every new block past the old
    /// file's end in one write (filled on every core), and last the
    /// superblock, which switches the file from the old streams to the new.
    /// For the update to be crash safe, everything before the superblock
    /// must be on disk before it is written (a flush between them).
    pub fn writes(&self) -> Vec<Write> {
        let bs = self.block_size as usize;
        let mut writes = Vec::new();
        let mut k = self.free_map;
        while k < self.old_end {
            let mut bytes = vec![0u8; bs];
            self.fill_free_map((k / self.block_size) * self.block_size * 8, &mut bytes);
            writes.push(Write {
                offset: u64::from(k) * bs as u64,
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
            let mut bytes = vec![0u8; run.len() * bs];
            for ((_, what), block) in run.iter().zip(bytes.chunks_mut(bs)) {
                self.fill_block(what, block);
            }
            Write {
                offset: u64::from(run[0].0) * bs as u64,
                bytes,
            }
        });
        writes.extend(filled);
        if self.num_blocks > self.old_end {
            let mut bytes = vec![0u8; (self.num_blocks - self.old_end) as usize * bs];
            let part = 256 * bs;
            let mut parts: Vec<(usize, &mut [u8])> = bytes
                .chunks_mut(part)
                .enumerate()
                .map(|(i, c)| (i * 256, c))
                .collect();
            turbonop_par::for_each_chunk_mut(&mut parts, 1, |ps| {
                for (first, dst) in ps.iter_mut() {
                    for (i, block) in dst.chunks_mut(bs).enumerate() {
                        self.fill_new_block(*first + i, block);
                    }
                }
            });
            drop(parts);
            writes.push(Write {
                offset: u64::from(self.old_end) * bs as u64,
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
        let free = self.free.get((first / 8) as usize..).unwrap_or_default();
        let have = free.len().min(dst.len());
        dst[..have].copy_from_slice(&free[..have]);
        dst[have..].fill(0xFF);
    }

    /// Writes new block `i` (counted from the old file's end) into `dst`.
    fn fill_new_block(&self, i: usize, dst: &mut [u8]) {
        self.fill_block(&self.new_blocks[i], dst);
    }

    /// Writes a block that holds `what` into `dst`.
    fn fill_block(&self, what: &NewBlock, dst: &mut [u8]) {
        let n = match *what {
            NewBlock::FreeMap(first) => {
                self.fill_free_map(first, dst);
                dst.len()
            }
            NewBlock::OtherFreeMap => {
                dst.fill(0xFF);
                dst.len()
            }
            NewBlock::Stream(s, at) => {
                let s = s as usize;
                let n = (self.lens[s] - at).min(dst.len());
                self.copy_stream(s, at, &mut dst[..n]);
                n
            }
            NewBlock::Directory(at) => {
                let n = (self.directory.len() - at).min(dst.len());
                dst[..n].copy_from_slice(&self.directory[at..at + n]);
                n
            }
            NewBlock::DirectoryMap => {
                dst[..self.map.len()].copy_from_slice(&self.map);
                self.map.len()
            }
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
        let bs = self.block_size as usize;
        let blocks = &self.old_blocks[stream as usize];
        let mut done = 0;
        while done < dst.len() {
            let take = (bs - at % bs).min(dst.len() - done);
            let from = blocks[at / bs] as usize * bs + at % bs;
            dst[done..done + take].copy_from_slice(&self.old[from..from + take]);
            done += take;
            at += take;
        }
    }
}

/// What a block of a compacted file ([`compact`]) holds.
#[derive(Clone, Copy)]
enum CompactBlock {
    /// The superblock.
    Super,
    /// The free block map's block, of the blocks from the given one.
    FreeMap(u32),
    /// The other free block map's block: all free.
    OtherFreeMap,
    /// The old file's block of this number, copied whole.
    Old(u32),
    /// A new stream's block: the stream, the block's offset in it.
    Stream(u32, usize),
    /// The directory's block: its offset in it.
    Directory(usize),
    /// The directory's block map.
    Map,
}

/// The MSF file of `streams`, made again from `old` (an MSF file's bytes)
/// with no dead blocks: [`Update::new`]'s streams, but a whole new file
/// rather than writes over the old one. Every block is a live stream's,
/// the directory's, its block map's, or a free block map's, and the free
/// block map marks free only the blocks past the file.
///
/// The old file's layout is kept where it can be: blocks are numbered
/// again in the order of the old blocks they come from, the dead ones
/// left out. A kept stream's blocks are copied whole, block for block. A
/// stream with new bytes takes its old blocks' places, as many as it
/// needs, and the blocks it needs beyond them follow its last; a new
/// stream's blocks come after all the old ones. The directory and its
/// block map are last. A file with no dead blocks, its streams kept,
/// comes out as it was (when its directory and block map are last, its
/// free block map is block 1, and only blocks past the file are free in
/// it, as [`write`] makes them).
///
/// Stream 0 (the directory before last, which MSVC counts as free) is
/// best `Fresh(vec![])`. The file is filled on every core.
pub fn compact(old: &[u8], streams: &[NewStream<'_>]) -> Result<(Vec<u8>, Layout), UpdateError> {
    let msf = turbonop_pdb::msf::Msf::parse(old).map_err(UpdateError::Old)?;
    let bs = msf.block_size();
    if bs < 3 {
        return Err(UpdateError::TooLarge(TooLarge(format!(
            "a block size of {bs}"
        ))));
    }
    let too_large = |why: &str| UpdateError::TooLarge(TooLarge(why.into()));
    let old_count = u32::try_from(msf.stream_count()).map_err(|_| too_large("too many streams"))?;
    let old_blocks: Vec<&[turbonop_core::U32Le]> = (0..old_count)
        .map(|s| msf.stream_blocks(s).unwrap_or_default())
        .collect();
    let old_end = crate::n32(old.len() / bs as usize);
    let mut named = vec![false; old_blocks.len()];
    let mut name = |s: u32| -> Result<(), UpdateError> {
        let seen = named
            .get_mut(s as usize)
            .ok_or(UpdateError::NoSuchStream(s))?;
        if std::mem::replace(seen, true) {
            return Err(UpdateError::StreamUsedTwice(s));
        }
        Ok(())
    };
    // The streams made of an old one's bytes and new ones (appended,
    // edited, spliced), made whole first.
    let read_old = |s: u32| -> Result<Vec<u8>, UpdateError> {
        msf.stream_size(s).ok_or(UpdateError::NilStream(s))?;
        Ok(msf.stream(s).map_err(UpdateError::Old)?.to_vec())
    };
    let head_too_long = |stream: u32, head: usize, len: usize| UpdateError::HeadTooLong {
        stream,
        head,
        len: u32::try_from(len).unwrap_or(u32::MAX),
    };
    let mut whole: Vec<Option<Vec<u8>>> = Vec::with_capacity(streams.len());
    for stream in streams {
        whole.push(match stream {
            NewStream::Append { old: s, head, tail } => {
                let mut bytes = read_old(*s)?;
                if head.len() > bytes.len() {
                    return Err(head_too_long(*s, head.len(), bytes.len()));
                }
                bytes[..head.len()].copy_from_slice(head);
                bytes.extend(tail.iter().flat_map(|p| p.iter()));
                Some(bytes)
            }
            NewStream::Splice {
                old: s,
                head,
                keep,
                tail,
            } => {
                let mut bytes = read_old(*s)?;
                bytes.truncate(*keep);
                if head.len() > bytes.len() {
                    return Err(head_too_long(*s, head.len(), bytes.len()));
                }
                bytes[..head.len()].copy_from_slice(head);
                bytes.extend(tail.iter().flat_map(|p| p.iter()));
                Some(bytes)
            }
            NewStream::Edit {
                old: s,
                edits,
                tail,
            } => {
                let mut bytes = read_old(*s)?;
                let mut end = 0usize;
                for &(at, edit) in edits {
                    if at < end || at + edit.len() > bytes.len() {
                        return Err(head_too_long(*s, at + edit.len(), bytes.len()));
                    }
                    bytes[at..at + edit.len()].copy_from_slice(edit);
                    end = at + edit.len();
                }
                bytes.extend(tail.iter().flat_map(|p| p.iter()));
                Some(bytes)
            }
            _ => None,
        });
    }
    // Per new stream: its size (u32::MAX: nil), its old stream (whose
    // blocks' places it takes), and its new bytes (None: the old
    // stream's blocks, copied).
    let mut sizes: Vec<u32> = Vec::with_capacity(streams.len());
    let mut sources: Vec<Option<Pieces<'_>>> = Vec::with_capacity(streams.len());
    let mut places: Vec<Option<u32>> = Vec::with_capacity(streams.len());
    for (stream, whole) in streams.iter().zip(&whole) {
        let (place, pieces): (Option<u32>, Option<Pieces<'_>>) = match stream {
            &NewStream::Keep(s) => (Some(s), None),
            NewStream::Replace { old: s, pieces } => (Some(*s), Some(pieces.clone())),
            NewStream::Fresh(pieces) => (None, Some(pieces.clone())),
            NewStream::Append { old: s, .. }
            | NewStream::Splice { old: s, .. }
            | NewStream::Edit { old: s, .. } => {
                (Some(*s), Some(vec![whole.as_deref().unwrap_or_default()]))
            }
        };
        if let Some(s) = place {
            name(s)?;
        }
        let size = match (&pieces, place) {
            (None, Some(s)) => msf.stream_size(s).unwrap_or(u32::MAX),
            (Some(p), _) => u32::try_from(p.iter().map(|p| p.len()).sum::<usize>())
                .ok()
                .filter(|&n| n != u32::MAX)
                .ok_or_else(|| too_large("a stream over 4 GB"))?,
            (None, None) => 0,
        };
        sizes.push(size);
        sources.push(pieces);
        places.push(place);
    }
    // Each new stream's blocks, by where they go: (the old block whose
    // place it takes, then its rank after it), the stream, its index.
    let per = |len: u32| {
        if len == u32::MAX {
            0
        } else {
            (len as usize).div_ceil(bs as usize)
        }
    };
    let mut order: Vec<((u32, u32), u32, u32)> = Vec::new();
    let mut after = 0u32;
    for (s, (&size, place)) in sizes.iter().zip(&places).enumerate() {
        let s = crate::n32(s);
        let mine: &[turbonop_core::U32Le] = place.map_or(&[][..], |p| old_blocks[p as usize]);
        for i in 0..per(size) {
            let key = match mine.get(i) {
                Some(b) => {
                    let b = b.get();
                    if sources[s as usize].is_none() && (b >= old_end || is_fpm(b, bs)) {
                        return Err(UpdateError::OutsideFile(place.unwrap_or(s)));
                    }
                    (b, 0)
                }
                None => match mine.last() {
                    Some(last) => (last.get(), crate::n32(i)),
                    None => {
                        after += 1;
                        (u32::MAX, after)
                    }
                },
            };
            order.push((key, s, crate::n32(i)));
        }
    }
    order.sort_unstable_by_key(|&(key, ..)| key);
    // The new blocks, in that order; then the directory's and its map's.
    let mut stream_blocks: Vec<Vec<u32>> = sizes.iter().map(|&n| vec![0; per(n)]).collect();
    let mut what: Vec<(u32, CompactBlock)> = Vec::with_capacity(order.len());
    for (i, &(_, s, k)) in order.iter().enumerate() {
        let b = data_block(bs, crate::n32(i));
        stream_blocks[s as usize][k as usize] = b;
        let held = match (&sources[s as usize], places[s as usize]) {
            (None, Some(p)) => CompactBlock::Old(old_blocks[p as usize][k as usize].get()),
            _ => CompactBlock::Stream(s, k as usize * bs as usize),
        };
        what.push((b, held));
    }
    let total: usize = stream_blocks.iter().map(Vec::len).sum();
    let mut directory = Vec::with_capacity(4 + 4 * sizes.len() + 4 * total);
    let n = u32::try_from(sizes.len()).map_err(|_| too_large("too many streams"))?;
    directory.extend_from_slice(&n.to_le_bytes());
    for &size in &sizes {
        directory.extend_from_slice(&size.to_le_bytes());
    }
    for b in stream_blocks.iter().flatten() {
        directory.extend_from_slice(&b.to_le_bytes());
    }
    let mut next = crate::n32(order.len());
    let dir_count = directory.len().div_ceil(bs as usize);
    if dir_count * 4 > bs as usize {
        return Err(too_large(&format!(
            "the stream directory needs {dir_count} blocks, more than a block of {bs} bytes can list"
        )));
    }
    let mut dir_blocks = Vec::with_capacity(dir_count);
    for k in 0..dir_count {
        let b = data_block(bs, next);
        next += 1;
        dir_blocks.push(b);
        what.push((b, CompactBlock::Directory(k * bs as usize)));
    }
    let map_block = data_block(bs, next);
    what.push((map_block, CompactBlock::Map));
    let num_blocks = map_block + 1;
    let mut blocks = vec![CompactBlock::OtherFreeMap; num_blocks as usize];
    blocks[0] = CompactBlock::Super;
    for k in (1..num_blocks).step_by(bs as usize) {
        blocks[k as usize] = CompactBlock::FreeMap((k / bs) * bs * 8);
    }
    for (b, held) in what {
        blocks[b as usize] = held;
    }
    let map: Vec<u8> = dir_blocks.iter().flat_map(|b| b.to_le_bytes()).collect();
    let starts: Vec<Vec<usize>> = sources
        .iter()
        .map(|p| {
            let mut at = 0;
            p.iter()
                .flatten()
                .map(|piece| {
                    let s = at;
                    at += piece.len();
                    s
                })
                .collect()
        })
        .collect();
    let lens: Vec<usize> = sizes
        .iter()
        .map(|&n| if n == u32::MAX { 0 } else { n as usize })
        .collect();
    let fill = |b: usize, dst: &mut [u8]| {
        let n = match blocks[b] {
            CompactBlock::Super => {
                let put = |dst: &mut [u8], at: usize, v: u32| {
                    dst[at..at + 4].copy_from_slice(&v.to_le_bytes());
                };
                dst[..32].copy_from_slice(MAGIC);
                put(dst, 32, bs);
                put(dst, 36, 1);
                put(dst, 40, num_blocks);
                put(dst, 44, crate::n32(directory.len()));
                put(dst, 48, 0);
                put(dst, 52, map_block);
                56
            }
            CompactBlock::FreeMap(first) => {
                // A set bit is a free block: only those past the end.
                for (j, byte) in dst.iter_mut().enumerate() {
                    let from = first as usize + j * 8;
                    let mut v = 0u8;
                    for bit in 0..8 {
                        if from + bit >= num_blocks as usize {
                            v |= 1 << bit;
                        }
                    }
                    *byte = v;
                }
                dst.len()
            }
            CompactBlock::OtherFreeMap => {
                dst.fill(0xFF);
                dst.len()
            }
            CompactBlock::Old(o) => {
                let at = o as usize * bs as usize;
                dst.copy_from_slice(&old[at..at + bs as usize]);
                dst.len()
            }
            CompactBlock::Stream(s, at) => {
                let s = s as usize;
                let n = (lens[s] - at).min(dst.len());
                if let Some(pieces) = &sources[s] {
                    copy_from(pieces, &starts[s], at, &mut dst[..n]);
                }
                n
            }
            CompactBlock::Directory(at) => {
                let n = (directory.len() - at).min(dst.len());
                dst[..n].copy_from_slice(&directory[at..at + n]);
                n
            }
            CompactBlock::Map => {
                dst[..map.len()].copy_from_slice(&map);
                map.len()
            }
        };
        dst[n..].fill(0);
    };
    let mut out = vec![0u8; num_blocks as usize * bs as usize];
    let part = 256 * bs as usize;
    let mut parts: Vec<(usize, &mut [u8])> = out
        .chunks_mut(part)
        .enumerate()
        .map(|(i, c)| (i * 256, c))
        .collect();
    turbonop_par::for_each_chunk_mut(&mut parts, 1, |ps| {
        for (first, dst) in ps.iter_mut() {
            for (i, block) in dst.chunks_mut(bs as usize).enumerate() {
                fill(*first + i, block);
            }
        }
    });
    drop(parts);
    stream_blocks.push(dir_blocks);
    Ok((
        out,
        Layout {
            block_size: bs,
            blocks: stream_blocks,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stream in pieces reads back as the pieces one after another, the
    /// pieces crossing blocks anywhere (and some empty).
    #[test]
    fn pieces_read_back_whole() {
        let a: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let b: Vec<u8> = (0..9000u32).map(|i| (i % 241) as u8).collect();
        let pieces: Vec<&[u8]> = vec![b"head", &a, b"", &b, b"x", b""];
        let whole: Vec<u8> = pieces.concat();
        let (file, _) = write(&[vec![], pieces, vec![b"two"]], 4096).unwrap();
        let msf = turbonop_pdb::msf::Msf::parse(&file).unwrap();
        assert_eq!(msf.stream_or_empty(1).unwrap().to_vec(), whole);
        assert_eq!(msf.stream_or_empty(2).unwrap().to_vec(), b"two");
    }

    #[test]
    fn read_back() {
        let big: Vec<u8> = (0..40_000u32).flat_map(u32::to_le_bytes).collect();
        let streams: Vec<&[u8]> = vec![b"", b"one", &big, b"", b"tail"];
        let pieces: Vec<Pieces<'_>> = streams.iter().map(|s| vec![*s]).collect();
        let (file, layout) = write(&pieces, 4096).unwrap();
        let msf = turbonop_pdb::msf::Msf::parse(&file).unwrap();
        assert_eq!(msf.stream_count(), 5);
        for (i, s) in streams.iter().enumerate() {
            let data = msf.stream_or_empty(u32::try_from(i).unwrap()).unwrap();
            assert_eq!(&data.to_vec()[..], *s, "stream {i}");
        }
        assert_eq!(
            &file[layout.file_offset(2, 4)..layout.file_offset(2, 4) + 4],
            &1u32.to_le_bytes()
        );
    }

    #[test]
    fn skips_the_free_block_maps() {
        // Over one interval of blocks: blocks 4097 and 4098 are maps.
        let big = vec![7u8; 4096 * 5000];
        let (file, layout) = write(&[vec![b""], vec![&big]], 4096).unwrap();
        assert!(
            layout.blocks[1]
                .iter()
                .all(|&b| b % 4096 != 1 && b % 4096 != 2)
        );
        let msf = turbonop_pdb::msf::Msf::parse(&file).unwrap();
        assert!(msf.stream(1).unwrap().to_vec().iter().all(|&b| b == 7));
    }
}
