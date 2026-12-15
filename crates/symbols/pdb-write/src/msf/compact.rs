//! A file made again without its dead blocks.

use super::parts::{
    ALL_FREE, FIRST_FREE_MAP, SUPERBLOCK, Superblock, block_count, block_map, copy_block,
    directory, directory_blocks, fill_all_used, fill_blocks, first_mapped, is_free_map, stream_len,
};
use super::update::{Edited, Named, NewStream, UpdateError};
use super::{Layout, Pieces, TooLarge, copy_from, data_block, starts};
use turbonop_core::U32Le;
use turbonop_pdb::msf::{BLOCKS_BEFORE_DATA, Msf, NIL_STREAM_SIZE};

/// What a block of a compacted file ([`compact`]) holds.
#[derive(Clone, Copy)]
enum Block {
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
/// with no dead blocks: [`Update::new`](super::Update::new)'s streams, but a whole new file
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
    let msf = Msf::parse(old).map_err(UpdateError::Old)?;
    let block_size = msf.block_size();
    if block_size < BLOCKS_BEFORE_DATA {
        return Err(TooLarge(format!("a block size of {block_size}")).into());
    }
    let old_count =
        u32::try_from(msf.stream_count()).map_err(|_| TooLarge("too many streams".into()))?;
    let old_blocks: Vec<&[U32Le]> = (0..old_count)
        .map(|s| msf.stream_blocks(s).unwrap_or_default())
        .collect();
    let old_end = block_count((old.len() / block_size as usize) as u64, block_size)?;
    // The streams made of an old one's bytes and new ones, made whole first.
    let whole: Vec<Option<Vec<u8>>> = streams
        .iter()
        .map(|s| s.edited().map(|e| made_whole(&msf, &e)).transpose())
        .collect::<Result<_, _>>()?;
    let mut named = Named::none_of(old_blocks.len());
    let streams: Vec<Stream<'_>> = streams
        .iter()
        .zip(&whole)
        .map(|(stream, whole)| Stream::of(&msf, stream, whole.as_deref(), &mut named))
        .collect::<Result<_, _>>()?;
    let order = in_order(&streams, &old_blocks, old_end, block_size)?;
    // (Refused before any is numbered if a file can't have as many.)
    block_count(order.len() as u64, block_size)?;
    // The new blocks, in that order; then the directory's and its map's.
    let mut stream_blocks: Vec<Vec<u32>> = streams
        .iter()
        .map(|s| vec![0; s.block_count(block_size)])
        .collect();
    let mut what: Vec<(u32, Block)> = Vec::with_capacity(order.len());
    for (i, &(s, k)) in order.iter().enumerate() {
        let b = data_block(block_size, crate::n32(i));
        stream_blocks[s as usize][k as usize] = b;
        let stream = &streams[s as usize];
        let held = match (&stream.pieces, stream.place) {
            (None, Some(p)) => Block::Old(old_blocks[p as usize][k as usize].get()),
            _ => Block::Stream(s, k as usize * block_size as usize),
        };
        what.push((b, held));
    }
    let sizes: Vec<u32> = streams.iter().map(|s| s.size).collect();
    let directory = directory(&sizes, &stream_blocks)?;
    let dir_count = directory_blocks(&directory, block_size)?;
    let dir_blocks: Vec<u32> = (order.len()..order.len() + dir_count)
        .map(|i| data_block(block_size, crate::n32(i)))
        .collect();
    for (k, &b) in dir_blocks.iter().enumerate() {
        what.push((b, Block::Directory(k * block_size as usize)));
    }
    let map_block = data_block(block_size, crate::n32(order.len() + dir_count));
    what.push((map_block, Block::Map));
    let num_blocks = block_count(u64::from(map_block) + 1, block_size)?;
    let mut blocks = vec![Block::OtherFreeMap; num_blocks as usize];
    blocks[SUPERBLOCK as usize] = Block::Super;
    for k in (FIRST_FREE_MAP..num_blocks).step_by(block_size as usize) {
        blocks[k as usize] = Block::FreeMap(first_mapped(k, block_size));
    }
    for (b, held) in what {
        blocks[b as usize] = held;
    }
    let map = block_map(&dir_blocks);
    let superblock = Superblock {
        block_size,
        free_map: FIRST_FREE_MAP,
        num_blocks,
        directory_len: directory.len(),
        map_block,
    };
    let starts: Vec<Vec<usize>> = streams
        .iter()
        .map(|s| starts(s.pieces.as_deref().unwrap_or_default(), |p| p.len()))
        .collect();
    let mut out = vec![0u8; num_blocks as usize * block_size as usize];
    fill_blocks(&mut out, block_size as usize, |b, dst| {
        let n = match blocks[b] {
            Block::Super => copy_block(&superblock.bytes(), 0, dst),
            Block::FreeMap(first) => {
                fill_all_used(first, num_blocks as usize, dst);
                dst.len()
            }
            Block::OtherFreeMap => {
                dst.fill(ALL_FREE);
                dst.len()
            }
            Block::Old(o) => copy_block(old, o as usize * block_size as usize, dst),
            Block::Stream(s, at) => {
                let stream = &streams[s as usize];
                let n = (stream.size as usize - at).min(dst.len());
                if let Some(pieces) = &stream.pieces {
                    copy_from(pieces, &starts[s as usize], at, &mut dst[..n]);
                }
                n
            }
            Block::Directory(at) => copy_block(&directory, at, dst),
            Block::Map => copy_block(&map, 0, dst),
        };
        dst[n..].fill(0);
    });
    stream_blocks.push(dir_blocks);
    Ok((
        out,
        Layout {
            block_size,
            blocks: stream_blocks,
        },
    ))
}

/// The bytes of an old stream with some changed, whole.
fn made_whole(msf: &Msf<'_>, edited: &Edited<'_, '_>) -> Result<Vec<u8>, UpdateError> {
    let s = edited.old;
    msf.stream_size(s).ok_or(UpdateError::NilStream(s))?;
    let mut bytes = msf.stream(s).map_err(UpdateError::Old)?.to_vec();
    bytes.truncate(edited.keep);
    edited.check(bytes.len())?;
    for &(at, edit) in &*edited.edits {
        bytes[at..at + edit.len()].copy_from_slice(edit);
    }
    bytes.extend(edited.tail.iter().flat_map(|p| p.iter()));
    Ok(bytes)
}

/// A stream of the new file.
struct Stream<'a> {
    /// Its size ([`NIL_STREAM_SIZE`]: nil).
    size: u32,
    /// The old stream whose blocks' places it takes.
    place: Option<u32>,
    /// Its new bytes; none: the old stream's blocks, copied.
    pieces: Option<Pieces<'a>>,
}

impl<'a> Stream<'a> {
    /// What `stream` is (`whole`: its bytes, if it is an old one's with some
    /// changed).
    fn of(
        msf: &Msf<'_>,
        stream: &NewStream<'a>,
        whole: Option<&'a [u8]>,
        named: &mut Named,
    ) -> Result<Stream<'a>, UpdateError> {
        let (place, pieces) = match stream {
            NewStream::Keep(s) => (Some(*s), None),
            NewStream::Replace { old: s, pieces } => (Some(*s), Some(pieces.clone())),
            NewStream::Fresh(pieces) => (None, Some(pieces.clone())),
            NewStream::Append { old: s, .. }
            | NewStream::Splice { old: s, .. }
            | NewStream::Edit { old: s, .. } => (Some(*s), Some(vec![whole.unwrap_or_default()])),
        };
        if let Some(s) = place {
            named.name(s)?;
        }
        let size = match (&pieces, place) {
            (None, Some(s)) => msf.stream_size(s).unwrap_or(NIL_STREAM_SIZE),
            (Some(p), _) => stream_len(p.iter().map(|p| p.len()).sum())?,
            (None, None) => 0,
        };
        Ok(Stream {
            size,
            place,
            pieces,
        })
    }

    /// How many blocks it has.
    fn block_count(&self, block_size: u32) -> usize {
        if self.size == NIL_STREAM_SIZE {
            0
        } else {
            (self.size as usize).div_ceil(block_size as usize)
        }
    }
}

/// The streams' blocks (each a stream, and its place in it), in the order
/// the new file has them: by the old block whose place each takes, those
/// beyond a stream's old ones after its last, a new stream's after all.
fn in_order(
    streams: &[Stream<'_>],
    old_blocks: &[&[U32Le]],
    old_end: u32,
    block_size: u32,
) -> Result<Vec<(u32, u32)>, UpdateError> {
    // (The old block, then the rank after it.)
    let mut order: Vec<((u32, u32), u32, u32)> = Vec::new();
    let mut after = 0u32;
    for (s, stream) in streams.iter().enumerate() {
        let s = crate::n32(s);
        let mine: &[U32Le] = stream.place.map_or(&[][..], |p| old_blocks[p as usize]);
        for i in 0..stream.block_count(block_size) {
            let key = match (mine.get(i), mine.last()) {
                (Some(b), _) => {
                    let b = b.get();
                    if stream.pieces.is_none() && (b >= old_end || is_free_map(b, block_size)) {
                        return Err(UpdateError::OutsideFile(stream.place.unwrap_or(s)));
                    }
                    (b, 0)
                }
                (None, Some(last)) => (last.get(), crate::n32(i)),
                (None, None) => {
                    after += 1;
                    (u32::MAX, after)
                }
            };
            order.push((key, s, crate::n32(i)));
        }
    }
    order.sort_unstable_by_key(|&(key, ..)| key);
    Ok(order.into_iter().map(|(_, s, k)| (s, k)).collect())
}
