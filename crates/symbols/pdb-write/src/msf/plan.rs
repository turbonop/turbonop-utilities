//! A whole file planned, then written.

use super::parts::{
    Allocator, Superblock, block_count, block_map, copy_block, directory, directory_blocks,
    fill_all_used, fill_blocks, first_mapped, stream_len,
};
use super::{Layout, Pieces, Placed, TooLarge, copy_from, data_block, piece_starts};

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
    /// larger for a larger file: a file has at most
    /// [`MAX_BLOCKS`](turbonop_pdb::msf::MAX_BLOCKS) blocks, and its
    /// directory's block map one block). An error if it would have more.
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
        let sizes: Vec<u32> = lens
            .iter()
            .map(|&len| stream_len(len))
            .collect::<Result<_, _>>()?;
        // (The streams' blocks, refused before any is numbered if a file
        // can't have as many: they are fewer than its blocks.)
        let data_blocks = lens
            .iter()
            .enumerate()
            .filter(|&(s, _)| placed.get(s).copied().flatten().is_none())
            .map(|(_, &len)| len.div_ceil(bs as usize) as u64)
            .sum::<u64>();
        block_count(u64::from(used) + data_blocks, bs)?;
        let mut alloc = Allocator {
            reuse: Vec::new().into_iter(),
            next: data_block(bs, used),
            block_size: bs,
        };
        let stream_blocks: Vec<Vec<u32>> = lens
            .iter()
            .enumerate()
            .map(|(s, &len)| match placed.get(s).copied().flatten() {
                Some(p) => (p.first..p.first + p.block_count(bs))
                    .map(|i| data_block(bs, i))
                    .collect(),
                None => alloc.many(len.div_ceil(bs as usize)),
            })
            .collect();
        let directory = directory(&sizes, &stream_blocks)?;
        let dir_blocks = alloc.many(directory_blocks(&directory, bs)?);
        let map_block = alloc.one();
        let num_blocks = block_count(u64::from(alloc.next), bs)? as usize;
        // What each block holds: every block is used (the free block maps
        // repeat every `bs` blocks: their first map's bytes in blocks 1,
        // 1 + bs, ..., the second's in 2, 2 + bs, ...).
        let mut blocks = vec![Block::SecondMap; num_blocks];
        blocks[0] = Block::Super;
        for k in (1..alloc.next).step_by(bs as usize) {
            blocks[k as usize] = Block::FirstMap(first_mapped(k, bs));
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
        let map = block_map(&dir_blocks);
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
                    let superblock = Superblock {
                        block_size: self.block_size,
                        free_map: 1,
                        num_blocks: crate::n32(self.blocks.len()),
                        directory_len: self.directory.len(),
                        map_block: self.map_block,
                    };
                    copy_block(&superblock.bytes(), 0, dst)
                }
                Block::FirstMap(first) => {
                    fill_all_used(first, self.blocks.len(), dst);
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
                Block::Directory(at) => copy_block(&self.directory, at, dst),
                Block::Map => copy_block(&self.map, 0, dst),
                Block::Ahead => continue,
            };
            dst[n..].fill(0);
        }
    }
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
    let bs = block_size as usize;
    fill_blocks(&mut out, bs, |b, dst| {
        plan.fill(streams, &starts, b * bs, dst);
    });
    Ok((out, plan.layout.clone()))
}
