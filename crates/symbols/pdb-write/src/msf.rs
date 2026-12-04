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

/// A stream's bytes: pieces, one after another (a stream's header and its
/// records, say, without copying them together first).
pub type Pieces<'a> = Vec<&'a [u8]>;

/// Copies the bytes of `pieces` from `at` into `dst`, as many as it
/// holds (`starts`: where each piece starts in the stream).
fn copy_from(pieces: &[&[u8]], starts: &[usize], mut at: usize, dst: &mut [u8]) {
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
        let bs = block_size;
        let mut next = 3u32;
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
        let stream_blocks: Vec<Vec<u32>> = lens.iter().map(|&len| alloc(per(len))).collect();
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
            for (i, &b) in bl.iter().enumerate() {
                blocks[b as usize] = Block::Stream(crate::n32(s), i * bs as usize);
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

    /// Where each stream went.
    pub fn layout(&self) -> &Layout {
        &self.layout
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
