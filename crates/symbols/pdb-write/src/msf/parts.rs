//! What every MSF file has beside its streams: the superblock, the
//! directory and its block map, the free block maps.

use super::TooLarge;
use turbonop_core::as_bytes;
use turbonop_pdb::msf::{
    FREE_BLOCK_MAPS, LINK_BLOCK_SIZES, MAGIC, MAX_BLOCKS, NIL_STREAM_SIZE, SuperBlock,
};

/// How long the superblock is.
pub const SUPERBLOCK_LEN: usize = size_of::<SuperBlock>();

/// The superblock's block.
pub const SUPERBLOCK: u32 = 0;

/// The first free block map, which a file written whole names.
pub const FIRST_FREE_MAP: u32 = FREE_BLOCK_MAPS[0];

/// The other free block map.
pub const SECOND_FREE_MAP: u32 = FREE_BLOCK_MAPS[1];

/// A free block map's byte whose blocks are all free.
pub const ALL_FREE: u8 = 0xFF;

/// How many blocks a free block map's byte has a bit for.
pub const BLOCKS_PER_MAP_BYTE: u32 = 8;

/// A block's number's length, in the directory and its block map.
const BLOCK_NUMBER_SIZE: usize = size_of::<u32>();

/// The superblock's fields.
pub struct Superblock {
    pub block_size: u32,
    /// Which free block map is the file's: 1 or 2.
    pub free_map: u32,
    pub num_blocks: u32,
    /// The directory's length in bytes.
    pub directory_len: usize,
    /// The directory's block map's block.
    pub map_block: u32,
}

impl Superblock {
    pub fn bytes(&self) -> [u8; SUPERBLOCK_LEN] {
        let mut out = [0u8; SUPERBLOCK_LEN];
        out.copy_from_slice(as_bytes(&SuperBlock {
            magic: *MAGIC,
            block_size: self.block_size.into(),
            free_block_map_block: self.free_map.into(),
            num_blocks: self.num_blocks.into(),
            num_directory_bytes: crate::n32(self.directory_len).into(),
            unknown: 0.into(),
            block_map_addr: self.map_block.into(),
        }));
        out
    }
}

/// A stream's length as the directory has it: under 4 GB, and not what
/// says that a stream is nil.
pub fn stream_len(len: usize) -> Result<u32, TooLarge> {
    u32::try_from(len)
        .ok()
        .filter(|&n| n != NIL_STREAM_SIZE)
        .ok_or_else(|| TooLarge(format!("a stream of {len} bytes: a stream is under 4 GB")))
}

/// The directory of streams of `sizes` ([`stream_len`], or
/// [`NIL_STREAM_SIZE`]) in
/// `blocks`.
pub fn directory(sizes: &[u32], blocks: &[Vec<u32>]) -> Result<Vec<u8>, TooLarge> {
    let count = u32::try_from(sizes.len()).map_err(|_| TooLarge("too many streams".into()))?;
    let total: usize = blocks.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(BLOCK_NUMBER_SIZE * (1 + sizes.len() + total));
    out.extend_from_slice(&count.to_le_bytes());
    for v in sizes.iter().chain(blocks.iter().flatten()) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    Ok(out)
}

/// How many blocks the `directory` takes; an error if its block map, one
/// block, can't list as many.
pub fn directory_blocks(directory: &[u8], block_size: u32) -> Result<usize, TooLarge> {
    let n = directory.len().div_ceil(block_size as usize);
    if n * BLOCK_NUMBER_SIZE > block_size as usize {
        return Err(TooLarge(format!(
            "the stream directory needs {n} blocks, more than a block of {block_size} bytes can list (a larger /PDBPAGESIZE)"
        )));
    }
    Ok(n)
}

/// `blocks`, a file's blocks (or as many as some of them), if a file may
/// have so many ([`MAX_BLOCKS`]); else why not.
pub fn block_count(blocks: u64, block_size: u32) -> Result<u32, TooLarge> {
    u32::try_from(blocks)
        .ok()
        .filter(|&n| n <= MAX_BLOCKS)
        .ok_or_else(|| {
            let larger = if LINK_BLOCK_SIZES.iter().any(|&b| b > block_size) {
                ": a larger /PDBPAGESIZE holds more"
            } else {
                ""
            };
            TooLarge(format!(
                "it needs {blocks} blocks of {block_size} bytes, more than the {MAX_BLOCKS} a PDB may have{larger}"
            ))
        })
}

/// The directory's block map: its `blocks`, in order.
pub fn block_map(blocks: &[u32]) -> Vec<u8> {
    blocks.iter().flat_map(|b| b.to_le_bytes()).collect()
}

/// Whether `block` is one of either free block map's.
pub fn is_free_map(block: u32, block_size: u32) -> bool {
    FREE_BLOCK_MAPS.contains(&(block % block_size))
}

/// The first block that a free block map's block `block` has a bit for
/// (each byte [`BLOCKS_PER_MAP_BYTE`]).
pub fn first_mapped(block: u32, block_size: u32) -> u32 {
    (block / block_size) * block_size * BLOCKS_PER_MAP_BYTE
}

/// Fills `dst`, a free block map's block, of the blocks from `first`, in a
/// file whose `blocks` are all used: a set bit is a free block, only those
/// past the end.
pub fn fill_all_used(first: u32, blocks: usize, dst: &mut [u8]) {
    for (j, byte) in dst.iter_mut().enumerate() {
        let from = first as usize + j * BLOCKS_PER_MAP_BYTE as usize;
        *byte = (0..BLOCKS_PER_MAP_BYTE as usize)
            .filter(|bit| from + bit >= blocks)
            .fold(0, |v, bit| v | 1 << bit);
    }
}

/// Copies `bytes` from `at` into `dst`, a block, as many as it holds: how
/// many (the rest is the caller's to clear).
pub fn copy_block(bytes: &[u8], at: usize, dst: &mut [u8]) -> usize {
    let n = (bytes.len() - at).min(dst.len());
    dst[..n].copy_from_slice(&bytes[at..at + n]);
    n
}

/// Hands out blocks: first those it may use again (in order), then new ones
/// in order from a first one, but the free block maps'.
pub struct Allocator {
    pub reuse: std::vec::IntoIter<u32>,
    pub next: u32,
    pub block_size: u32,
}

impl Allocator {
    pub fn one(&mut self) -> u32 {
        if let Some(b) = self.reuse.next() {
            return b;
        }
        // (Saturating: a file of so many blocks is refused, by
        // [`block_count`], before any is used.)
        while is_free_map(self.next, self.block_size) {
            self.next = self.next.saturating_add(1);
        }
        self.next = self.next.saturating_add(1);
        self.next - 1
    }

    pub fn many(&mut self, n: usize) -> Vec<u32> {
        (0..n).map(|_| self.one()).collect()
    }
}

/// How many blocks are filled at a time on a core.
const BLOCKS_AT_ONCE: usize = 256;

/// Fills `out`, blocks of `block_size` bytes, on every core: each by
/// `fill`, given its place and its bytes.
pub fn fill_blocks(out: &mut [u8], block_size: usize, fill: impl Fn(usize, &mut [u8]) + Sync) {
    let mut parts: Vec<(usize, &mut [u8])> = out
        .chunks_mut(BLOCKS_AT_ONCE * block_size)
        .enumerate()
        .map(|(i, c)| (i * BLOCKS_AT_ONCE, c))
        .collect();
    turbonop_par::for_each_chunk_mut(&mut parts, 1, |ps| {
        for (first, dst) in ps.iter_mut() {
            for (i, block) in dst.chunks_mut(block_size).enumerate() {
                fill(*first + i, block);
            }
        }
    });
}
