//! The MSF 7.00 container: streams laid out in blocks, the free block
//! map, the stream directory and its block map.
//!
//! Blocks are allocated in order (skipping the free block maps' blocks,
//! which repeat every block-size blocks), so each stream's blocks are
//! mostly contiguous; the file is then filled block by block on every
//! core.

mod compact;
mod parts;
mod plan;
mod update;

pub use compact::compact;
pub use plan::{Plan, write};
pub use update::{NewStream, Update, UpdateError, Write};

use turbonop_pdb::msf::{BLOCKS_BEFORE_DATA, FREE_BLOCK_MAPS};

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
        let block_size = self.block_size as usize;
        self.blocks[stream][offset / block_size] as usize * block_size + offset % block_size
    }
}

/// How many blocks of each interval of block-size blocks are free block
/// maps' ([`FREE_BLOCK_MAPS`]).
const FREE_MAPS_PER_INTERVAL: u32 = 2;
const _: () = assert!(FREE_BLOCK_MAPS.len() == FREE_MAPS_PER_INTERVAL as usize);

/// The `i`th of the blocks a stream may have (from 0): the file's blocks
/// but the superblock and the free block maps', in order (3, 4, ...,
/// block size, block size + 3, ...).
pub fn data_block(block_size: u32, i: u32) -> u32 {
    let per_interval = block_size - FREE_MAPS_PER_INTERVAL;
    (i / per_interval) * block_size + BLOCKS_BEFORE_DATA + i % per_interval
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

/// Where each piece of each stream starts in it.
pub fn piece_starts(streams: &[Pieces<'_>]) -> Vec<Vec<usize>> {
    streams.iter().map(|p| starts(p, |p| p.len())).collect()
}

/// Where each of `parts` starts, one after another, of `len` each.
fn starts<T>(parts: &[T], len: impl Fn(&T) -> usize) -> Vec<usize> {
    let mut at = 0;
    parts
        .iter()
        .map(|p| {
            let end = at + len(p);
            std::mem::replace(&mut at, end)
        })
        .collect()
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
