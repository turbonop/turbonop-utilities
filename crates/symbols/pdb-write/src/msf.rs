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
    /// How many blocks it has (at most `u32::MAX`: more than a file may
    /// have, [`turbonop_pdb::msf::MAX_BLOCKS`]).
    pub fn block_count(&self, block_size: u32) -> u32 {
        u32::try_from(self.len.div_ceil(block_size as usize)).unwrap_or(u32::MAX)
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
    use turbonop_pdb::msf::{LINK_BLOCK_SIZES, MAX_BLOCKS, max_file_len};

    /// A stream's most bytes (the directory's length of one: under 4 GB,
    /// and not the nil one's), in whole blocks of `block_size`.
    fn longest(block_size: u32) -> usize {
        (u32::MAX as usize - 1) / block_size as usize * block_size as usize
    }

    /// Streams of `blocks` blocks of `block_size` in all (stream 0 empty):
    /// as many of the longest as they take.
    fn streams_of(blocks: usize, block_size: u32) -> Vec<usize> {
        let block_bytes = block_size as usize;
        let per = longest(block_size) / block_bytes;
        let mut lens = vec![0];
        let mut left = blocks;
        while left > 0 {
            let n = left.min(per);
            lens.push(n * block_bytes);
            left -= n;
        }
        lens
    }

    /// The most a file may have is [`MAX_BLOCKS`] blocks, at every block
    /// size link.exe writes: the streams of the largest file planned fill
    /// it to within a block of the free block maps', and a block more of
    /// them is too large; a file of 4096-byte blocks so is under 4 GB, one
    /// of 32768-byte blocks 32 GB.
    #[test]
    fn a_file_has_at_most_max_blocks() {
        assert_eq!(max_file_len(4096), 4_294_963_200);
        assert_eq!(max_file_len(32768), 34_359_705_600);
        for block_size in LINK_BLOCK_SIZES {
            let fits = |blocks: usize| Plan::new(&streams_of(blocks, block_size), block_size);
            // (The most stream blocks that fit, found by halves.)
            let (mut low, mut high) = (0usize, MAX_BLOCKS as usize + 1);
            while high - low > 1 {
                let mid = low.midpoint(high);
                if fits(mid).is_ok() {
                    low = mid;
                } else {
                    high = mid;
                }
            }
            let plan = fits(low).unwrap();
            let size = plan.size() as u64;
            assert!(size <= max_file_len(block_size), "{block_size}");
            // (The next block of a stream may take the free block maps'
            // with it.)
            let next = 1 + u64::from(FREE_MAPS_PER_INTERVAL);
            assert!(
                size + next * u64::from(block_size) > max_file_len(block_size),
                "{block_size}: {size}"
            );
            let Err(TooLarge(why)) = fits(low + 1) else {
                panic!("{block_size}: a block more fits");
            };
            assert!(why.contains(&MAX_BLOCKS.to_string()), "{why}");
            assert_eq!(why.contains("/PDBPAGESIZE"), block_size < 32768, "{why}");
        }
    }

    /// A stream of 4 GB or more is too large at every block size, before
    /// any block is given out; one just under fits a file of blocks larger
    /// than 4096 bytes (in 4096-byte blocks it is a whole file's).
    #[test]
    fn a_stream_is_under_4_gb() {
        for block_size in LINK_BLOCK_SIZES {
            assert_eq!(
                Plan::new(&[0, longest(block_size)], block_size).is_ok(),
                block_size > 4096
            );
            assert!(Plan::new(&[0, u32::MAX as usize], block_size).is_err());
            assert!(Plan::new(&[0, usize::MAX], block_size).is_err());
        }
    }

    /// Streams written ahead past the most blocks a file may have: the
    /// plan is refused (with no block numbered past them).
    #[test]
    fn placed_past_the_most_blocks_is_too_large() {
        for block_size in LINK_BLOCK_SIZES {
            let placed = [
                None,
                Some(Placed {
                    first: 0,
                    len: 4096,
                }),
            ];
            assert!(Plan::with_placed(&[0, 4096], &placed, 1, block_size).is_ok());
            assert!(Plan::with_placed(&[0, 4096], &placed, MAX_BLOCKS + 1, block_size).is_err());
            assert!(Plan::with_placed(&[0, 4096], &placed, u32::MAX, block_size).is_err());
        }
    }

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
