//! The encodings ReadyToRun's tables share: integers of variable length,
//! sparse arrays, hash tables, and streams of nibbles.
//!
//! Everything here reads at an offset in the bytes given, which are a whole
//! PE section's: tables refer back to what is before them. (Native AOT's
//! tables have the same integers and hash tables: `turbonop-native-aot`
//! reads them with these.)

// (Places in a PE section are 32 bits, and what is counted here less.)
#![allow(clippy::cast_possible_truncation)]

use turbonop_core::{Error, ErrorKind, Result};

fn cut_short(at: usize) -> Error {
    Error::new(
        ErrorKind::Truncated,
        at as u64,
        "ReadyToRun table past its section",
    )
}

fn damaged(at: usize, what: &'static str) -> Error {
    Error::new(ErrorKind::Malformed, at as u64, what)
}

/// A little-endian integer of `N` bytes at `at`, as a `u32`.
fn fixed<const N: usize>(data: &[u8], at: usize) -> Result<u32> {
    let bytes = at
        .checked_add(N)
        .and_then(|end| data.get(at..end))
        .ok_or_else(|| cut_short(at))?;
    Ok(bytes
        .iter()
        .rev()
        .fold(0u32, |v, &b| (v << 8) | u32::from(b)))
}

/// The byte at `at`.
fn byte(data: &[u8], at: usize) -> Result<u8> {
    data.get(at).copied().ok_or_else(|| cut_short(at))
}

/// The unsigned integer at `at`, and where what follows it starts: the ones
/// at the bottom of its first byte say how many more bytes it has.
///
/// # Errors
///
/// If it is cut short, or no integer.
pub fn unsigned(data: &[u8], at: usize) -> Result<(u32, usize)> {
    let first = byte(data, at)?;
    Ok(match first.trailing_ones() {
        0 => (u32::from(first) >> 1, at + 1),
        1 => (fixed::<2>(data, at)? >> 2, at + 2),
        2 => (fixed::<3>(data, at)? >> 3, at + 3),
        3 => (fixed::<4>(data, at)? >> 4, at + 4),
        4 => (fixed::<4>(data, at + 1)?, at + 5),
        _ => return Err(damaged(at, "ReadyToRun integer")),
    })
}

/// The signed integer at `at` (see [`unsigned`]), and where what follows it
/// starts.
///
/// # Errors
///
/// If it is cut short, or no integer.
pub fn signed(data: &[u8], at: usize) -> Result<(i32, usize)> {
    let (value, end) = unsigned(data, at)?;
    // (Its bits are 7, 14, 21, 28, or 32.)
    let unused = match end - at {
        n @ 1..=4 => 32 - 7 * n as u32,
        _ => 0,
    };
    Ok(((value << unused).cast_signed() >> unused, end))
}

/// How many elements of a sparse array one index entry is of.
const BLOCK: u32 = 16;

/// A sparse array: an index of blocks of 16, each a tree by the four bits of
/// its elements' places.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SparseArray<'d> {
    data: &'d [u8],
    base: usize,
    len: u32,
    index_width: usize,
}

impl<'d> SparseArray<'d> {
    /// The array at `at`.
    pub(crate) fn at(data: &'d [u8], at: usize) -> Result<Self> {
        let (header, base) = unsigned(data, at)?;
        let len = header >> 2;
        let index_width = match header & 3 {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => return Err(damaged(at, "ReadyToRun array header")),
        };
        // (So that a damaged count is no more work than its bytes.)
        let index = (len.div_ceil(BLOCK) as usize).checked_mul(index_width);
        if index.is_none_or(|n| n > data.len().saturating_sub(base)) {
            return Err(damaged(at, "ReadyToRun array count"));
        }
        Ok(Self {
            data,
            base,
            len,
            index_width,
        })
    }

    /// How many elements it has room for.
    pub(crate) fn len(&self) -> u32 {
        self.len
    }

    /// Where element `index` is, if it is there.
    pub(crate) fn get(&self, index: u32) -> Result<Option<usize>> {
        if index >= self.len {
            return Ok(None);
        }
        let entry = self.base + (index / BLOCK) as usize * self.index_width;
        let offset = match self.index_width {
            1 => fixed::<1>(self.data, entry)?,
            2 => fixed::<2>(self.data, entry)?,
            _ => fixed::<4>(self.data, entry)?,
        };
        let far = || damaged(entry, "ReadyToRun array offset");
        let mut at = self.base.checked_add(offset as usize).ok_or_else(far)?;
        for bit in [8, 4, 2, 1] {
            let (node, next) = unsigned(self.data, at)?;
            if index & bit != 0 {
                if node & 2 != 0 {
                    at = at.checked_add((node >> 2) as usize).ok_or_else(far)?;
                    continue;
                }
            } else if node & 1 != 0 {
                at = next;
                continue;
            }
            // (A block with just one element is a leaf that says which.)
            let lone = node & 3 == 0 && node >> 2 == index & (BLOCK - 1);
            return Ok(lone.then_some(next));
        }
        Ok(Some(at))
    }
}

/// Where each entry of the hash table at `at` is, in the order of its
/// buckets.
///
/// # Errors
///
/// If it is damaged.
pub fn hash_entries(data: &[u8], at: usize) -> Result<Vec<usize>> {
    let header = byte(data, at)?;
    let base = at + 1;
    let width = match header & 3 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => return Err(damaged(at, "ReadyToRun hash table header")),
    };
    let buckets = 1u64.checked_shl(u32::from(header >> 2)).unwrap_or(u64::MAX);
    if buckets.saturating_mul(width) > data.len().saturating_sub(base) as u64 {
        return Err(damaged(at, "ReadyToRun hash table buckets"));
    }
    let start_of = |bucket: u64| {
        let entry = base + (bucket * width) as usize;
        let offset = match width {
            1 => fixed::<1>(data, entry),
            2 => fixed::<2>(data, entry),
            _ => fixed::<4>(data, entry),
        }?;
        base.checked_add(offset as usize)
            .ok_or_else(|| damaged(entry, "ReadyToRun hash table bucket"))
    };
    let mut entries = Vec::new();
    let mut end = 0;
    for bucket in 0..buckets {
        let mut entry = start_of(bucket)?;
        // (Buckets follow each other: a damaged table's that go back would
        // be read again and again.)
        let next = start_of(bucket + 1)?;
        if entry < end || next < entry {
            return Err(damaged(entry, "ReadyToRun hash table bucket"));
        }
        end = next;
        while entry < end {
            // (Its hash's low byte, then how far from here it is.)
            let from = entry + 1;
            let (delta, next) = signed(data, from)?;
            let to = from.checked_add_signed(delta as isize);
            entries.push(
                to.filter(|&t| t < data.len())
                    .ok_or_else(|| damaged(from, "ReadyToRun hash table entry"))?,
            );
            entry = next;
        }
    }
    Ok(entries)
}

/// A stream of nibbles, each byte's low one first.
#[derive(Clone, Debug)]
pub(crate) struct Nibbles<'d> {
    data: &'d [u8],
    /// Twice the byte's place, plus one for its high nibble.
    at: usize,
}

impl<'d> Nibbles<'d> {
    /// The nibbles from byte `at` on.
    pub(crate) fn at(data: &'d [u8], at: usize) -> Self {
        Self {
            data,
            at: at.saturating_mul(2),
        }
    }

    /// The first byte none of whose nibbles has been read.
    pub(crate) fn next_byte(&self) -> usize {
        self.at.div_ceil(2)
    }

    fn nibble(&mut self) -> Result<u8> {
        let b = byte(self.data, self.at / 2)?;
        let nibble = if self.at.is_multiple_of(2) {
            b & 0xF
        } else {
            b >> 4
        };
        self.at += 1;
        Ok(nibble)
    }

    /// The next integer: three bits a nibble, the highest first, each but
    /// the last with its top bit set.
    pub(crate) fn unsigned(&mut self) -> Result<u32> {
        let mut value = 0u32;
        // (32 bits are 11 nibbles.)
        for _ in 0..11 {
            let nibble = self.nibble()?;
            value = (value << 3) | u32::from(nibble & 7);
            if nibble & 8 == 0 {
                return Ok(value);
            }
        }
        Err(damaged(self.at / 2, "ReadyToRun nibble integer"))
    }

    /// The next integer that has a sign, in its lowest bit.
    pub(crate) fn signed(&mut self) -> Result<i32> {
        let written = self.unsigned()?;
        let value = (written >> 1).cast_signed();
        Ok(if written & 1 == 0 { value } else { -value })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers() {
        for (bytes, value) in [
            (&[0x00][..], 0u32),
            (&[0xFE], 127),
            (&[0x01, 0x02], 0x80),
            (&[0xFD, 0xFF], 0x3FFF),
            (&[0x03, 0x00, 0x02], 0x4000),
            (&[0x07, 0x00, 0x00, 0x02], 0x20_0000),
            (&[0x0F, 0x78, 0x56, 0x34, 0x12], 0x1234_5678),
        ] {
            assert_eq!(unsigned(bytes, 0), Ok((value, bytes.len())), "{bytes:x?}");
            for n in 0..bytes.len() {
                assert!(unsigned(&bytes[..n], 0).is_err());
            }
        }
        assert!(unsigned(&[0x1F; 8], 0).is_err());
        assert_eq!(signed(&[0xFE], 0), Ok((-1, 1)));
        assert_eq!(signed(&[0x7E], 0), Ok((63, 1)));
        assert_eq!(signed(&[0xFD, 0xFF], 0), Ok((-1, 2)));
        assert_eq!(signed(&[0x0F, 0xFE, 0xFF, 0xFF, 0xFF], 0), Ok((-2, 5)));
    }

    /// Room for 20: of the first block, elements 1 and 9; of the second, 19
    /// alone.
    #[test]
    fn sparse_arrays() {
        let header = 20 << 3;
        let mut d = vec![0xEE, header];
        // Its blocks' places, from the index's.
        d.extend([2, 8]);
        // Bit 8: both; the higher is 4 on.
        d.push((3 | (4 << 2)) << 1);
        // Element 1: a leaf of its four bits.
        d.push(1 << 3);
        d.push(0xAA);
        d.push(0xEE);
        // Element 9.
        d.push(9 << 3);
        d.push(0xBB);
        // (The second block.)
        d.extend([3 << 3, 0xCC]);
        let a = SparseArray::at(&d, 1).unwrap();
        assert_eq!(a.len(), 20);
        let found: Vec<(u32, u8)> = (0..25)
            .filter_map(|i| a.get(i).unwrap().map(|at| (i, d[at])))
            .collect();
        assert_eq!(found, [(1, 0xAA), (9, 0xBB), (19, 0xCC)]);
        // A count no index is there for.
        assert!(SparseArray::at(&[0x0F, 0xFC, 0xFF, 0xFF, 0xFF, 0], 0).is_err());
    }

    #[test]
    fn hash_tables() {
        // Two buckets: one entry, and two.
        let d = [
            1 << 2,
            3,
            5,
            9,
            0x11,
            12,
            0x22,
            10,
            0x33,
            8,
            0,
            0xA,
            0xB,
            0xC,
        ];
        let at = hash_entries(&d, 0).unwrap();
        assert_eq!(
            at.iter().map(|&a| d[a]).collect::<Vec<_>>(),
            [0xA, 0xB, 0xC]
        );
        // One that goes back.
        assert!(hash_entries(&[1 << 2, 5, 4, 5, 0, 0, 0, 0], 0).is_err());
        assert!(hash_entries(&[0x7C, 0, 0], 0).is_err());
        for n in 0..10 {
            assert!(hash_entries(&d[..n], 0).is_err(), "{n}");
        }
    }

    #[test]
    fn nibbles() {
        let mut n = Nibbles::at(&[0xEE, 0x97, 0x28], 1);
        assert_eq!(n.unsigned(), Ok(7));
        // 9, 8, 2: the highest first.
        assert_eq!(n.unsigned(), Ok((1 << 6) | 2));
        assert_eq!(n.next_byte(), 3);
        assert!(n.unsigned().is_err());
        assert!(Nibbles::at(&[0xFF; 32], 0).unsigned().is_err());
    }
}
