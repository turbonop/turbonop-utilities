//! Prefix codes, given by their symbols' lengths.

use alloc::vec::Vec;

use turbonop_core::{ErrorKind, Result};

use crate::bits::Bits;

/// The longest code a length can say.
pub(crate) const LONGEST: usize = 22;

/// A prefix code: the longest codes first, from 0, and of a length by
/// symbol.
#[derive(Clone, Debug)]
pub(crate) struct Code {
    /// Of each length: its first code, how many there are, and where its
    /// symbols begin in `symbols`.
    lengths: [(u32, u32, u32); LONGEST + 1],
    symbols: Vec<u16>,
}

impl Code {
    /// The code whose symbol `i` has the length `lengths[i]` (0: none);
    /// `None` if there can be no such code.
    pub fn new(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u32; LONGEST + 1];
        for &length in lengths {
            *counts.get_mut(usize::from(length))? += 1;
        }
        let mut table = [(0, 0, 0); LONGEST + 1];
        let mut code = 0u32;
        let mut symbol = 0u32;
        let total: u32 = counts[1..].iter().sum();
        for length in (1..=LONGEST).rev() {
            // (Those one longer pair up below this length's: one left over
            // leaves none for a shorter code.)
            if !code.is_multiple_of(2) && symbol < total {
                return None;
            }
            code /= 2;
            table[length] = (code, counts[length], symbol);
            code += counts[length];
            symbol += counts[length];
            if code > 1 << length {
                return None;
            }
        }
        let mut symbols = Vec::with_capacity(symbol as usize);
        for length in (1..=LONGEST).rev().filter(|&l| counts[l] > 0) {
            symbols.extend(
                (0u16..)
                    .zip(lengths)
                    .filter(|(_, l)| usize::from(**l) == length)
                    .map(|(s, _)| s),
            );
        }
        Some(Self {
            lengths: table,
            symbols,
        })
    }

    /// The next symbol of `bits`.
    #[inline]
    pub fn symbol(&self, bits: &mut Bits<'_>) -> Result<u32> {
        let mut code = 0u32;
        for &(first, count, symbols) in &self.lengths[1..] {
            code = code << 1 | u32::from(bits.bit()?);
            // (One below the first of its length is the start of a longer.)
            if let Some(i) = code.checked_sub(first) {
                if i >= count {
                    break;
                }
                return Ok(u32::from(self.symbols[(symbols + i) as usize]));
            }
        }
        Err(bits.error(ErrorKind::Malformed, "delta's code"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_longest_codes_come_first() {
        // 2: 00, 3: 01, 1: 1.
        let code = Code::new(&[0, 1, 2, 2]).unwrap();
        // (Three bits of the byte's unused count, then the codes.)
        let data = [0b0001_0000, 0];
        let mut bits = Bits::new(&data, 0).unwrap();
        // 0,1 (3); 0,0 (2); 0,0 (2)
        assert_eq!(code.symbol(&mut bits).unwrap(), 3);
        assert_eq!(code.symbol(&mut bits).unwrap(), 2);
    }

    #[test]
    fn impossible_codes_are_refused() {
        assert!(Code::new(&[1, 1, 1]).is_none());
        assert!(Code::new(&[1, 2, 2, 2]).is_none());
        assert!(Code::new(&[23]).is_none());
        // One symbol alone, and none.
        assert!(Code::new(&[0, 1]).is_some());
        assert!(Code::new(&[0, 0]).is_some());
    }
}
