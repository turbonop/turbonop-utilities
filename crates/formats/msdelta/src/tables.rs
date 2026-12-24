//! The codes a target is compressed with, and where in it each begins.

use alloc::vec::Vec;

use turbonop_core::{Error, ErrorKind, Result};

use crate::bits::Bits;
use crate::code::{Code, LONGEST};

/// The main code's symbols: the bytes, and eight lengths of copies from each
/// of 43 slots.
const MAIN: usize = 256 + 8 * 43;
/// The symbols of the code of copies' lengths.
const LENGTHS: usize = 256;
/// The symbols of the code of distances' low digits.
const DIGITS: usize = 16;
/// All of a table's lengths.
const ALL: usize = MAIN + LENGTHS + DIGITS;
/// The symbols of the code the tables are written in.
const WRITTEN: usize = 39;

/// The three codes.
#[derive(Clone, Debug)]
pub(crate) struct Table {
    /// Where it begins, in the source and target as one.
    pub start: u64,
    pub main: Code,
    pub lengths: Code,
    pub digits: Code,
}

impl Table {
    fn new(start: u64, all: &[u8]) -> Option<Self> {
        Some(Self {
            start,
            main: Code::new(&all[..MAIN])?,
            lengths: Code::new(&all[MAIN..MAIN + LENGTHS])?,
            digits: Code::new(&all[MAIN + LENGTHS..])?,
        })
    }

    /// The codes of a small target, which has none of its own.
    fn default_lengths() -> [u8; ALL] {
        let mut all = [4; ALL];
        all[..424].fill(9);
        all[424..MAIN].fill(10);
        all[MAIN..MAIN + LENGTHS].fill(8);
        all
    }
}

/// The tables, in order: at least one.
pub(crate) fn read(bits: &mut Bits<'_>) -> Result<Vec<Table>> {
    let malformed = |bits: &Bits<'_>| bits.error(ErrorKind::Malformed, "delta's code");
    if bits.bit()? {
        let table = Table::new(0, &Table::default_lengths()).ok_or_else(|| malformed(bits))?;
        return Ok([table].into());
    }
    let count = bits.number()?;
    let mut starts = Vec::new();
    let mut start = 0u64;
    for _ in 0..count {
        start = start.saturating_add(bits.number()?);
        starts.push(start);
    }
    let mut written = [0; WRITTEN];
    for length in &mut written {
        *length = byte(bits.low(4)?);
    }
    let written = Code::new(&written).ok_or_else(|| malformed(bits))?;
    let mut last = [0; ALL];
    let mut tables = Vec::new();
    for start in starts {
        last = lengths(bits, &written, &last)?;
        tables.push(Table::new(start, &last).ok_or_else(|| malformed(bits))?);
    }
    if tables.is_empty() {
        return Err(malformed(bits));
    }
    Ok(tables)
}

/// A small number, as a length.
fn byte(n: u32) -> u8 {
    u8::try_from(n).unwrap_or(u8::MAX)
}

/// A table's lengths, `last` the one's before it.
fn lengths(bits: &mut Bits<'_>, written: &Code, last: &[u8; ALL]) -> Result<[u8; ALL]> {
    let malformed =
        |bits: &Bits<'_>| -> Error { bits.error(ErrorKind::Malformed, "delta's table of codes") };
    let mut all = [0; ALL];
    let mut at = 0;
    while at < ALL {
        let symbol = written.symbol(bits)?;
        let length = match symbol {
            0..=16 => byte(symbol),
            17..=19 => last[at] + byte(symbol - 16),
            20..=22 => last[at]
                .checked_sub(byte(symbol - 19))
                .ok_or_else(|| malformed(bits))?,
            _ => {
                let size = (symbol - 23) % 8;
                let run = match size {
                    0..=2 => size + 1,
                    _ => (1 << (size - 1)) + bits.low(size - 1)?,
                };
                let end = at + run as usize;
                if end > ALL {
                    return Err(malformed(bits));
                }
                if symbol < 31 {
                    let again = at.checked_sub(1).map_or(0, |before| all[before]);
                    all[at..end].fill(again);
                } else {
                    all[at..end].copy_from_slice(&last[at..end]);
                }
                at = end;
                continue;
            }
        };
        if usize::from(length) > LONGEST {
            return Err(malformed(bits));
        }
        all[at] = length;
        at += 1;
    }
    Ok(all)
}
