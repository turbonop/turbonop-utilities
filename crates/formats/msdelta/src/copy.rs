//! The target: bytes, and copies from the source and from itself.

use alloc::vec::Vec;

use turbonop_core::{ErrorKind, Result};

use crate::bits::Bits;
use crate::tables::{self, Table};

/// The target, of `size` bytes, that `patch` makes of `source`.
pub(crate) fn target(source: &[u8], patch: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut bits = Bits::new(patch, 0)?;
    if bits.bit()? {
        return Err(bits.error(ErrorKind::Unsupported, "delta of an executable"));
    }
    let tables = tables::read(&mut bits)?;
    let mut tables = tables.iter().peekable();
    let mut table = tables.next();
    let mut out: Vec<u8> = Vec::new();
    let mut distances = Distances {
        source: source.len() as u64,
        last: [0; 3],
    };
    while out.len() < size {
        let at = source.len() as u64 + out.len() as u64;
        while tables.peek().is_some_and(|t| t.start <= at) {
            table = tables.next();
        }
        let Some(table) = table else { break };
        let symbol = table.main.symbol(&mut bits)?;
        if let Ok(byte) = u8::try_from(symbol) {
            out.push(byte);
            continue;
        }
        let copy = symbol - 256;
        let distance = distances.next(copy / 8, table, &mut bits)?;
        let length = match copy % 8 {
            0 => long_length(table, &mut bits)?,
            n => u64::from(n) + 1,
        };
        let start = at
            .checked_sub(distance)
            .filter(|_| distance > 0)
            .ok_or_else(|| bits.error(ErrorKind::Malformed, "delta's distance"))?;
        if length > (size - out.len()) as u64 {
            return Err(bits.error(ErrorKind::Malformed, "delta's length"));
        }
        // (Both are within the two texts.)
        let whole = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
        copy_within(source, &mut out, whole(start), whole(length));
    }
    Ok(out)
}

/// Adds `length` bytes to `out` from `start` in `source` and `out` as one
/// text, which may be bytes it adds.
fn copy_within(source: &[u8], out: &mut Vec<u8>, start: usize, length: usize) {
    let mut length = length;
    let mut start = start;
    if let Some(rest) = source.get(start..).filter(|r| !r.is_empty()) {
        let taken = rest.len().min(length);
        out.extend_from_slice(&rest[..taken]);
        length -= taken;
        start += taken;
    }
    let mut from = start - source.len().min(start);
    while length > 0 {
        let taken = (out.len() - from).min(length);
        out.extend_from_within(from..from + taken);
        length -= taken;
        from += taken;
    }
}

/// A copy's length, where its main symbol doesn't have it.
fn long_length(table: &Table, bits: &mut Bits<'_>) -> Result<u64> {
    let symbol = u64::from(table.lengths.symbol(bits)?);
    if symbol > 0 {
        return Ok(8 + symbol);
    }
    let power = 8 + bits.run_until(true, 24, "delta's length")?;
    Ok(8 + (1 << power) + u64::from(bits.low(power)?))
}

/// What copies' distances are read by: the source's size, and the last
/// three, the latest first.
struct Distances {
    source: u64,
    last: [u64; 3],
}

impl Distances {
    /// The distance of a copy from `slot`.
    fn next(&mut self, slot: u32, table: &Table, bits: &mut Bits<'_>) -> Result<u64> {
        let distance = match slot {
            0..=2 => self.shifted(slot, bits)?,
            3 => self.source,
            4..=6 => self.last[slot as usize - 4],
            7 => {
                let ones = bits.run_until(false, 4, "delta's distance")?;
                let more = 4 * ((1 << ones) - 1) + bits.low(ones + 2)?;
                by_power(43 + more, table, bits)?
            }
            _ => by_power(slot, table, bits)?,
        };
        let known = self.last.iter().position(|&d| d == distance).unwrap_or(2);
        self.last[..=known].rotate_right(1);
        self.last[0] = distance;
        Ok(distance)
    }

    /// The source's size and a shift, of 14, 16, or 18 bits: past what the
    /// narrower ones reach, either way.
    fn shifted(&self, slot: u32, bits: &mut Bits<'_>) -> Result<u64> {
        const REACHED: [u64; 3] = [0, 1 << 13, (1 << 13) + (1 << 15)];
        let width = 14 + 2 * slot;
        let reached = REACHED[slot as usize];
        let half = 1u64 << (width - 1);
        let value = u64::from(bits.low(width)?);
        let distance = match value.checked_sub(half) {
            Some(more) => self.source.checked_add(more + reached),
            None => self.source.checked_sub(half - value + reached),
        };
        distance.ok_or_else(|| bits.error(ErrorKind::Malformed, "delta's distance"))
    }
}

/// The distance of `slot`, 8 or more: 1, 2, or 3, or one of two halves of a
/// power of two and the bits below.
fn by_power(slot: u32, table: &Table, bits: &mut Bits<'_>) -> Result<u64> {
    if slot < 11 {
        return Ok(u64::from(slot) - 7);
    }
    let below = (slot - 9) / 2;
    if below > 32 {
        return Err(bits.error(ErrorKind::Malformed, "delta's distance"));
    }
    let high = u64::from(2 + (slot - 9) % 2) << below;
    let low = if below < 4 {
        u64::from(bits.low(below)?)
    } else {
        let upper = u64::from(bits.low(below - 4)?) << 4;
        upper | u64::from(table.digits.symbol(bits)?)
    };
    Ok(high + low)
}
