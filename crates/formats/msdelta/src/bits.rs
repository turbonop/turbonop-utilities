//! A stream of bits, each byte's lowest first.

use turbonop_core::{Error, ErrorKind, Result};

/// A stream being read.
#[derive(Clone, Debug)]
pub(crate) struct Bits<'d> {
    data: &'d [u8],
    /// The next bit.
    at: usize,
    /// The bits it has.
    len: usize,
    /// Where `data` is in the file, for errors.
    offset: u64,
}

impl<'d> Bits<'d> {
    /// The stream `data`, whose first three bits say how many of the last
    /// byte's are unused.
    pub fn new(data: &'d [u8], offset: u64) -> Result<Self> {
        let mut bits = Self {
            data,
            at: 0,
            len: data.len().saturating_mul(8),
            offset,
        };
        let unused = bits.low(3)?;
        bits.len = bits.len.saturating_sub(unused as usize);
        Ok(bits)
    }

    /// An error of `kind` here.
    pub fn error(&self, kind: ErrorKind, what: &'static str) -> Error {
        Error::new(kind, self.offset + (self.at / 8) as u64, what)
    }

    /// The next bit.
    #[inline]
    pub fn bit(&mut self) -> Result<bool> {
        if self.at >= self.len {
            return Err(self.error(ErrorKind::Truncated, "delta"));
        }
        let bit = self.data[self.at / 8] >> (self.at % 8) & 1;
        self.at += 1;
        Ok(bit != 0)
    }

    /// The next `count` bits (at most 32), the lowest first.
    #[inline]
    pub fn low(&mut self, count: u32) -> Result<u32> {
        let mut value = 0;
        for i in 0..count {
            value |= u32::from(self.bit()?) << i;
        }
        Ok(value)
    }

    /// How many bits come before the next one that is `end`, which is read
    /// too; more than `most` is an error.
    pub fn run_until(&mut self, end: bool, most: u32, what: &'static str) -> Result<u32> {
        let mut count = 0;
        while self.bit()? != end {
            count += 1;
            if count > most {
                return Err(self.error(ErrorKind::Malformed, what));
            }
        }
        Ok(count)
    }

    /// A number: its hexadecimal digits past the first counted by zeros, a
    /// one, and the digits, the lowest first.
    pub fn number(&mut self) -> Result<u64> {
        let more = self.run_until(true, 15, "delta's number")?;
        let mut value = 0;
        for digit in 0..=more {
            value |= u64::from(self.low(4)?) << (4 * digit);
        }
        Ok(value)
    }

    /// A buffer: its length, and from the next whole byte its bytes.
    pub fn buffer(&mut self) -> Result<&'d [u8]> {
        let len = self.number()?;
        let start = self.at.div_ceil(8);
        let bytes = usize::try_from(len)
            .ok()
            .and_then(|len| self.data.get(start..start.checked_add(len)?))
            .ok_or_else(|| self.error(ErrorKind::Truncated, "delta's buffer"))?;
        self.at = (start + bytes.len()) * 8;
        Ok(bytes)
    }
}
