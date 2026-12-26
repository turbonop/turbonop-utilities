//! Reading a section: numbers of each size, LEB128s, strings.

use turbonop_core::{Endian, leb128};

/// The longest LEB128 number [`Reader`] reads: ten bytes, and one of
/// padding.
const MAX_LEB128_LEN: usize = 11;

/// A reading position in a section.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'d> {
    pub data: &'d [u8],
    pub pos: usize,
    pub endian: Endian,
}

impl<'d> Reader<'d> {
    #[inline]
    pub fn new(data: &'d [u8], pos: usize, endian: Endian) -> Self {
        Self { data, pos, endian }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    #[inline]
    pub fn bytes(&mut self, n: u64) -> Option<&'d [u8]> {
        let n = usize::try_from(n).ok()?;
        let end = self.pos.checked_add(n)?;
        let b = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(b)
    }

    #[inline]
    pub fn u8(&mut self) -> Option<u8> {
        self.bytes(1).map(|b| b[0])
    }

    /// An `n`-byte unsigned integer (1 to 8 bytes).
    #[inline]
    pub fn uint(&mut self, n: usize) -> Option<u64> {
        let b = self.bytes(n as u64)?;
        let mut v = 0u64;
        match self.endian {
            Endian::Little => {
                for &x in b.iter().rev() {
                    v = (v << 8) | u64::from(x);
                }
            }
            Endian::Big => {
                for &x in b {
                    v = (v << 8) | u64::from(x);
                }
            }
        }
        Some(v)
    }

    /// An unsigned LEB128 of at most eleven bytes (bits past bit 63
    /// dropped).
    #[inline]
    pub fn uleb(&mut self) -> Option<u64> {
        leb128::read_unsigned_bounded(self.data, &mut self.pos, MAX_LEB128_LEN).ok()
    }

    /// A signed LEB128 of at most eleven bytes (bits past bit 63 dropped).
    #[inline]
    pub fn sleb(&mut self) -> Option<i64> {
        leb128::read_signed_bounded(self.data, &mut self.pos, MAX_LEB128_LEN).ok()
    }

    /// A NUL-terminated string (without the NUL).
    #[inline]
    pub fn cstr(&mut self) -> Option<&'d [u8]> {
        let rest = self.data.get(self.pos..)?;
        let n = turbonop_core::find_nul(rest)?;
        self.pos += n + 1;
        Some(&rest[..n])
    }

    /// An initial length: the unit's extent after it, and whether it is
    /// 64-bit DWARF. `None` if it runs past the data.
    pub fn initial_length(&mut self) -> Option<(usize, usize, bool)> {
        let mut len = self.uint(4)?;
        let dwarf64 = len == 0xFFFF_FFFF;
        if dwarf64 {
            len = self.uint(8)?;
        }
        let start = self.pos;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        if end > self.data.len() {
            return None;
        }
        Some((start, end, dwarf64))
    }

    #[inline]
    pub fn offset(&mut self, dwarf64: bool) -> Option<u64> {
        self.uint(if dwarf64 { 8 } else { 4 })
    }
}

/// `v`'s low `bytes` bytes, sign-extended.
pub(crate) fn sext(v: u64, bytes: u32) -> u64 {
    let shift = 64 - 8 * bytes.clamp(1, 8);
    (((v << shift) as i64) >> shift) as u64
}
