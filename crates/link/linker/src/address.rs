//! Addresses in the image, a type apart from sizes and offsets.

use std::fmt;
use std::ops::{Add, AddAssign, Rem, Sub};

/// An address relative to the image's base. A size added to one is another;
/// one less another, a size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rva(u32);

impl Rva {
    /// The image's start.
    pub const ZERO: Rva = Rva(0);

    /// The address `at`, as a file has it.
    #[inline]
    pub const fn new(at: u32) -> Rva {
        Rva(at)
    }

    /// Its number, for a file.
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// The address whose bytes in a file are `bytes`.
    #[inline]
    pub const fn from_le_bytes(bytes: [u8; 4]) -> Rva {
        Rva(u32::from_le_bytes(bytes))
    }

    /// Its bytes, in a file.
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; 4] {
        self.0.to_le_bytes()
    }

    /// The address `size` past it, if there is one.
    #[inline]
    pub fn checked_add(self, size: u32) -> Option<Rva> {
        self.0.checked_add(size).map(Rva)
    }

    /// How far past `from` it is, if it isn't before that.
    #[inline]
    pub fn checked_sub(self, from: Rva) -> Option<u32> {
        self.0.checked_sub(from.0)
    }

    /// How far past `from` it is; 0 before that.
    #[inline]
    pub const fn saturating_sub(self, from: Rva) -> u32 {
        self.0.saturating_sub(from.0)
    }

    /// How far past `from` it is; before that, from 2^32 down.
    #[inline]
    pub const fn wrapping_sub(self, from: Rva) -> u32 {
        self.0.wrapping_sub(from.0)
    }

    /// Whether it is a multiple of `align`.
    #[inline]
    pub const fn is_aligned(self, align: u32) -> bool {
        self.0.is_multiple_of(align)
    }

    /// The address `size` past it; the last one there is, if that's past
    /// 32 bits.
    #[inline]
    #[must_use]
    pub const fn saturating_add(self, size: u32) -> Rva {
        Rva(self.0.saturating_add(size))
    }

    /// The address `size` past it, past 32 bits from 0 again.
    #[inline]
    #[must_use]
    pub const fn wrapping_add(self, size: u32) -> Rva {
        Rva(self.0.wrapping_add(size))
    }

    /// The address its page starts at.
    #[inline]
    pub const fn page(self) -> Rva {
        Rva(self.0 & !(crate::config::PAGE - 1))
    }

    /// The first address from it that is a multiple of `align`.
    #[inline]
    #[must_use]
    pub fn align_up(self, align: u32) -> Rva {
        Rva(crate::layout::align_up(self.0, align))
    }
}

/// How far past a multiple of a size it is.
impl Rem<u32> for Rva {
    type Output = u32;

    #[inline]
    fn rem(self, size: u32) -> u32 {
        self.0 % size
    }
}

impl Add<u32> for Rva {
    type Output = Rva;

    #[inline]
    fn add(self, size: u32) -> Rva {
        Rva(self.0 + size)
    }
}

impl AddAssign<u32> for Rva {
    #[inline]
    fn add_assign(&mut self, size: u32) {
        self.0 += size;
    }
}

impl Sub for Rva {
    type Output = u32;

    #[inline]
    fn sub(self, from: Rva) -> u32 {
        self.0 - from.0
    }
}

impl Sub<u32> for Rva {
    type Output = Rva;

    #[inline]
    fn sub(self, size: u32) -> Rva {
        Rva(self.0 - size)
    }
}

impl From<Rva> for u64 {
    #[inline]
    fn from(at: Rva) -> u64 {
        u64::from(at.0)
    }
}

impl From<Rva> for i64 {
    #[inline]
    fn from(at: Rva) -> i64 {
        i64::from(at.0)
    }
}

impl From<Rva> for turbonop_core::U32Le {
    #[inline]
    fn from(at: Rva) -> turbonop_core::U32Le {
        at.0.into()
    }
}

impl fmt::LowerHex for Rva {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

impl fmt::UpperHex for Rva {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::UpperHex::fmt(&self.0, f)
    }
}
