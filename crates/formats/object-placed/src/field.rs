//! Where relocations' values go: the bits of an instruction or a word, and
//! which bits of the value each holds.

use turbonop_core::Endian;

/// What is read and written at once, and how it is ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unit {
    /// A little-endian word of 32 bits, whatever the file's byte order: an
    /// instruction of ARM64, RISC-V, or LoongArch.
    Little,
    /// A word of 32 bits in the file's byte order: an instruction of A32,
    /// PowerPC, or MIPS.
    Word,
    /// Two halfwords, each in the file's byte order, the first the high one:
    /// an instruction of T32 or microMIPS.
    Halves,
    /// [`Unit::Halves`], two of whose bits (13 and 11) are inverted if its
    /// sign (26) is clear: T32's `B` and `BL`.
    ThumbBranch,
    /// Two words of 32 bits, each in the file's byte order, the first the
    /// high one: a prefixed instruction of PowerPC.
    Prefixed,
    /// A number of so many bytes (1 to 8), in the file's byte order.
    Bytes(u8),
}

impl Unit {
    /// Its size in bytes.
    pub(crate) const fn size(self) -> u8 {
        match self {
            Unit::Little | Unit::Word | Unit::Halves | Unit::ThumbBranch => 4,
            Unit::Prefixed => 8,
            Unit::Bytes(n) => n,
        }
    }

    /// The bytes' order as those of one number, most significant first:
    /// calls `f` with each one's index and how far it is shifted.
    fn order(self, endian: Endian, mut f: impl FnMut(usize, u32)) {
        let size = usize::from(self.size());
        // (Groups of bytes, the first the most significant.)
        let (group, big) = match self {
            Unit::Little => (4, false),
            Unit::Word | Unit::Prefixed => (4, endian == Endian::Big),
            Unit::Halves | Unit::ThumbBranch => (2, endian == Endian::Big),
            Unit::Bytes(_) => (size.max(1), endian == Endian::Big),
        };
        for i in 0..size {
            let (g, k) = (i / group, i % group);
            let place = if big { k } else { group - 1 - k };
            let from_top = g * group + place;
            f(i, 8 * u32::try_from(size - 1 - from_top).unwrap_or(0));
        }
    }

    fn read(self, bytes: &[u8], endian: Endian) -> Option<u64> {
        let bytes = bytes.get(..usize::from(self.size()))?;
        let mut v = 0u64;
        self.order(endian, |i, shift| v |= u64::from(bytes[i]) << shift);
        Some(self.unmixed(v))
    }

    fn write(self, bytes: &mut [u8], endian: Endian, v: u64) {
        let v = self.unmixed(v);
        self.order(endian, |i, shift| {
            if let Some(b) = bytes.get_mut(i) {
                *b = (v >> shift & 0xFF) as u8;
            }
        });
    }

    /// `v` with its inverted bits as they are meant, or back.
    fn unmixed(self, v: u64) -> u64 {
        if self == Unit::ThumbBranch && v >> 26 & 1 == 0 {
            v ^ (1 << 13 | 1 << 11)
        } else {
            v
        }
    }
}

/// Some of a value's bits, in a unit: from bit `value` of the value, `width`
/// of them, at bit `at` of the unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Piece {
    pub(crate) value: u8,
    pub(crate) width: u8,
    pub(crate) at: u8,
}

/// A piece: from bit `value` of the value, `width` bits at bit `at`.
pub(crate) const fn bits(value: u8, width: u8, at: u8) -> Piece {
    Piece { value, width, at }
}

/// Where a value goes in one unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Field {
    /// How far past the relocation's place it is.
    pub(crate) offset: u8,
    pub(crate) unit: Unit,
    /// Which bits go where (none: a number's, all of them).
    pub(crate) pieces: &'static [Piece],
    /// Added to the value before its bits are taken: half of what the low
    /// part, which is signed, holds.
    pub(crate) rounding: u64,
    /// The signed value's bits, if it must fit them (0: it needn't).
    pub(crate) range: u8,
}

impl Field {
    pub(crate) const fn new(unit: Unit, pieces: &'static [Piece], range: u8) -> Field {
        Field {
            offset: 0,
            unit,
            pieces,
            rounding: 0,
            range,
        }
    }

    /// A number of `n` bytes.
    pub(crate) const fn bytes(n: u8) -> Field {
        Field::new(Unit::Bytes(n), &[], 0)
    }

    pub(crate) const fn rounded(mut self, rounding: u64) -> Field {
        self.rounding = rounding;
        self
    }

    pub(crate) const fn past(mut self, offset: u8) -> Field {
        self.offset = offset;
        self
    }

    fn pieces(&self) -> impl Iterator<Item = Piece> + '_ {
        let whole = self
            .pieces
            .is_empty()
            .then_some(bits(0, 8 * self.unit.size(), 0));
        self.pieces.iter().copied().chain(whole)
    }

    /// What the field holds in `bytes` (from the relocation's place on),
    /// its highest bit its sign.
    pub(crate) fn get(&self, bytes: &[u8], endian: Endian) -> Option<i64> {
        let word = self
            .unit
            .read(bytes.get(usize::from(self.offset)..)?, endian)?;
        let mut v = 0u64;
        let mut top = 0u32;
        for p in self.pieces() {
            v |= (word >> p.at & ones(p.width)) << p.value;
            top = top.max(u32::from(p.value) + u32::from(p.width));
        }
        Some(sign_extended(v, top))
    }

    /// Puts `value` in the field in `bytes`: `false`, and nothing written, if
    /// it doesn't fit or they are too few.
    pub(crate) fn put(&self, bytes: &mut [u8], endian: Endian, value: u64) -> bool {
        let v = value.wrapping_add(self.rounding);
        if self.range != 0 && sign_extended(v, u32::from(self.range)) != v.cast_signed() {
            return false;
        }
        let Some(bytes) = bytes.get_mut(usize::from(self.offset)..) else {
            return false;
        };
        let Some(mut word) = self.unit.read(bytes, endian) else {
            return false;
        };
        for p in self.pieces() {
            let mask = ones(p.width);
            word = word & !(mask << p.at) | (v >> p.value & mask) << p.at;
        }
        self.unit.write(bytes, endian, word);
        true
    }
}

/// `n` bits, all set.
const fn ones(n: u8) -> u64 {
    if n >= 64 { u64::MAX } else { (1 << n) - 1 }
}

/// The number the low `n` bits of `v` are.
pub(crate) const fn sign_extended(v: u64, n: u32) -> i64 {
    if n == 0 || n >= 64 {
        return v.cast_signed();
    }
    (v << (64 - n)).cast_signed() >> (64 - n)
}
