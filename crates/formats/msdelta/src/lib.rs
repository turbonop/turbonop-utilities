//! Windows' binary deltas (`PA30`, which `msdelta.dll` makes and applies):
//! a file as its differences from another, applied here without Windows. The
//! manifests in `WinSxS` are kept as such deltas (after the four bytes
//! `DCM\x01`), all from one base manifest, which the servicing stack's
//! `wcp.dll` has as a resource ([`BASE_MANIFEST`]).
//!
//! Microsoft documents the functions and not the format. This is what the
//! format was found to be by black-box experiment: files of our own given to
//! `CreateDeltaB`, and what it made of them compared; then deltas decoded
//! here and by `ApplyDeltaB`. No code was disassembled, and no other
//! description of the format was used.
//!
//! # The format
//!
//! `PA30`, a time (a `FILETIME`), then two streams of bits, each byte's
//! lowest bit first. A stream begins with three bits: how many bits of its
//! last byte are unused.
//!
//! - **A number** is as many zero bits as it has hexadecimal digits past the
//!   first, a one, and the digits, the lowest first, each its lowest bit
//!   first.
//! - **A buffer** is its length (a number), then from the next whole byte its
//!   bytes.
//! - **The header**: five numbers (the set of file types and the type, both 1
//!   for a file of no known kind; flags; the target's size; the hash's
//!   algorithm), and three buffers: the hash, what is to be done to the
//!   source first (empty for a file of no known kind), and the second
//!   stream.
//! - **The second stream** is the target, compressed: a bit (0; what 1 means
//!   wasn't seen), a bit that says whether the codes are the default ones,
//!   the codes if not, and symbols until the target is whole.
//!
//! ## Symbols
//!
//! The source and the target so far are one text, which a copy's distance
//! goes back into. Three prefix codes: 600 main symbols, 256 lengths, 16 low
//! digits of distances. A main symbol under 256 is a byte. Any other is a
//! copy: with `m` the symbol less 256, `m % 8` is its length less one, or 0
//! for a length that follows, and `m / 8` is where from (`S` is the source's
//! size):
//!
//! | Slot | Distance |
//! | --- | --- |
//! | 0, 1, 2 | `S`, and a signed shift that follows (14, 16, or 18 bits), each slot's going on where the last's ends: ±8,192, ±40,960, ±172,032 |
//! | 3 | `S`: the same place in the source |
//! | 4, 5, 6 | one of the last three distances, the latest first |
//! | 7 | slots past 42: ones, a zero, and two more bits than there were ones |
//! | 8, 9, 10 | 1, 2, 3 |
//! | 11 and on | two slots for each power of two from 4, its first half and its second, and the bits below; of four and more of them, the lowest four by their own code, after the others |
//!
//! A length that follows is a length symbol and 8, or, for the symbol 0,
//! longer: zeros, a one, and 8 more bits than there were zeros, below their
//! own power of two; and 8.
//!
//! ## Codes
//!
//! A code is its symbols' lengths. The longest codes come first, from 0, and
//! of a length by symbol. By default the main code's lengths are 9 for the
//! first 424 symbols, and 10; the others' are 8 and 4.
//!
//! Else: the number of tables, and how far each begins past the last one's
//! beginning in the text of source and target (the first, at the target's).
//! Then a code of 39 symbols (4 bits for each length), in which every
//! table's 872 lengths are written: 0 to 16 a length; 17 to 19 the last
//! table's and 1, 2, or 3; 20 to 22 the last table's less 1, 2, or 3; 23 to
//! 30 the last length again, and 31 to 38 those of the last table (of the
//! first, zeros), for a run of 1, 2, 3, or of 4 and more by powers of two up
//! to 64, with the bits below.
//!
//! # Evidence
//!
//! Covers deltas between files of no known kind, without a source transform
//! (`DELTA_FILE_TYPE_RAW`), and `DCM` manifests. Leaves out: executables'
//! own deltas (a transform of the source, and the first bit), refused as
//! unsupported; the target's hash, which isn't checked; making deltas; and
//! the older `PA19`.
//!
//! - `ApplyDeltaB` (Windows 11): `tests/it` (CI) decodes testdata/msdelta's
//!   deltas, which `CreateDeltaB` made of texts of our own
//!   (tools/msdelta/fixtures.py), to what they were made from. They have
//!   every slot but 2 and every kind of table. (private: every compressed
//!   manifest in a Windows 11 system's `WinSxS`, the same bytes as
//!   `ApplyDeltaB`'s.)
//! - Damage: `tests/it` (the fixtures cut short and changed), and the
//!   `msdelta` fuzz target.

#![no_std]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

mod bits;
mod code;
mod copy;
mod tables;

use alloc::vec::Vec;

use turbonop_core::{Error, ErrorKind, Result};

use bits::Bits;

/// What a delta begins with.
pub const MAGIC: &[u8; 4] = b"PA30";

/// What a compressed manifest begins with, before its delta.
pub const MANIFEST_MAGIC: &[u8; 4] = b"DCM\x01";

/// Where the base of the compressed manifests is: a resource (its type and
/// name) of the servicing stack's `wcp.dll`.
pub const BASE_MANIFEST: (u16, u16) = (614, 1);

/// The one file type read: a file of no known kind.
const RAW: u64 = 1;

/// A delta, its header read.
#[derive(Clone, Copy, Debug)]
pub struct Delta<'d> {
    /// When what it makes was last written (a `FILETIME`).
    pub target_time: u64,
    /// The flags it was made with (`DELTA_FLAG_...`).
    pub flags: u64,
    /// The size of what it makes.
    pub target_size: u64,
    /// The algorithm of the hash of what it makes (an `ALG_ID`; 0: none).
    pub hash_algorithm: u64,
    /// That hash.
    pub hash: &'d [u8],
    patch: &'d [u8],
}

impl<'d> Delta<'d> {
    /// Whether `data` begins as a delta does.
    pub fn is_delta(data: &[u8]) -> bool {
        data.starts_with(MAGIC)
    }

    /// Reads a delta's header.
    ///
    /// # Errors
    ///
    /// If it isn't one, is damaged, or is one of an executable, whose source
    /// is transformed first.
    pub fn parse(data: &'d [u8]) -> Result<Self> {
        if !Self::is_delta(data) {
            return Err(Error::new(ErrorKind::BadMagic, 0, "delta (PA30)"));
        }
        let time = data
            .get(4..12)
            .and_then(|b| b.try_into().ok())
            .ok_or(Error::new(ErrorKind::Truncated, 4, "delta's time"))?;
        let mut bits = Bits::new(&data[12..], 12)?;
        let set = bits.number()?;
        let kind = bits.number()?;
        let flags = bits.number()?;
        let target_size = bits.number()?;
        let hash_algorithm = bits.number()?;
        let hash = bits.buffer()?;
        let transform = bits.buffer()?;
        let patch = bits.buffer()?;
        if set != RAW || kind != RAW || !transform.is_empty() {
            return Err(Error::new(
                ErrorKind::Unsupported,
                12,
                "delta of an executable",
            ));
        }
        Ok(Self {
            target_time: u64::from_le_bytes(time),
            flags,
            target_size,
            hash_algorithm,
            hash,
            patch,
        })
    }

    /// What the delta makes of `source`, if it is no larger than `largest`
    /// (a few bytes can make gigabytes). Its hash isn't checked: of another
    /// source than it was made from, it makes nonsense, or an error.
    ///
    /// # Errors
    ///
    /// If it is damaged, or the target is larger.
    pub fn apply(&self, source: &[u8], largest: usize) -> Result<Vec<u8>> {
        let size = usize::try_from(self.target_size)
            .ok()
            .filter(|&s| s <= largest)
            .ok_or(Error::new(
                ErrorKind::Unsupported,
                12,
                "delta's target: larger than asked for",
            ))?;
        copy::target(source, self.patch, size)
    }
}

/// Whether `data` begins as a compressed manifest does.
pub fn is_compressed_manifest(data: &[u8]) -> bool {
    data.strip_prefix(MANIFEST_MAGIC)
        .is_some_and(Delta::is_delta)
}

/// The manifest that `data`, a compressed one, is of, with `base` the
/// system's base manifest ([`BASE_MANIFEST`]), if it is no larger than
/// `largest`.
///
/// # Errors
///
/// If it isn't a compressed manifest, or is damaged, or larger.
pub fn manifest(data: &[u8], base: &[u8], largest: usize) -> Result<Vec<u8>> {
    let delta = data.strip_prefix(MANIFEST_MAGIC).ok_or(Error::new(
        ErrorKind::BadMagic,
        0,
        "compressed manifest (DCM)",
    ))?;
    Delta::parse(delta)?.apply(base, largest)
}
