//! The records of a merge's sources, as they are held: an object's, a
//! PDB's.

use super::Source;
use super::hashing::flags_of;
use super::index::SourceIndex;

/// A whole record's kind.
pub(super) fn kind_of(record: &[u8]) -> u16 {
    u16::from_le_bytes([record[2], record[3]])
}

/// The index at `at` in a record's bytes.
pub(super) fn index_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The index of another record of its source at `at` in a record's bytes.
pub(super) fn source_index_at(bytes: &[u8], at: usize) -> SourceIndex {
    SourceIndex::new(index_at(bytes, at))
}

/// A PDB's type or id records, whole: slices, or packed (the PDB's file
/// and where each record is: 4 bytes a record rather than 16).
pub enum Records<'a> {
    Slices(Vec<&'a [u8]>),
    Packed {
        file: &'a [u8],
        records: turbonop_pdb::tpi::PackedRecords,
    },
}

impl Records<'_> {
    /// How many records.
    pub fn len(&self) -> usize {
        match self {
            Records::Slices(v) => v.len(),
            Records::Packed { records, .. } => records.len(),
        }
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Record `i`, whole.
    pub fn get(&self, i: usize) -> Option<&[u8]> {
        match self {
            Records::Slices(v) => v.get(i).copied(),
            Records::Packed { file, records } => records.get(file, i),
        }
    }

    /// The records, in order.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.len()).map_while(|i| self.get(i))
    }
}

/// An object's type records, whole: slices, or packed (its `.debug$T`
/// section's bytes and where each record starts: 4 bytes a record rather
/// than 16; a link's objects have tens of millions).
#[derive(Clone, Debug)]
pub enum ObjectRecords<'a> {
    Slices(Vec<&'a [u8]>),
    /// `hashes`: clang's of them (its `.debug$H`'s, 8 bytes a record;
    /// empty if it has none: see [`ObjectRecords::with_global_hashes`]);
    /// `flags`, with them, each record's ([`ID`](super::hashing::ID), [`DROPPED`](super::hashing::DROPPED)).
    Packed {
        data: &'a [u8],
        starts: Vec<u32>,
        hashes: &'a [u8],
        flags: Vec<u8>,
    },
}

impl Default for ObjectRecords<'_> {
    fn default() -> Self {
        ObjectRecords::Slices(Vec::new())
    }
}

impl<'a> ObjectRecords<'a> {
    /// A `.debug$T` (or `.debug$P`) section's records (`data`, its
    /// signature first: 4), packed: those that fit, in order; none if the
    /// signature isn't 4.
    pub fn of_section(data: &'a [u8]) -> ObjectRecords<'a> {
        let signed =
            data.len() >= 4 && u32::from_le_bytes([data[0], data[1], data[2], data[3]]) == 4;
        // Each record's start, in turn, while they fit.
        let starts = || {
            let mut at = if signed { 4usize } else { data.len() };
            std::iter::from_fn(move || {
                let len = usize::from(u16::from_le_bytes([*data.get(at)?, *data.get(at + 1)?]));
                let end = at + 2 + len;
                if at + 4 > data.len() || len < 2 || end > data.len() {
                    return None;
                }
                Some(crate::n32(std::mem::replace(&mut at, end)))
            })
        };
        // (Counted first: one allocation, of the size, not one doubling
        // after another; the second pass reads what the first brought in.)
        let mut out = Vec::with_capacity(starts().count());
        out.extend(starts());
        ObjectRecords::Packed {
            data,
            starts: out,
            hashes: &[],
            flags: Vec::new(),
        }
    }

    /// The records with clang's hashes of them: `section`, the object's
    /// `.debug$H`, if it is BLAKE3's and has one for each record (else
    /// they're hashed as others are: the same hashes).
    #[must_use]
    ///
    /// (Each record's flags found now, as its kind is read where its start
    /// was just found, while the section is in the cache: not read again
    /// by the merge, which then reads none of the records to hash them.)
    pub fn with_global_hashes(mut self, section: &'a [u8]) -> ObjectRecords<'a> {
        if let ObjectRecords::Packed {
            data,
            starts,
            hashes,
            flags,
        } = &mut self
            && let Some(h) = crate::ghash::of_section(section)
            && h.len() == starts.len() * 8
        {
            *hashes = h;
            *flags = starts
                .iter()
                .map(|&at| {
                    let at = at as usize;
                    flags_of(u16::from_le_bytes([data[at + 2], data[at + 3]]))
                })
                .collect();
        }
        self
    }

    /// Whether the records came with clang's hashes
    /// ([`ObjectRecords::with_global_hashes`]).
    pub fn has_global_hashes(&self) -> bool {
        self.global_hashes().is_some()
    }

    /// Clang's hashes of the records ([`ObjectRecords::with_global_hashes`]),
    /// and their flags, if they came with them.
    pub(super) fn global_hashes(&self) -> Option<(&'a [u8], &[u8])> {
        match self {
            ObjectRecords::Packed { hashes, flags, .. } if !hashes.is_empty() => {
                Some((hashes, flags))
            }
            _ => None,
        }
    }

    /// The records but the first (an `LF_PRECOMP`, say), as they are: packed
    /// ones still packed, with their hashes and flags, not listed again.
    #[must_use]
    pub fn skip_first(mut self) -> ObjectRecords<'a> {
        match &mut self {
            ObjectRecords::Slices(v) => {
                if !v.is_empty() {
                    v.remove(0);
                }
            }
            ObjectRecords::Packed {
                starts,
                hashes,
                flags,
                ..
            } => {
                if !starts.is_empty() {
                    starts.remove(0);
                    if !hashes.is_empty() {
                        *hashes = &hashes[8..];
                        flags.remove(0);
                    }
                }
            }
        }
        self
    }

    /// How many records.
    pub fn len(&self) -> usize {
        match self {
            ObjectRecords::Slices(v) => v.len(),
            ObjectRecords::Packed { starts, .. } => starts.len(),
        }
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Record `i`, whole.
    #[inline]
    pub fn get(&self, i: usize) -> Option<&'a [u8]> {
        match self {
            ObjectRecords::Slices(v) => v.get(i).copied(),
            ObjectRecords::Packed { data, starts, .. } => {
                let at = *starts.get(i)? as usize;
                let len = usize::from(u16::from_le_bytes([*data.get(at)?, *data.get(at + 1)?])) + 2;
                data.get(at..at + len)
            }
        }
    }

    /// Record `i`'s length: [`ObjectRecords::get`]'s, but a packed one's
    /// from where the next starts (they're one after another), its bytes
    /// not read; the last's read.
    #[inline]
    pub fn len_of(&self, i: usize) -> Option<usize> {
        match self {
            ObjectRecords::Packed { starts, .. } => match (starts.get(i), starts.get(i + 1)) {
                (Some(&at), Some(&next)) => Some((next - at) as usize),
                _ => self.get(i).map(<[u8]>::len),
            },
            ObjectRecords::Slices(v) => v.get(i).map(|r| r.len()),
        }
    }

    /// The records, in order.
    pub fn iter(&self) -> ObjectRecordsIter<'_, 'a> {
        match self {
            ObjectRecords::Slices(v) => ObjectRecordsIter::Slices(v.iter()),
            ObjectRecords::Packed { data, starts, .. } => ObjectRecordsIter::Packed {
                data,
                starts: starts.iter(),
            },
        }
    }
}

/// [`ObjectRecords::iter`]'s iterator.
pub enum ObjectRecordsIter<'s, 'a> {
    Slices(std::slice::Iter<'s, &'a [u8]>),
    Packed {
        data: &'a [u8],
        starts: std::slice::Iter<'s, u32>,
    },
}

impl<'a> Iterator for ObjectRecordsIter<'_, 'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<&'a [u8]> {
        match self {
            ObjectRecordsIter::Slices(i) => i.next().copied(),
            ObjectRecordsIter::Packed { data, starts } => {
                let at = *starts.next()? as usize;
                // (Each start found where a whole record was: it fits.)
                let len = usize::from(u16::from_le_bytes([data[at], data[at + 1]])) + 2;
                Some(&data[at..at + len])
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            ObjectRecordsIter::Slices(i) => i.size_hint(),
            ObjectRecordsIter::Packed { starts, .. } => starts.size_hint(),
        }
    }

    fn nth(&mut self, n: usize) -> Option<&'a [u8]> {
        match self {
            ObjectRecordsIter::Slices(i) => i.nth(n).copied(),
            ObjectRecordsIter::Packed { starts, .. } => {
                if n > 0 {
                    starts.nth(n - 1)?;
                }
                self.next()
            }
        }
    }
}

impl ExactSizeIterator for ObjectRecordsIter<'_, '_> {}

impl<'a> FromIterator<&'a [u8]> for ObjectRecords<'a> {
    fn from_iter<I: IntoIterator<Item = &'a [u8]>>(records: I) -> Self {
        ObjectRecords::Slices(records.into_iter().collect())
    }
}

impl<'a> From<Vec<&'a [u8]>> for ObjectRecords<'a> {
    fn from(records: Vec<&'a [u8]>) -> Self {
        ObjectRecords::Slices(records)
    }
}

impl<'a> FromIterator<&'a [u8]> for Records<'a> {
    fn from_iter<I: IntoIterator<Item = &'a [u8]>>(records: I) -> Self {
        Records::Slices(records.into_iter().collect())
    }
}

/// Record `i` of an object's source (a [`Source::Object`] or
/// [`Source::Prefixed`]); `None` for another source's.
pub(super) fn object_record<'a>(source: &Source<'a>, i: usize) -> Option<&'a [u8]> {
    match source {
        Source::Object(r) => r.get(i),
        Source::Prefixed { head, n, own } => {
            if i < *n {
                head.get(i).copied()
            } else {
                own.get(i - n)
            }
        }
        _ => None,
    }
}

/// [`object_record`]'s length, read from where the next record starts
/// where it can be ([`ObjectRecords::len_of`]).
pub(super) fn object_record_len(source: &Source<'_>, i: usize) -> Option<usize> {
    match source {
        Source::Object(r) => r.len_of(i),
        Source::Prefixed { head, n, own } => {
            if i < *n {
                head.get(i).map(|r| r.len())
            } else {
                own.len_of(i - n)
            }
        }
        _ => None,
    }
}
