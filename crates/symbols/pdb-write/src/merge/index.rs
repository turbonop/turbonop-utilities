//! The merge's three numberings of records, a type each: a source's own, the
//! merged streams', and the winners'.

use super::FIRST_RECORD;

/// A record's index as its source has it: what the source's records and
/// symbols refer to it by. Those below 0x1000 are simple types, the same in
/// every source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceIndex(u32);

impl SourceIndex {
    /// The index `index`, as a source's bytes have it.
    #[inline]
    pub const fn new(index: u32) -> SourceIndex {
        SourceIndex(index)
    }

    /// The index of a table's record at `place`.
    #[inline]
    pub const fn of_record(place: u32) -> SourceIndex {
        SourceIndex(FIRST_RECORD + place)
    }

    /// Its record's place in its table; `None` for a simple type.
    #[inline]
    pub fn record(self) -> Option<usize> {
        self.0.checked_sub(FIRST_RECORD).map(|i| i as usize)
    }
}

/// A record's index in the merged streams: the PDB's. (Until the merge is
/// finished, as it would be with every winner kept.)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MergedIndex(u32);

impl MergedIndex {
    /// No type (`T_NOTYPE`): a record left out, or not found.
    pub const NONE: MergedIndex = MergedIndex(0);

    /// The index `index`, as a PDB's bytes have it.
    #[inline]
    pub const fn new(index: u32) -> MergedIndex {
        MergedIndex(index)
    }

    /// The index that a simple type, or one of a source whose records are
    /// the PDB's already, has: the same.
    #[inline]
    pub const fn same(ti: SourceIndex) -> MergedIndex {
        MergedIndex(ti.0)
    }

    /// The index of a stream's record at `place`.
    #[inline]
    pub const fn of_record(place: u32) -> MergedIndex {
        MergedIndex(FIRST_RECORD + place)
    }

    /// Its number, for a file.
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Its bytes, in a file.
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; 4] {
        self.0.to_le_bytes()
    }

    /// Its record's place in its stream; `None` for a simple type.
    #[inline]
    pub fn record(self) -> Option<u32> {
        self.0.checked_sub(FIRST_RECORD)
    }

    /// Its winner, if it is past the `known` records numbered first (a known
    /// table's, which aren't winners).
    #[inline]
    pub(super) fn winner(self, known: u32) -> Option<WinnerId> {
        self.0.checked_sub(FIRST_RECORD + known).map(WinnerId)
    }
}

/// A winner, by its place among its kind's (the types', or the ids').
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WinnerId(u32);

impl WinnerId {
    #[inline]
    pub(super) fn new(place: usize) -> WinnerId {
        WinnerId(crate::n32(place))
    }

    #[inline]
    pub(super) const fn place(self) -> usize {
        self.0 as usize
    }
}
