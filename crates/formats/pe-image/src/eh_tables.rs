//! Exception-handling tables as values: decoded strictly from their bytes,
//! edited or built afresh, and encoded back.
//!
//! - **FH3** (`__CxxFrameHandler3`, and `__GSHandlerCheck_EH`'s first
//!   word): [`Fh3FuncInfo`] and the tables it names: the unwind map, the
//!   try block map with each try block's catch handlers, the IP-to-state
//!   map, and the exception specification and its types. Each is a
//!   fixed-size record ([`Fh3Record`]), the 64-bit (x64 and ARM64) layout.
//! - **FH4** (`__CxxFrameHandler4`, `__GSHandlerCheck_EH4`): the
//!   compressed [`Fh4FuncInfo`], unwind map, try block map, catch handler
//!   arrays, IP-to-state maps, and a separated function's segment map.
//! - **SEH** (`__C_specific_handler`, `__GSHandlerCheck_SEH`): the
//!   [`ScopeTable`].
//!
//! A decoded value encodes back to the bytes it was decoded from. What a
//! value doesn't represent (a field that isn't what MSVC writes, an
//! integer compressed in more bytes than it needs) is
//! [`EhTableError::Unsupported`], so that decoding never accepts what
//! encoding wouldn't give back.
//!
//! **References.** The tables refer to each other, to type descriptors,
//! and to code by image-relative address: in an image, an RVA; in an
//! object, an `ADDR32NB` relocation, the field holding its addend. The
//! values hold each such field's number as it is, and the encoders own no
//! relocations: each returns an [`EhReference`] for every image-relative
//! field it wrote, its offset from the table's start and what it refers
//! to, for the caller to attach a relocation or a reference to. (A field
//! that holds no address, 0 for none or SEH's 1 for
//! `EXCEPTION_EXECUTE_HANDLER`, is listed too: whether it is a reference
//! is the caller's to know, as it is in an object, where only a
//! relocation says so.)
//!
//! **Reading a function's tables.** [`Fh3Tables::read`] and
//! [`Fh4Tables::read`] follow a `FuncInfo`'s references to every table it
//! names, through an [`EhSource`]: an image ([`ImageFile`] is one, by RVA)
//! or anything else that can follow an image-relative field (an object,
//! through its relocations).
//!
//! **Rebuilding for a new layout.** [`ip_to_state_transitions`] builds an
//! IP-to-state map (FH3's or FH4's) from the states of address ranges
//! wherever blocks have moved, and [`ScopeTable::from_pieces`] a scope
//! table with an entry for each contiguous piece of each scope.

use turbonop_core::Rva;

use crate::ImageFile;

mod fh3;
mod fh4;
mod rebuild;
mod scope_table;

pub use fh3::{
    Fh3CatchHandler, Fh3ExceptionSpecification, Fh3FuncInfo, Fh3IpState, Fh3Record, Fh3Tables,
    Fh3TryBlock, Fh3UnwindMapEntry, decode_fh3_records, encode_fh3_records,
};
pub use fh4::{
    Fh4CatchHandler, Fh4Continuations, Fh4FuncInfo, Fh4IpState, Fh4IpToState, Fh4Segment,
    Fh4Tables, Fh4TryBlock, Fh4UnwindAction, Fh4UnwindEntry, compressed_len, decode_compressed,
    encode_compressed,
};
pub use rebuild::{
    StateRange, fh3_ip_to_state_map, fh4_ip_to_state_map, ip_to_state_transitions, state_at,
    state_ranges,
};
pub use scope_table::{PlacedScope, Scope, ScopeTable};

/// Why a table can't be decoded to a value, or a value can't be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EhTableError {
    /// The bytes end inside the table.
    Truncated,
    /// The table holds something the value doesn't represent (this field
    /// or value), so it couldn't be encoded back as it was.
    Unsupported(&'static str),
    /// A value doesn't fit the field it's encoded in (this one), or values
    /// disagree (a count and its table).
    OutOfRange(&'static str),
    /// A table names another that can't be followed (this one): no
    /// relocation at the field, or an address outside the file.
    Missing(&'static str),
}

impl core::fmt::Display for EhTableError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EhTableError::Truncated => f.write_str("the table is truncated"),
            EhTableError::Unsupported(what) => write!(f, "unsupported table: {what}"),
            EhTableError::OutOfRange(what) => write!(f, "out of range: {what}"),
            EhTableError::Missing(what) => write!(f, "can't follow the reference to {what}"),
        }
    }
}

/// An image-relative field in an encoded table: its offset from the
/// table's start (four bytes), and what it refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EhReference {
    pub offset: u32,
    pub target: EhTarget,
}

/// What an image-relative field refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EhTarget {
    /// An unwind map (FH3's or FH4's).
    UnwindMap,
    /// A try block map.
    TryBlockMap,
    /// A try block's catch handlers, or (FH3) an exception
    /// specification's types.
    HandlerArray,
    /// An IP-to-state map.
    IpToStateMap,
    /// FH4: a separated function's segment map.
    SegmentMap,
    /// FH3: an exception specification.
    ExceptionSpecification,
    /// A catch clause's type (`TypeDescriptor`).
    TypeDescriptor,
    /// Code the runtime calls: an unwind action (a destructor or its
    /// funclet), a catch handler, an SEH filter or termination handler.
    Handler,
    /// An address in the function's code: an IP-to-state entry, a scope's
    /// bounds, an `__except` block, a catch's continuation, a separated
    /// function's segment.
    Code,
}

/// Where a function's tables come from: a place, the bytes there, and
/// where an image-relative field refers to.
pub trait EhSource {
    /// A place in the source: an RVA in an image, a section and an offset
    /// in an object.
    type Place: Copy + Eq + Ord + core::fmt::Debug;

    /// The bytes from `place` to the end of whatever holds it (a section),
    /// or None if there are none.
    fn bytes(&self, place: Self::Place) -> Option<&[u8]>;

    /// Where the image-relative field `offset` bytes past `place`, which
    /// holds `value`, refers to; None if it refers to nothing (in an
    /// image, an RVA of 0; in an object, no relocation).
    fn follow(&self, place: Self::Place, offset: u32, value: u32) -> Option<Self::Place>;
}

/// An image's tables are by RVA: a field's value is where it refers to.
impl EhSource for ImageFile<'_> {
    type Place = Rva;

    fn bytes(&self, place: Rva) -> Option<&[u8]> {
        let rva = place.get();
        let section = self.sections().iter().find(|s| {
            let start = s.virtual_address.get();
            rva >= start && rva - start < s.size_of_raw_data.get()
        })?;
        let delta = rva - section.virtual_address.get();
        // (Within the raw data, and the virtual size when it is smaller.)
        let mut end = section.size_of_raw_data.get();
        if section.virtual_size.get() != 0 {
            end = end.min(section.virtual_size.get());
        }
        let len = end.checked_sub(delta).filter(|&l| l > 0)?;
        self.bytes_at_rva(place, len).ok()
    }

    fn follow(&self, _: Rva, _: u32, value: u32) -> Option<Rva> {
        (value != 0).then_some(Rva(value))
    }
}

/// A table's value and where it was read from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Located<P, T> {
    pub place: P,
    pub value: T,
}

/// Reads little-endian fields from a table's bytes.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, at: 0 }
    }

    pub(crate) fn position(&self) -> usize {
        self.at
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.at..).unwrap_or(&[])
    }

    pub(crate) fn u8(&mut self) -> Result<u8, EhTableError> {
        let b = *self.bytes.get(self.at).ok_or(EhTableError::Truncated)?;
        self.at += 1;
        Ok(b)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, EhTableError> {
        let b = self
            .bytes
            .get(self.at..self.at + 4)
            .ok_or(EhTableError::Truncated)?;
        self.at += 4;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[allow(clippy::cast_possible_wrap)]
    pub(crate) fn i32(&mut self) -> Result<i32, EhTableError> {
        self.u32().map(|v| v as i32)
    }

    pub(crate) fn compressed(&mut self) -> Result<u32, EhTableError> {
        let (value, len) = decode_compressed(self.rest())?;
        self.at += len;
        Ok(value)
    }
}

/// The offset `at` bytes into a table, as a reference's.
pub(crate) fn offset(at: usize) -> Result<u32, EhTableError> {
    u32::try_from(at).map_err(|_| EhTableError::OutOfRange("table size"))
}
