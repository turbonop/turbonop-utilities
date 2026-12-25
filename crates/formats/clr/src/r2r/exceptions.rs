//! ReadyToRun's exception clauses: which of a method's native code handles
//! what is thrown in which other.

use std::ops::Range;

use turbonop_core::{Error, ErrorKind, Result, Rva};

use super::image::{NativeMethod, ReadyToRun};
use super::section;
use crate::tables::Token;

/// What a clause handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Exceptions of this type: a token of the module the method is of. (The
    /// null token of some, seen in .NET 11's async methods.)
    Catch(Token),
    /// Those that the filter at this place, from the start of the method's
    /// code, takes.
    Filter(u32),
    /// Any, and the block's end without one.
    Finally,
    /// Any.
    Fault,
}

/// A clause. Its places are from the start of the method's code.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Clause {
    /// The code it is for.
    pub block: Range<u32>,
    /// Its handler's.
    pub handler: Range<u32>,
    /// What it handles.
    pub kind: Kind,
    /// Whether it is another clause's again, for a part of the code that is
    /// apart from the block it is in (a handler in it).
    pub repeated: bool,
}

impl Clause {
    /// Whether it handles nothing, but says where a copy of a `finally`'s
    /// handler is, for the way on without an exception (as .NET 8's
    /// compiler says, and .NET 10's doesn't).
    pub fn is_copy(&self) -> bool {
        self.repeated && self.block.is_empty() && self.kind == Kind::Finally
    }
}

/// A method's place in the table of the section: its code's, and its
/// clauses', which go to the next one's.
const ENTRY: usize = 8;
/// A clause's size.
const CLAUSE: usize = 24;

/// `CORINFO_EH_CLAUSE_FLAGS`.
mod flags {
    pub const FILTER: u32 = 1;
    pub const FINALLY: u32 = 2;
    pub const FAULT: u32 = 4;
    pub const DUPLICATE: u32 = 8;
}

/// The `at`th number of `bytes`.
fn word(bytes: &[u8], at: usize) -> u32 {
    let bytes = bytes.get(at * 4..).and_then(|b| b.first_chunk::<4>());
    bytes.map_or(0, |b| u32::from_le_bytes(*b))
}

fn damaged(at: u32) -> Error {
    let what = "ReadyToRun exception clauses";
    Error::new(ErrorKind::Malformed, u64::from(at), what)
}

/// Where the clauses of `method` are (their address, and their size): none,
/// if it has none.
///
/// # Errors
///
/// If what the image says of them is damaged.
pub fn place(image: &ReadyToRun<'_>, method: &NativeMethod) -> Result<Option<(u32, u32)>> {
    let found = image.header().section(section::EXCEPTION_INFO);
    let (Some(s), Some(first)) = (found, image.functions_of(method).next()) else {
        return Ok(None);
    };
    let table = image.pe().bytes_at_rva(Rva(s.rva), s.size)?;
    let entries = table.as_chunks::<ENTRY>().0;
    // (In order, by the methods' places. The last is no method's: it says
    // where the last one's clauses end.)
    let Ok(index) = entries.binary_search_by_key(&first.start, |e| word(e, 0)) else {
        return Ok(None);
    };
    let start = word(&entries[index], 1);
    let end = entries.get(index + 1).map(|e| word(e, 1));
    let size = end.and_then(|end| end.checked_sub(start));
    let whole = size.filter(|size| (*size as usize).is_multiple_of(CLAUSE));
    whole
        .map(|size| Some((start, size)))
        .ok_or_else(|| damaged(s.rva))
}

/// Each clause of `method`, the innermost first: none, if it has none.
///
/// # Errors
///
/// If what the image says of them is damaged.
pub fn clauses(image: &ReadyToRun<'_>, method: &NativeMethod) -> Result<Vec<Clause>> {
    let Some((start, size)) = place(image, method)? else {
        return Ok(Vec::new());
    };
    let data = image.pe().bytes_at_rva(Rva(start), size)?;
    let clauses = data.as_chunks::<CLAUSE>().0.iter();
    clauses
        .map(|c| {
            let last = word(c, 5);
            let flags = word(c, 0);
            let kind = match flags & (flags::FILTER | flags::FINALLY | flags::FAULT) {
                0 => Kind::Catch(Token(last)),
                flags::FILTER => Kind::Filter(last),
                flags::FINALLY => Kind::Finally,
                flags::FAULT => Kind::Fault,
                _ => return Err(damaged(start)),
            };
            Ok(Clause {
                block: word(c, 1)..word(c, 2),
                handler: word(c, 3)..word(c, 4),
                kind,
                repeated: flags & flags::DUPLICATE != 0,
            })
        })
        .collect()
}
