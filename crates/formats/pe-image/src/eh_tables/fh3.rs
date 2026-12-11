//! FH3 (`__CxxFrameHandler3`) C++ EH tables as values: `FuncInfo` and the
//! fixed-size records of the tables it names, in the 64-bit layout (x64
//! and ARM64), whose addresses are image-relative. The layout is MSVC's
//! `ehdata.h` `_s_FuncInfo`, `UnwindMapEntry`, `TryBlockMapEntry`,
//! `HandlerType`, `IptoStateMapEntry`, and `ESTypeList`, as
//! [`crate::eh`]'s in-place structures read them.

use alloc::vec::Vec;

use super::{EhReference, EhSource, EhTableError, EhTarget, Located, Reader, offset};
use crate::eh::magic;

/// `FuncInfo`: a function's C++ EH tables. Its version follows from the
/// fields it has: [`magic::VC6`] has neither an exception specification
/// nor EH flags, [`magic::VC7`] adds the specification, [`magic::VC8`] the
/// flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fh3FuncInfo {
    /// The top three bits of the magic number's word ("BBT" flags).
    pub bbt_flags: u8,
    /// The number of states: the unwind map's entries.
    pub max_state: i32,
    /// The unwind map (image-relative).
    pub unwind_map: u32,
    /// The try block map's entries.
    pub try_block_count: u32,
    /// The try block map (image-relative).
    pub try_block_map: u32,
    /// The IP-to-state map's entries.
    pub ip_to_state_count: u32,
    /// The IP-to-state map (image-relative).
    pub ip_to_state_map: u32,
    /// The frame offset of the "unwind help" slot.
    pub unwind_help: i32,
    /// [`magic::VC7`] and later: the exception specification
    /// (image-relative), 0 for none.
    pub exception_specification: Option<u32>,
    /// [`magic::VC8`]: `FI_EHS_FLAG` (1), `FI_DYNSTKALIGN_FLAG` (2),
    /// `FI_EHNOEXCEPT_FLAG` (4).
    pub eh_flags: Option<u32>,
}

impl Fh3FuncInfo {
    /// The magic number its fields call for.
    pub fn magic(&self) -> Result<u32, EhTableError> {
        match (self.exception_specification, self.eh_flags) {
            (None, None) => Ok(magic::VC6),
            (Some(_), None) => Ok(magic::VC7),
            (Some(_), Some(_)) => Ok(magic::VC8),
            (None, Some(_)) => Err(EhTableError::OutOfRange(
                "EH flags without an exception specification",
            )),
        }
    }

    /// The encoded length: 32, 36, or 40 bytes.
    pub fn encoded_len(&self) -> usize {
        32 + 4 * usize::from(self.exception_specification.is_some())
            + 4 * usize::from(self.eh_flags.is_some())
    }

    /// Decodes the `FuncInfo` at the start of `bytes` (which may run on).
    pub fn decode(bytes: &[u8]) -> Result<Self, EhTableError> {
        let mut r = Reader::new(bytes);
        let word = r.u32()?;
        let magic = word & 0x1FFF_FFFF;
        if !(magic::VC6..=magic::VC8).contains(&magic) {
            return Err(EhTableError::Unsupported("FuncInfo magic number"));
        }
        #[allow(clippy::cast_possible_truncation)]
        let mut info = Fh3FuncInfo {
            bbt_flags: (word >> 29) as u8,
            max_state: r.i32()?,
            unwind_map: r.u32()?,
            try_block_count: r.u32()?,
            try_block_map: r.u32()?,
            ip_to_state_count: r.u32()?,
            ip_to_state_map: r.u32()?,
            unwind_help: r.i32()?,
            exception_specification: None,
            eh_flags: None,
        };
        if magic >= magic::VC7 {
            info.exception_specification = Some(r.u32()?);
        }
        if magic >= magic::VC8 {
            info.eh_flags = Some(r.u32()?);
        }
        Ok(info)
    }

    /// Appends its bytes to `out`, and says where its references are
    /// (from its start).
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<Vec<EhReference>, EhTableError> {
        if self.bbt_flags > 7 {
            return Err(EhTableError::OutOfRange("BBT flags"));
        }
        let magic = self.magic()?;
        out.reserve(self.encoded_len());
        let word = magic | u32::from(self.bbt_flags) << 29;
        out.extend_from_slice(&word.to_le_bytes());
        out.extend_from_slice(&self.max_state.to_le_bytes());
        for value in [
            self.unwind_map,
            self.try_block_count,
            self.try_block_map,
            self.ip_to_state_count,
            self.ip_to_state_map,
        ] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&self.unwind_help.to_le_bytes());
        let mut references = Vec::with_capacity(4);
        for (at, target) in [
            (8, EhTarget::UnwindMap),
            (16, EhTarget::TryBlockMap),
            (24, EhTarget::IpToStateMap),
        ] {
            references.push(EhReference { offset: at, target });
        }
        if let Some(list) = self.exception_specification {
            out.extend_from_slice(&list.to_le_bytes());
            references.push(EhReference {
                offset: 32,
                target: EhTarget::ExceptionSpecification,
            });
        }
        if let Some(flags) = self.eh_flags {
            out.extend_from_slice(&flags.to_le_bytes());
        }
        Ok(references)
    }
}

/// A fixed-size record of an FH3 table.
pub trait Fh3Record: Sized {
    /// Its size in bytes.
    const SIZE: usize;

    /// Decodes it from its `SIZE` bytes.
    fn decode(bytes: &[u8]) -> Result<Self, EhTableError>;

    /// Appends its bytes to `out`, and its references, from `at` (its
    /// offset in its table), to `references`.
    fn encode(&self, out: &mut Vec<u8>, at: u32, references: &mut Vec<EhReference>);
}

/// Decodes `count` records at the start of `bytes`.
pub fn decode_fh3_records<T: Fh3Record>(bytes: &[u8], count: u32) -> Result<Vec<T>, EhTableError> {
    let count = usize::try_from(count).map_err(|_| EhTableError::Truncated)?;
    let len = count.checked_mul(T::SIZE).ok_or(EhTableError::Truncated)?;
    let bytes = bytes.get(..len).ok_or(EhTableError::Truncated)?;
    bytes.chunks_exact(T::SIZE).map(T::decode).collect()
}

/// Appends `records`' bytes to `out`, and says where their references are
/// (from the first record's start).
pub fn encode_fh3_records<T: Fh3Record>(
    records: &[T],
    out: &mut Vec<u8>,
) -> Result<Vec<EhReference>, EhTableError> {
    out.reserve(records.len().saturating_mul(T::SIZE));
    let mut references = Vec::new();
    for (i, record) in records.iter().enumerate() {
        record.encode(out, offset(i.saturating_mul(T::SIZE))?, &mut references);
    }
    Ok(references)
}

/// `UnwindMapEntry`: the state to go to, and the action that gets there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fh3UnwindMapEntry {
    pub to_state: i32,
    /// The cleanup (image-relative), 0 for none.
    pub action: u32,
}

/// `TryBlockMapEntry`: a try block's states, and its catch handlers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fh3TryBlock {
    pub try_low: i32,
    pub try_high: i32,
    pub catch_high: i32,
    /// The handler array's entries.
    pub catch_count: i32,
    /// The handler array (image-relative).
    pub handler_array: u32,
}

/// `HandlerType`: one `catch` clause (or one type of an exception
/// specification).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fh3CatchHandler {
    pub adjectives: u32,
    /// The type (image-relative), 0 for `catch (...)`.
    pub type_descriptor: u32,
    /// The catch object's frame offset.
    pub catch_object: i32,
    /// The catch funclet (image-relative).
    pub handler: u32,
    /// The handler's frame offset from its parent's.
    pub frame: u32,
}

/// `IptoStateMapEntry`: the state from `ip` on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fh3IpState {
    /// The address (image-relative).
    pub ip: u32,
    pub state: i32,
}

/// `ESTypeList`: an exception specification's types.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fh3ExceptionSpecification {
    /// The type array's entries.
    pub count: i32,
    /// The type array, of [`Fh3CatchHandler`]s (image-relative).
    pub type_array: u32,
}

fn word(bytes: &[u8], at: usize) -> Result<u32, EhTableError> {
    let b = bytes.get(at..at + 4).ok_or(EhTableError::Truncated)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[allow(clippy::cast_possible_wrap)]
fn signed(bytes: &[u8], at: usize) -> Result<i32, EhTableError> {
    word(bytes, at).map(|w| w as i32)
}

fn reference(references: &mut Vec<EhReference>, at: u32, field: u32, target: EhTarget) {
    references.push(EhReference {
        offset: at.saturating_add(field),
        target,
    });
}

impl Fh3Record for Fh3UnwindMapEntry {
    const SIZE: usize = 8;

    fn decode(bytes: &[u8]) -> Result<Self, EhTableError> {
        Ok(Fh3UnwindMapEntry {
            to_state: signed(bytes, 0)?,
            action: word(bytes, 4)?,
        })
    }

    fn encode(&self, out: &mut Vec<u8>, at: u32, references: &mut Vec<EhReference>) {
        out.extend_from_slice(&self.to_state.to_le_bytes());
        out.extend_from_slice(&self.action.to_le_bytes());
        reference(references, at, 4, EhTarget::Handler);
    }
}

impl Fh3Record for Fh3TryBlock {
    const SIZE: usize = 20;

    fn decode(bytes: &[u8]) -> Result<Self, EhTableError> {
        Ok(Fh3TryBlock {
            try_low: signed(bytes, 0)?,
            try_high: signed(bytes, 4)?,
            catch_high: signed(bytes, 8)?,
            catch_count: signed(bytes, 12)?,
            handler_array: word(bytes, 16)?,
        })
    }

    fn encode(&self, out: &mut Vec<u8>, at: u32, references: &mut Vec<EhReference>) {
        for value in [
            self.try_low,
            self.try_high,
            self.catch_high,
            self.catch_count,
        ] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&self.handler_array.to_le_bytes());
        reference(references, at, 16, EhTarget::HandlerArray);
    }
}

impl Fh3Record for Fh3CatchHandler {
    const SIZE: usize = 20;

    fn decode(bytes: &[u8]) -> Result<Self, EhTableError> {
        Ok(Fh3CatchHandler {
            adjectives: word(bytes, 0)?,
            type_descriptor: word(bytes, 4)?,
            catch_object: signed(bytes, 8)?,
            handler: word(bytes, 12)?,
            frame: word(bytes, 16)?,
        })
    }

    fn encode(&self, out: &mut Vec<u8>, at: u32, references: &mut Vec<EhReference>) {
        out.extend_from_slice(&self.adjectives.to_le_bytes());
        out.extend_from_slice(&self.type_descriptor.to_le_bytes());
        out.extend_from_slice(&self.catch_object.to_le_bytes());
        out.extend_from_slice(&self.handler.to_le_bytes());
        out.extend_from_slice(&self.frame.to_le_bytes());
        reference(references, at, 4, EhTarget::TypeDescriptor);
        reference(references, at, 12, EhTarget::Handler);
    }
}

impl Fh3Record for Fh3IpState {
    const SIZE: usize = 8;

    fn decode(bytes: &[u8]) -> Result<Self, EhTableError> {
        Ok(Fh3IpState {
            ip: word(bytes, 0)?,
            state: signed(bytes, 4)?,
        })
    }

    fn encode(&self, out: &mut Vec<u8>, at: u32, references: &mut Vec<EhReference>) {
        out.extend_from_slice(&self.ip.to_le_bytes());
        out.extend_from_slice(&self.state.to_le_bytes());
        reference(references, at, 0, EhTarget::Code);
    }
}

impl Fh3Record for Fh3ExceptionSpecification {
    const SIZE: usize = 8;

    fn decode(bytes: &[u8]) -> Result<Self, EhTableError> {
        Ok(Fh3ExceptionSpecification {
            count: signed(bytes, 0)?,
            type_array: word(bytes, 4)?,
        })
    }

    fn encode(&self, out: &mut Vec<u8>, at: u32, references: &mut Vec<EhReference>) {
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&self.type_array.to_le_bytes());
        reference(references, at, 4, EhTarget::HandlerArray);
    }
}

/// A function's FH3 tables, each where it was read from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fh3Tables<P> {
    pub func_info: Located<P, Fh3FuncInfo>,
    /// `max_state` entries, if there are any.
    pub unwind_map: Option<Located<P, Vec<Fh3UnwindMapEntry>>>,
    pub try_block_map: Option<Located<P, Vec<Fh3TryBlock>>>,
    /// Each try block's catch handlers, in the try block map's order
    /// (None for a try block with none).
    pub handler_arrays: Vec<Option<Located<P, Vec<Fh3CatchHandler>>>>,
    pub ip_to_state_map: Option<Located<P, Vec<Fh3IpState>>>,
    pub exception_specification: Option<Located<P, Fh3ExceptionSpecification>>,
    /// The exception specification's types.
    pub exception_specification_types: Option<Located<P, Vec<Fh3CatchHandler>>>,
}

/// Counts beyond this are refused: no function has so many states, try
/// blocks, or catches (input is untrusted).
const MAX_COUNT: u32 = 0x100_0000;

fn count(value: i32, what: &'static str) -> Result<u32, EhTableError> {
    u32::try_from(value)
        .ok()
        .filter(|&c| c <= MAX_COUNT)
        .ok_or(EhTableError::Unsupported(what))
}

/// A table of records, if there is one.
type Records<P, T> = Option<Located<P, Vec<T>>>;

/// Reads `count` records at the place `field` bytes past `place` refers
/// to, if `count` isn't 0.
fn records<S: EhSource, T: Fh3Record>(
    source: &S,
    place: S::Place,
    field: u32,
    value: u32,
    count: u32,
    what: &'static str,
) -> Result<Records<S::Place, T>, EhTableError> {
    if count == 0 {
        return Ok(None);
    }
    if count > MAX_COUNT {
        return Err(EhTableError::Unsupported(what));
    }
    let at = source
        .follow(place, field, value)
        .ok_or(EhTableError::Missing(what))?;
    let bytes = source.bytes(at).ok_or(EhTableError::Missing(what))?;
    Ok(Some(Located {
        place: at,
        value: decode_fh3_records(bytes, count)?,
    }))
}

impl<P: Copy + Eq + Ord + core::fmt::Debug> Fh3Tables<P> {
    /// Reads the `FuncInfo` at `place` and every table it names.
    pub fn read<S: EhSource<Place = P>>(source: &S, place: P) -> Result<Self, EhTableError> {
        let bytes = source
            .bytes(place)
            .ok_or(EhTableError::Missing("the FuncInfo"))?;
        let info = Fh3FuncInfo::decode(bytes)?;
        let unwind_map = records(
            source,
            place,
            8,
            info.unwind_map,
            count(info.max_state, "the number of states")?,
            "the unwind map",
        )?;
        let try_block_map: Option<Located<P, Vec<Fh3TryBlock>>> = records(
            source,
            place,
            16,
            info.try_block_map,
            info.try_block_count,
            "the try block map",
        )?;
        let mut handler_arrays = Vec::new();
        if let Some(map) = &try_block_map {
            for (i, block) in map.value.iter().enumerate() {
                let field = offset(i * Fh3TryBlock::SIZE + 16)?;
                handler_arrays.push(records(
                    source,
                    map.place,
                    field,
                    block.handler_array,
                    count(block.catch_count, "the number of catches")?,
                    "a handler array",
                )?);
            }
        }
        let ip_to_state_map = records(
            source,
            place,
            24,
            info.ip_to_state_map,
            info.ip_to_state_count,
            "the IP-to-state map",
        )?;
        let mut exception_specification = None;
        let mut exception_specification_types = None;
        if let Some(list) = info.exception_specification
            && let Some(at) = source.follow(place, 32, list)
        {
            let bytes = source
                .bytes(at)
                .ok_or(EhTableError::Missing("the exception specification"))?;
            let specification = Fh3ExceptionSpecification::decode(bytes)?;
            exception_specification_types = records(
                source,
                at,
                4,
                specification.type_array,
                count(specification.count, "the number of specified types")?,
                "the exception specification's types",
            )?;
            exception_specification = Some(Located {
                place: at,
                value: specification,
            });
        }
        Ok(Fh3Tables {
            func_info: Located { place, value: info },
            unwind_map,
            try_block_map,
            handler_arrays,
            ip_to_state_map,
            exception_specification,
            exception_specification_types,
        })
    }
}
