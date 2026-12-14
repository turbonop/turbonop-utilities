//! FH4 (`__CxxFrameHandler4`) C++ EH tables as values: `FuncInfo4` and
//! the compressed tables it names, as [`crate::eh4`] reads them in place.
//!
//! Integers are compressed (see [`decode_compressed`]), except
//! image-relative addresses, which are four bytes. A decoded value holds
//! what the integers mean rather than how they were stored (an unwind
//! entry's next state rather than its distance back, an IP-to-state
//! entry's offset rather than its delta), and the encoder stores each
//! integer in the fewest bytes, as MSVC does, so that a decoded value
//! encodes back to its bytes. A table that stores one otherwise is
//! [`EhTableError::Unsupported`].

use alloc::vec::Vec;

use super::{EhReference, EhSource, EhTableError, EhTarget, Located, Reader, offset};

/// Decodes a compressed unsigned integer at the start of `bytes`: the low
/// bits of the first byte give its length, 1 to 5 bytes (`0`: 7 bits;
/// `01`: 14; `011`: 21; `0111`: 28; `1111`: the 32 bits of the four bytes
/// after it). Returns the value and its length. Only the shortest form of
/// each value, and a first byte of `0x0F` in the five-byte form, are
/// accepted: the forms [`encode_compressed`] writes.
pub fn decode_compressed(bytes: &[u8]) -> Result<(u32, usize), EhTableError> {
    let first = *bytes.first().ok_or(EhTableError::Truncated)?;
    let len = match first & 0x0F {
        l if l & 1 == 0 => 1,
        l if l & 3 == 1 => 2,
        l if l & 7 == 3 => 3,
        7 => 4,
        _ => 5,
    };
    let b = bytes.get(..len).ok_or(EhTableError::Truncated)?;
    let value = if len == 5 {
        if first != 0x0F {
            return Err(EhTableError::Unsupported(
                "a five-byte compressed integer's first byte",
            ));
        }
        u32::from_le_bytes([b[1], b[2], b[3], b[4]])
    } else {
        let mut v = 0u32;
        for (i, byte) in b.iter().enumerate() {
            v |= u32::from(*byte) << (8 * i);
        }
        v >> len
    };
    if compressed_len(value) != len {
        return Err(EhTableError::Unsupported(
            "a compressed integer longer than it needs",
        ));
    }
    Ok((value, len))
}

/// The length of `value` compressed: 1 to 5 bytes.
pub fn compressed_len(value: u32) -> usize {
    match value {
        0..=0x7F => 1,
        0x80..=0x3FFF => 2,
        0x4000..=0x1F_FFFF => 3,
        0x20_0000..=0x0FFF_FFFF => 4,
        _ => 5,
    }
}

/// Appends `value`, compressed in the fewest bytes, to `out`.
pub fn encode_compressed(value: u32, out: &mut Vec<u8>) {
    let len = compressed_len(value);
    if len == 5 {
        out.push(0x0F);
        out.extend_from_slice(&value.to_le_bytes());
    } else {
        // (The value shifted past its length's tag bits, 0, 01, 011, 0111.)
        let tag = (1u32 << (len - 1)) - 1;
        let word = value << len | tag;
        out.extend_from_slice(&word.to_le_bytes()[..len]);
    }
}

/// `FuncInfo4`'s header bits.
mod header {
    pub const CATCH: u8 = 0x01;
    pub const SEPARATED: u8 = 0x02;
    pub const BBT: u8 = 0x04;
    pub const UNWIND_MAP: u8 = 0x08;
    pub const TRY_BLOCK_MAP: u8 = 0x10;
    pub const EHS: u8 = 0x20;
    pub const NOEXCEPT: u8 = 0x40;
}

/// `FuncInfo4`: a function's (or a catch funclet's) C++ EH tables. Each
/// optional field is present exactly when its header bit is set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fh4FuncInfo {
    /// The function's code is in segments, each with its own IP-to-state
    /// map: `ip_to_state_map` names a segment map.
    pub separated: bool,
    /// `/EHs` semantics.
    pub ehs: bool,
    /// `noexcept`.
    pub noexcept: bool,
    pub bbt_flags: Option<u32>,
    /// The unwind map (image-relative).
    pub unwind_map: Option<u32>,
    /// The try block map (image-relative).
    pub try_block_map: Option<u32>,
    /// The IP-to-state map, or a separated function's segment map
    /// (image-relative).
    pub ip_to_state_map: u32,
    /// A catch funclet's: the function frame's displacement from the
    /// establisher frame.
    pub frame_offset: Option<u32>,
}

impl Fh4FuncInfo {
    /// Its header byte.
    pub fn header(&self) -> u8 {
        let bit = |set: bool, bit: u8| if set { bit } else { 0 };
        bit(self.frame_offset.is_some(), header::CATCH)
            | bit(self.separated, header::SEPARATED)
            | bit(self.bbt_flags.is_some(), header::BBT)
            | bit(self.unwind_map.is_some(), header::UNWIND_MAP)
            | bit(self.try_block_map.is_some(), header::TRY_BLOCK_MAP)
            | bit(self.ehs, header::EHS)
            | bit(self.noexcept, header::NOEXCEPT)
    }

    /// Decodes the `FuncInfo4` at the start of `bytes` (which may run on).
    pub fn decode(bytes: &[u8]) -> Result<Self, EhTableError> {
        let mut r = Reader::new(bytes);
        let byte = r.u8()?;
        if byte & 0x80 != 0 {
            return Err(EhTableError::Unsupported("FuncInfo4's reserved header bit"));
        }
        let has = |bit: u8| byte & bit != 0;
        let bbt_flags = if has(header::BBT) {
            Some(r.compressed()?)
        } else {
            None
        };
        let unwind_map = if has(header::UNWIND_MAP) {
            Some(r.u32()?)
        } else {
            None
        };
        let try_block_map = if has(header::TRY_BLOCK_MAP) {
            Some(r.u32()?)
        } else {
            None
        };
        let ip_to_state_map = r.u32()?;
        let frame_offset = if has(header::CATCH) {
            Some(r.compressed()?)
        } else {
            None
        };
        Ok(Fh4FuncInfo {
            separated: has(header::SEPARATED),
            ehs: has(header::EHS),
            noexcept: has(header::NOEXCEPT),
            bbt_flags,
            unwind_map,
            try_block_map,
            ip_to_state_map,
            frame_offset,
        })
    }

    /// The encoded length.
    pub fn encoded_len(&self) -> usize {
        1 + self.bbt_flags.map_or(0, compressed_len)
            + 4 * usize::from(self.unwind_map.is_some())
            + 4 * usize::from(self.try_block_map.is_some())
            + 4
            + self.frame_offset.map_or(0, compressed_len)
    }

    /// Appends its bytes to `out`, and says where its references are
    /// (from its start): the unwind map, the try block map, and the
    /// IP-to-state or segment map, in that order.
    pub fn encode(&self, out: &mut Vec<u8>) -> Vec<EhReference> {
        let start = out.len();
        let mut references = Vec::with_capacity(3);
        let mut reference = |out: &Vec<u8>, target| {
            #[allow(clippy::cast_possible_truncation)] // (At most 14.)
            references.push(EhReference {
                offset: (out.len() - start) as u32,
                target,
            });
        };
        out.push(self.header());
        if let Some(flags) = self.bbt_flags {
            encode_compressed(flags, out);
        }
        if let Some(map) = self.unwind_map {
            reference(out, EhTarget::UnwindMap);
            out.extend_from_slice(&map.to_le_bytes());
        }
        if let Some(map) = self.try_block_map {
            reference(out, EhTarget::TryBlockMap);
            out.extend_from_slice(&map.to_le_bytes());
        }
        reference(
            out,
            if self.separated {
                EhTarget::SegmentMap
            } else {
                EhTarget::IpToStateMap
            },
        );
        out.extend_from_slice(&self.ip_to_state_map.to_le_bytes());
        if let Some(frame) = self.frame_offset {
            encode_compressed(frame, out);
        }
        references
    }
}

/// One state's unwind map entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fh4UnwindEntry {
    /// The state unwinding goes on to: an earlier entry's, or -1.
    pub to_state: i32,
    pub action: Fh4UnwindAction,
}

/// What unwinding out of a state does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fh4UnwindAction {
    /// Nothing.
    None,
    /// Calls `destructor` (image-relative) on the object at frame offset
    /// `object`.
    DestroyObject { destructor: u32, object: u32 },
    /// Calls `destructor` (image-relative) on the object the pointer at
    /// frame offset `object` points to.
    DestroyObjectPointer { destructor: u32, object: u32 },
    /// Calls `function` (image-relative), a cleanup funclet.
    Call { function: u32 },
}

/// Bounds a table's count: each entry takes a byte at least.
fn count(r: &mut Reader<'_>) -> Result<usize, EhTableError> {
    let n = r.compressed()?;
    let n = usize::try_from(n).map_err(|_| EhTableError::Truncated)?;
    if n > r.rest().len() {
        return Err(EhTableError::Truncated);
    }
    Ok(n)
}

impl Fh4UnwindEntry {
    /// Decodes the unwind map at the start of `bytes` (which may run on);
    /// returns it and its length. An entry's next state is stored as the
    /// distance back to that state's entry, from this one's (each entry's
    /// offset counted from the map's start), or to the map's start for -1.
    pub fn decode_map(bytes: &[u8]) -> Result<(Vec<Self>, usize), EhTableError> {
        let mut r = Reader::new(bytes);
        let n = count(&mut r)?;
        let mut entries = Vec::with_capacity(n);
        let mut offsets = Vec::with_capacity(n);
        for _ in 0..n {
            let at = r.position();
            let packed = r.compressed()?;
            let next = packed >> 2;
            let action = match packed & 3 {
                0 => Fh4UnwindAction::None,
                1 => Fh4UnwindAction::DestroyObject {
                    destructor: r.u32()?,
                    object: r.compressed()?,
                },
                2 => Fh4UnwindAction::DestroyObjectPointer {
                    destructor: r.u32()?,
                    object: r.compressed()?,
                },
                _ => Fh4UnwindAction::Call { function: r.u32()? },
            };
            // (The distance back from this entry's offset to the next
            // state's, from the map's start: to the map's start, its count,
            // for -1.)
            let target = usize::try_from(next)
                .ok()
                .and_then(|n| at.checked_sub(n))
                .ok_or(EhTableError::Unsupported("an unwind entry's next state"))?;
            let to_state = if target == 0 {
                -1
            } else {
                let state = offsets
                    .binary_search(&target)
                    .map_err(|_| EhTableError::Unsupported("an unwind entry's next state"))?;
                i32::try_from(state).map_err(|_| EhTableError::Truncated)?
            };
            offsets.push(at);
            entries.push(Fh4UnwindEntry { to_state, action });
        }
        Ok((entries, r.position()))
    }

    /// Appends the unwind map of `entries` to `out`, and says where its
    /// references are (from its start).
    pub fn encode_map(
        entries: &[Self],
        out: &mut Vec<u8>,
    ) -> Result<Vec<EhReference>, EhTableError> {
        let start = out.len();
        let mut references = Vec::new();
        let mut offsets = Vec::with_capacity(entries.len());
        let n = u32::try_from(entries.len()).map_err(|_| EhTableError::OutOfRange("entries"))?;
        encode_compressed(n, out);
        for (i, entry) in entries.iter().enumerate() {
            let at = offset(out.len() - start)?;
            let next = match entry.to_state {
                -1 => at,
                state => {
                    let state = usize::try_from(state)
                        .ok()
                        .filter(|&s| s < i)
                        .ok_or(EhTableError::OutOfRange("an unwind entry's next state"))?;
                    at - offsets[state]
                }
            };
            offsets.push(at);
            if next > u32::MAX >> 2 {
                return Err(EhTableError::OutOfRange("an unwind entry's next state"));
            }
            let (kind, address, object) = match entry.action {
                Fh4UnwindAction::None => (0, None, None),
                Fh4UnwindAction::DestroyObject { destructor, object } => {
                    (1, Some(destructor), Some(object))
                }
                Fh4UnwindAction::DestroyObjectPointer { destructor, object } => {
                    (2, Some(destructor), Some(object))
                }
                Fh4UnwindAction::Call { function } => (3, Some(function), None),
            };
            encode_compressed(next << 2 | kind, out);
            if let Some(address) = address {
                references.push(EhReference {
                    offset: offset(out.len() - start)?,
                    target: EhTarget::Handler,
                });
                out.extend_from_slice(&address.to_le_bytes());
            }
            if let Some(object) = object {
                encode_compressed(object, out);
            }
        }
        Ok(references)
    }
}

/// One try block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fh4TryBlock {
    pub try_low: u32,
    pub try_high: u32,
    pub catch_high: u32,
    /// Its catch handlers (image-relative).
    pub handler_array: u32,
}

impl Fh4TryBlock {
    /// Decodes the try block map at the start of `bytes`; returns it and
    /// its length.
    pub fn decode_map(bytes: &[u8]) -> Result<(Vec<Self>, usize), EhTableError> {
        let mut r = Reader::new(bytes);
        let n = count(&mut r)?;
        let mut blocks = Vec::with_capacity(n);
        for _ in 0..n {
            blocks.push(Fh4TryBlock {
                try_low: r.compressed()?,
                try_high: r.compressed()?,
                catch_high: r.compressed()?,
                handler_array: r.u32()?,
            });
        }
        Ok((blocks, r.position()))
    }

    /// Appends the try block map of `blocks` to `out`, and says where its
    /// references are (from its start): each block's handler array, in
    /// order.
    pub fn encode_map(
        blocks: &[Self],
        out: &mut Vec<u8>,
    ) -> Result<Vec<EhReference>, EhTableError> {
        let start = out.len();
        let n = u32::try_from(blocks.len()).map_err(|_| EhTableError::OutOfRange("entries"))?;
        encode_compressed(n, out);
        let mut references = Vec::with_capacity(blocks.len());
        for block in blocks {
            encode_compressed(block.try_low, out);
            encode_compressed(block.try_high, out);
            encode_compressed(block.catch_high, out);
            references.push(EhReference {
                offset: offset(out.len() - start)?,
                target: EhTarget::HandlerArray,
            });
            out.extend_from_slice(&block.handler_array.to_le_bytes());
        }
        Ok(references)
    }
}

/// Where a catch handler's code continues after it: up to two addresses,
/// image-relative or as offsets from the function's start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fh4Continuations {
    /// Offsets from the function's start.
    Offsets(Vec<u32>),
    /// Image-relative addresses.
    Addresses(Vec<u32>),
}

impl Default for Fh4Continuations {
    fn default() -> Self {
        Fh4Continuations::Offsets(Vec::new())
    }
}

/// One catch handler. Each optional field is present exactly when its
/// header bit is set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fh4CatchHandler {
    pub adjectives: Option<u32>,
    /// The caught type (image-relative); none for `catch (...)`.
    pub type_descriptor: Option<u32>,
    /// The catch object's frame offset.
    pub catch_object: Option<u32>,
    /// The catch funclet (image-relative).
    pub handler: u32,
    pub continuations: Fh4Continuations,
}

/// A handler's header bits.
mod handler_header {
    pub const ADJECTIVES: u8 = 0x01;
    pub const TYPE_DESCRIPTOR: u8 = 0x02;
    pub const CATCH_OBJECT: u8 = 0x04;
    pub const CONTINUATION_ADDRESSES: u8 = 0x08;
    pub const CONTINUATION_COUNT_SHIFT: u8 = 4;
}

impl Fh4CatchHandler {
    /// Its header byte.
    pub fn header(&self) -> Result<u8, EhTableError> {
        use handler_header::*;
        let bit = |set: bool, bit: u8| if set { bit } else { 0 };
        let (addresses, n) = match &self.continuations {
            Fh4Continuations::Offsets(v) => (false, v.len()),
            Fh4Continuations::Addresses(v) => (true, v.len()),
        };
        if n > 2 {
            return Err(EhTableError::OutOfRange("a catch's continuations"));
        }
        #[allow(clippy::cast_possible_truncation)]
        Ok(bit(self.adjectives.is_some(), ADJECTIVES)
            | bit(self.type_descriptor.is_some(), TYPE_DESCRIPTOR)
            | bit(self.catch_object.is_some(), CATCH_OBJECT)
            | bit(addresses, CONTINUATION_ADDRESSES)
            | (n as u8) << CONTINUATION_COUNT_SHIFT)
    }

    /// Decodes the handler array at the start of `bytes`; returns it and
    /// its length.
    pub fn decode_array(bytes: &[u8]) -> Result<(Vec<Self>, usize), EhTableError> {
        use handler_header::*;
        let mut r = Reader::new(bytes);
        let n = count(&mut r)?;
        let mut handlers = Vec::with_capacity(n);
        for _ in 0..n {
            let header = r.u8()?;
            if header & 0xC0 != 0 {
                return Err(EhTableError::Unsupported("a catch's header bits"));
            }
            let adjectives = if header & ADJECTIVES != 0 {
                Some(r.compressed()?)
            } else {
                None
            };
            let type_descriptor = if header & TYPE_DESCRIPTOR != 0 {
                Some(r.u32()?)
            } else {
                None
            };
            let catch_object = if header & CATCH_OBJECT != 0 {
                Some(r.compressed()?)
            } else {
                None
            };
            let handler = r.u32()?;
            let n = match (header >> CONTINUATION_COUNT_SHIFT) & 3 {
                3 => {
                    return Err(EhTableError::Unsupported(
                        "a catch's reserved continuation count",
                    ));
                }
                n => n,
            };
            let mut targets = Vec::with_capacity(usize::from(n));
            let addresses = header & CONTINUATION_ADDRESSES != 0;
            for _ in 0..n {
                targets.push(if addresses { r.u32()? } else { r.compressed()? });
            }
            handlers.push(Fh4CatchHandler {
                adjectives,
                type_descriptor,
                catch_object,
                handler,
                continuations: if addresses {
                    Fh4Continuations::Addresses(targets)
                } else {
                    Fh4Continuations::Offsets(targets)
                },
            });
        }
        Ok((handlers, r.position()))
    }

    /// Appends the handler array of `handlers` to `out`, and says where its
    /// references are (from its start).
    pub fn encode_array(
        handlers: &[Self],
        out: &mut Vec<u8>,
    ) -> Result<Vec<EhReference>, EhTableError> {
        let start = out.len();
        let n = u32::try_from(handlers.len()).map_err(|_| EhTableError::OutOfRange("entries"))?;
        encode_compressed(n, out);
        let mut references = Vec::new();
        let mut reference = |out: &Vec<u8>, target| -> Result<(), EhTableError> {
            references.push(EhReference {
                offset: offset(out.len() - start)?,
                target,
            });
            Ok(())
        };
        for handler in handlers {
            out.push(handler.header()?);
            if let Some(adjectives) = handler.adjectives {
                encode_compressed(adjectives, out);
            }
            if let Some(type_descriptor) = handler.type_descriptor {
                reference(out, EhTarget::TypeDescriptor)?;
                out.extend_from_slice(&type_descriptor.to_le_bytes());
            }
            if let Some(object) = handler.catch_object {
                encode_compressed(object, out);
            }
            reference(out, EhTarget::Handler)?;
            out.extend_from_slice(&handler.handler.to_le_bytes());
            match &handler.continuations {
                Fh4Continuations::Offsets(offsets) => {
                    for &at in offsets {
                        encode_compressed(at, out);
                    }
                }
                Fh4Continuations::Addresses(addresses) => {
                    for &address in addresses {
                        reference(out, EhTarget::Code)?;
                        out.extend_from_slice(&address.to_le_bytes());
                    }
                }
            }
        }
        Ok(references)
    }
}

/// One IP-to-state entry: the state from `offset` on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fh4IpState {
    /// From the start of the function (or of its segment).
    pub offset: u32,
    pub state: i32,
}

impl Fh4IpState {
    /// Decodes the IP-to-state map at the start of `bytes`; returns it and
    /// its length. Each entry is stored as its offset's distance from the
    /// previous entry's (the first's from 0) and its state plus one.
    pub fn decode_map(bytes: &[u8]) -> Result<(Vec<Self>, usize), EhTableError> {
        let mut r = Reader::new(bytes);
        let n = count(&mut r)?;
        let mut entries = Vec::with_capacity(n);
        let mut at = 0u32;
        for _ in 0..n {
            at = at.wrapping_add(r.compressed()?);
            #[allow(clippy::cast_possible_wrap)]
            let state = r.compressed()?.wrapping_sub(1) as i32;
            entries.push(Fh4IpState { offset: at, state });
        }
        Ok((entries, r.position()))
    }

    /// Appends the IP-to-state map of `entries` to `out`. (It holds no
    /// references: its offsets are from the function's start.)
    pub fn encode_map(entries: &[Self], out: &mut Vec<u8>) -> Result<(), EhTableError> {
        let n = u32::try_from(entries.len()).map_err(|_| EhTableError::OutOfRange("entries"))?;
        encode_compressed(n, out);
        let mut at = 0u32;
        for entry in entries {
            encode_compressed(entry.offset.wrapping_sub(at), out);
            #[allow(clippy::cast_sign_loss)]
            encode_compressed((entry.state as u32).wrapping_add(1), out);
            at = entry.offset;
        }
        Ok(())
    }
}

/// One segment of a separated function.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fh4Segment {
    /// The segment's start (image-relative).
    pub start: u32,
    /// Its IP-to-state map (image-relative).
    pub ip_to_state_map: u32,
}

impl Fh4Segment {
    /// Decodes the segment map at the start of `bytes`; returns it and its
    /// length.
    pub fn decode_map(bytes: &[u8]) -> Result<(Vec<Self>, usize), EhTableError> {
        let mut r = Reader::new(bytes);
        let n = count(&mut r)?;
        let mut segments = Vec::with_capacity(n);
        for _ in 0..n {
            segments.push(Fh4Segment {
                start: r.u32()?,
                ip_to_state_map: r.u32()?,
            });
        }
        Ok((segments, r.position()))
    }

    /// Appends the segment map of `segments` to `out`, and says where its
    /// references are (from its start).
    pub fn encode_map(
        segments: &[Self],
        out: &mut Vec<u8>,
    ) -> Result<Vec<EhReference>, EhTableError> {
        let start = out.len();
        let n = u32::try_from(segments.len()).map_err(|_| EhTableError::OutOfRange("entries"))?;
        encode_compressed(n, out);
        let mut references = Vec::with_capacity(segments.len() * 2);
        for segment in segments {
            let at = offset(out.len() - start)?;
            references.push(EhReference {
                offset: at,
                target: EhTarget::Code,
            });
            references.push(EhReference {
                offset: at.saturating_add(4),
                target: EhTarget::IpToStateMap,
            });
            out.extend_from_slice(&segment.start.to_le_bytes());
            out.extend_from_slice(&segment.ip_to_state_map.to_le_bytes());
        }
        Ok(references)
    }
}

/// A function's IP-to-state map, or a separated function's segments and
/// theirs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fh4IpToState<P> {
    Map(Located<P, Vec<Fh4IpState>>),
    Separated {
        segment_map: Located<P, Vec<Fh4Segment>>,
        /// Each segment's map, in the segment map's order.
        maps: Vec<Located<P, Vec<Fh4IpState>>>,
    },
}

/// A function's FH4 tables, each where it was read from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fh4Tables<P> {
    pub func_info: Located<P, Fh4FuncInfo>,
    pub unwind_map: Option<Located<P, Vec<Fh4UnwindEntry>>>,
    pub try_block_map: Option<Located<P, Vec<Fh4TryBlock>>>,
    /// Each try block's catch handlers, in the try block map's order.
    pub handler_arrays: Vec<Located<P, Vec<Fh4CatchHandler>>>,
    pub ip_to_state: Fh4IpToState<P>,
}

/// Reads the table at the place the field at `field` bytes past `place`
/// refers to.
fn table<S: EhSource, T>(
    source: &S,
    place: S::Place,
    field: u32,
    value: u32,
    what: &'static str,
    decode: impl Fn(&[u8]) -> Result<(T, usize), EhTableError>,
) -> Result<Located<S::Place, T>, EhTableError> {
    let at = source
        .follow(place, field, value)
        .ok_or(EhTableError::Missing(what))?;
    let bytes = source.bytes(at).ok_or(EhTableError::Missing(what))?;
    Ok(Located {
        place: at,
        value: decode(bytes)?.0,
    })
}

impl<P: Copy + Eq + Ord + core::fmt::Debug> Fh4Tables<P> {
    /// Reads the `FuncInfo4` at `place` and every table it names.
    pub fn read<S: EhSource<Place = P>>(source: &S, place: P) -> Result<Self, EhTableError> {
        let bytes = source
            .bytes(place)
            .ok_or(EhTableError::Missing("the FuncInfo4"))?;
        let info = Fh4FuncInfo::decode(bytes)?;
        // (Its references' offsets, as the encoder places them.)
        let fields = info.encode(&mut Vec::with_capacity(info.encoded_len()));
        let field = |target: EhTarget| {
            fields
                .iter()
                .find(|r| r.target == target)
                .map_or(0, |r| r.offset)
        };
        let unwind_map = match info.unwind_map {
            Some(map) => Some(table(
                source,
                place,
                field(EhTarget::UnwindMap),
                map,
                "the unwind map",
                Fh4UnwindEntry::decode_map,
            )?),
            None => None,
        };
        let try_block_map = match info.try_block_map {
            Some(map) => Some(table(
                source,
                place,
                field(EhTarget::TryBlockMap),
                map,
                "the try block map",
                Fh4TryBlock::decode_map,
            )?),
            None => None,
        };
        let mut handler_arrays = Vec::new();
        if let Some(map) = &try_block_map {
            let fields = Fh4TryBlock::encode_map(&map.value, &mut Vec::new())?;
            for (block, reference) in map.value.iter().zip(&fields) {
                handler_arrays.push(table(
                    source,
                    map.place,
                    reference.offset,
                    block.handler_array,
                    "a handler array",
                    Fh4CatchHandler::decode_array,
                )?);
            }
        }
        let ip_to_state = if info.separated {
            let segment_map = table(
                source,
                place,
                field(EhTarget::SegmentMap),
                info.ip_to_state_map,
                "the segment map",
                Fh4Segment::decode_map,
            )?;
            let fields = Fh4Segment::encode_map(&segment_map.value, &mut Vec::new())?;
            let mut maps = Vec::with_capacity(segment_map.value.len());
            for (segment, reference) in segment_map
                .value
                .iter()
                .zip(fields.iter().filter(|r| r.target == EhTarget::IpToStateMap))
            {
                maps.push(table(
                    source,
                    segment_map.place,
                    reference.offset,
                    segment.ip_to_state_map,
                    "a segment's IP-to-state map",
                    Fh4IpState::decode_map,
                )?);
            }
            Fh4IpToState::Separated { segment_map, maps }
        } else {
            Fh4IpToState::Map(table(
                source,
                place,
                field(EhTarget::IpToStateMap),
                info.ip_to_state_map,
                "the IP-to-state map",
                Fh4IpState::decode_map,
            )?)
        };
        Ok(Fh4Tables {
            func_info: Located { place, value: info },
            unwind_map,
            try_block_map,
            handler_arrays,
            ip_to_state,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_integers_round_trip_in_the_fewest_bytes() {
        for value in [
            0,
            1,
            0x7F,
            0x80,
            0x3FFF,
            0x4000,
            0x1F_FFFF,
            0x20_0000,
            0x0FFF_FFFF,
            0x1000_0000,
            u32::MAX,
        ] {
            let mut out = Vec::new();
            encode_compressed(value, &mut out);
            assert_eq!(out.len(), compressed_len(value), "{value:#x}");
            assert_eq!(
                decode_compressed(&out),
                Ok((value, out.len())),
                "{value:#x}"
            );
            // The in-place decoder agrees.
            assert_eq!(
                crate::eh4::compressed(&out),
                Some((value, u32::try_from(out.len()).unwrap()))
            );
        }
        // Longer than it needs: 4 in two bytes, and in five.
        assert!(matches!(
            decode_compressed(&[0x11, 0x00]),
            Err(EhTableError::Unsupported(_))
        ));
        assert!(matches!(
            decode_compressed(&[0x0F, 4, 0, 0, 0]),
            Err(EhTableError::Unsupported(_))
        ));
        assert_eq!(decode_compressed(&[0x01]), Err(EhTableError::Truncated));
    }
}
