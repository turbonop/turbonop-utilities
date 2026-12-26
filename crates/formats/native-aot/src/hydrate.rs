//! Data the runtime writes as it starts, from a shorter form of it in the
//! image ("dehydrated"): method tables, and what they and the code point
//! to.
//!
//! The form is a stream of commands (copy bytes, fill with zeros, write an
//! address), with a table of addresses after it. Its memory is zero-filled
//! in the image: `hydrated`, which the linker puts in `.bss`.

use turbonop_core::{Error, ErrorKind, Result};

use crate::header::{Runtime, Section};
use crate::memory::{Memory, relative};

/// What a command writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    /// Bytes: those from this place in the stream.
    Copy(usize),
    Zeros,
    /// Pointers, or how far addresses are (32 bits each): from a word each
    /// that says how far the address is from that word, the first at this
    /// address in the image.
    Pointers(u64),
    Relatives(u64),
}

/// A command: what it writes, how many bytes of it, and where the next one
/// is.
#[derive(Clone, Copy, Debug)]
struct Decoded {
    command: Command,
    len: u64,
    next: usize,
}

/// Where a command writes, and where in the stream it is.
#[derive(Clone, Copy, Debug)]
struct Piece {
    /// From the start of what is written.
    offset: u32,
    at: u32,
}

/// The data, as it is once written.
#[derive(Clone, Debug)]
pub(crate) struct Hydrated<'d> {
    stream: &'d [u8],
    /// Where the stream is.
    address: u64,
    /// Where the table of addresses is.
    fixups: u64,
    pointer_size: u8,
    /// Where what it writes goes.
    pub(crate) start: u64,
    pub(crate) len: u64,
    pieces: Vec<Piece>,
}

/// The word at `at` in `stream`, which must be there.
fn word(stream: &[u8], at: usize) -> Option<[u8; 4]> {
    stream.get(at..)?.first_chunk().copied()
}

/// More of a payload than fits in a command's own byte.
const SHORT: u32 = 28;

impl<'d> Hydrated<'d> {
    /// Reads the commands in `section`.
    pub(crate) fn read(
        memory: &Memory<'d>,
        section: Section,
        runtime: Option<Runtime>,
    ) -> Result<Self> {
        let address = section.address;
        let damaged = |at: u64| Error::new(ErrorKind::Malformed, at, "dehydrated data");
        let start = memory.relative(address)?;
        // (Since .NET 11 the section's size includes the table of addresses,
        // and the stream says its own.)
        let (first, len) = if runtime >= Some(Runtime::Net11) {
            let len = u32::from_le_bytes(memory.array(address + 4)?);
            (8, u64::from(len))
        } else {
            (4, section.size.ok_or_else(|| damaged(address))?)
        };
        let stream = memory.bytes(address, len)?;
        if u32::try_from(stream.len()).is_err() {
            return Err(damaged(address));
        }
        // (It writes nothing past its section in memory.)
        let room = memory
            .section(start)
            .map(|s| s.address + s.size.max(s.bytes.len() as u64) - start)
            .ok_or_else(|| damaged(address))?;
        let mut hydrated = Self {
            stream,
            address,
            fixups: address + len,
            pointer_size: memory.pointer_size(),
            start,
            len: 0,
            pieces: Vec::new(),
        };
        let mut at = first;
        while at < stream.len() {
            let here = address + at as u64;
            let decoded = hydrated.decode(at).ok_or_else(|| damaged(here))?;
            let offset = u32::try_from(hydrated.len).map_err(|_| damaged(here))?;
            // (Zero-length ones, which nothing writes, would never end.)
            if decoded.len == 0 || decoded.len > room - hydrated.len {
                return Err(damaged(here));
            }
            hydrated.pieces.push(Piece {
                offset,
                at: u32::try_from(at).map_err(|_| damaged(here))?,
            });
            hydrated.len += decoded.len;
            at = decoded.next;
        }
        Ok(hydrated)
    }

    /// The command at `at` in the stream.
    fn decode(&self, at: usize) -> Option<Decoded> {
        let first = *self.stream.get(at)?;
        let mut payload = u32::from(first >> 3);
        let mut next = at + 1;
        if payload > SHORT {
            let extra = (payload - SHORT) as usize;
            let bytes = self.stream.get(next..next.checked_add(extra)?)?;
            payload = SHORT + (bytes.iter().rev()).fold(0, |v, &b| (v << 8) | u32::from(b));
            next += extra;
        }
        let count = u64::from(payload);
        let pointer = u64::from(self.pointer_size);
        let fixup = self.fixups + 4 * count;
        let inline = self.address + next as u64;
        let (command, len, skipped) = match first & 7 {
            0 => (Command::Copy(next), count, count),
            1 => (Command::Zeros, count, 0),
            2 => (Command::Relatives(fixup), 4, 0),
            3 => (Command::Pointers(fixup), pointer, 0),
            4 => (Command::Relatives(inline), 4 * count, 4 * count),
            5 => (Command::Pointers(inline), pointer * count, 4 * count),
            _ => return None,
        };
        next = next.checked_add(usize::try_from(skipped).ok()?)?;
        (next <= self.stream.len()).then_some(Decoded { command, len, next })
    }

    /// Whether it writes at `address`.
    pub(crate) fn contains(&self, address: u64) -> bool {
        address >= self.start && address - self.start < self.len
    }

    /// The command that writes at `address`, and how far into what it writes
    /// that is.
    fn command_at(&self, address: u64) -> Option<(Decoded, u64)> {
        let offset = address
            .checked_sub(self.start)
            .filter(|&o| o < self.len)
            .and_then(|o| u32::try_from(o).ok())?;
        let i = self.pieces.partition_point(|p| p.offset <= offset);
        let piece = self.pieces.get(i.checked_sub(1)?)?;
        let decoded = self.decode(piece.at as usize)?;
        Some((decoded, u64::from(offset - piece.offset)))
    }

    /// The bytes at `address`, if they aren't an address's.
    pub(crate) fn array<const N: usize>(&self, address: u64) -> Option<[u8; N]> {
        let mut out = [0; N];
        let mut done = 0;
        while done < N {
            let (decoded, into) = self.command_at(address + done as u64)?;
            let len = usize::try_from(decoded.len - into).ok()?.min(N - done);
            match decoded.command {
                Command::Zeros => {}
                Command::Copy(from) => {
                    let from = from + usize::try_from(into).ok()?;
                    let bytes = self.stream.get(from..from + len)?;
                    out[done..done + len].copy_from_slice(bytes);
                }
                Command::Pointers(_) | Command::Relatives(_) => return None,
            }
            done += len;
        }
        Some(out)
    }

    /// The address that the word at `address`, a pointer or a relative one,
    /// is written with; `None` if it isn't written with one.
    pub(crate) fn target(&self, memory: &Memory<'_>, address: u64) -> Option<u64> {
        let (decoded, into) = self.command_at(address)?;
        let (first, width) = match decoded.command {
            Command::Pointers(first) => (first, u64::from(self.pointer_size)),
            Command::Relatives(first) => (first, 4),
            _ => return None,
        };
        if !into.is_multiple_of(width) {
            return None;
        }
        let at = first + into / width * 4;
        // (Among the commands, or in the table after them.)
        let inline = at
            .checked_sub(self.address)
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| word(self.stream, i));
        match inline {
            Some(w) => Some(relative(at, w)),
            None => memory.relative(at).ok(),
        }
    }

    /// Each address that it writes: where, and which.
    pub(crate) fn targets(&self, memory: &Memory<'_>) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for p in &self.pieces {
            let Some(decoded) = self.decode(p.at as usize) else {
                continue;
            };
            let width = match decoded.command {
                Command::Pointers(_) => usize::from(self.pointer_size),
                Command::Relatives(_) => 4,
                _ => continue,
            };
            let first = self.start + u64::from(p.offset);
            let places = (first..first + decoded.len).step_by(width);
            out.extend(places.filter_map(|at| Some((at, self.target(memory, at)?))));
        }
        out
    }

    /// The part of the stream, in the image, that writes `start` to `end`:
    /// from the first command that writes there, to the first that writes
    /// past it. Parts of what follows each other follow each other.
    pub(crate) fn source(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        let place = |address: u64| {
            let offset = address.checked_sub(self.start)?;
            let i = self
                .pieces
                .partition_point(|p| u64::from(p.offset) < offset);
            let at = self
                .pieces
                .get(i)
                .map_or(self.stream.len() as u64, |p| u64::from(p.at));
            Some(self.address + at)
        };
        Some((place(start)?, place(end)?)).filter(|(s, e)| s <= e)
    }
}
