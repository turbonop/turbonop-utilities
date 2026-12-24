//! String pools: the strings of compiled XML and of resource tables, UTF-8
//! or UTF-16, some of them with styles (spans of markup).

use turbonop_core::Result;

use crate::chunk::{Chunk, kind, malformed};

/// The pool's strings are UTF-8 (else UTF-16).
const UTF8: u32 = 1 << 8;
/// What ends a string's spans.
const END: u32 = 0xFFFF_FFFF;

/// A span of markup in a styled string: `<b>`, from one character to
/// another, both in it (counted in UTF-16 code units).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    /// The tag, with its attributes (`font;color=red`).
    pub tag: String,
    /// Its first character.
    pub first: u32,
    /// Its last.
    pub last: u32,
}

/// A string pool.
#[derive(Clone, Copy, Debug, Default)]
pub struct StringPool<'d> {
    /// The chunk's bytes.
    data: &'d [u8],
    offset: usize,
    header_size: usize,
    count: u32,
    style_count: u32,
    is_utf8: bool,
    strings: usize,
    styles: usize,
}

impl<'d> StringPool<'d> {
    pub(crate) fn of(chunk: &Chunk<'d>) -> Result<Self> {
        let what = "string pool";
        if chunk.kind != kind::STRING_POOL {
            return Err(malformed(chunk.offset, what));
        }
        let count = chunk.u32(8, what)?;
        let style_count = chunk.u32(12, what)?;
        let flags = chunk.u32(16, what)?;
        let tables = (count as usize)
            .checked_add(style_count as usize)
            .and_then(|n| n.checked_mul(4)?.checked_add(chunk.header_size))
            .filter(|&end| end <= chunk.data.len());
        if tables.is_none() {
            return Err(chunk.truncated(chunk.header_size, what));
        }
        Ok(Self {
            data: chunk.data,
            offset: chunk.offset,
            header_size: chunk.header_size,
            count,
            style_count,
            is_utf8: flags & UTF8 != 0,
            strings: chunk.u32(20, what)? as usize,
            styles: chunk.u32(24, what)? as usize,
        })
    }

    /// How many strings it has.
    pub fn len(&self) -> u32 {
        self.count
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// How many of them, the first, have styles.
    pub fn style_count(&self) -> u32 {
        self.style_count
    }

    /// Whether they are UTF-8 (else UTF-16).
    pub fn is_utf8(&self) -> bool {
        self.is_utf8
    }

    /// The size of the pool.
    pub fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn u32_at(&self, at: usize) -> Option<u32> {
        let bytes = self.data.get(at..)?.first_chunk::<4>()?;
        Some(u32::from_le_bytes(*bytes))
    }

    /// The string `index`, if there is one there that can be read. (What
    /// isn't text in it is replaced.)
    pub fn get(&self, index: u32) -> Option<String> {
        if index >= self.count {
            return None;
        }
        let at = self.u32_at(self.header_size + 4 * index as usize)? as usize;
        let rest = self.data.get(self.strings.checked_add(at)?..)?;
        if self.is_utf8 {
            // (Its length in UTF-16, then in bytes.)
            let (_, n) = length8(rest)?;
            let rest = rest.get(n..)?;
            let (len, n) = length8(rest)?;
            let text = rest.get(n..n + len)?;
            Some(match std::str::from_utf8(text) {
                Ok(text) => text.to_string(),
                Err(_) => turbonop_dex::mutf8::decode_lossy(text),
            })
        } else {
            let unit = |i: usize| {
                let bytes = rest.get(2 * i..)?.first_chunk::<2>()?;
                Some(u16::from_le_bytes(*bytes))
            };
            let first = usize::from(unit(0)?);
            let (len, start) = if first & 0x8000 == 0 {
                (first, 1)
            } else {
                ((first & 0x7FFF) << 16 | usize::from(unit(1)?), 2)
            };
            let bytes = rest.get(2 * start..)?.get(..len.checked_mul(2)?)?;
            let (units, _) = bytes.as_chunks::<2>();
            let units = units.iter().map(|b| u16::from_le_bytes(*b));
            Some(
                char::decode_utf16(units)
                    .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .collect(),
            )
        }
    }

    /// The markup of the string `index`, in the order it opens.
    pub fn spans(&self, index: u32) -> Vec<Span> {
        let mut out = Vec::new();
        if index >= self.style_count {
            return out;
        }
        let table = self.header_size + 4 * (self.count as usize + index as usize);
        let Some(mut at) = self
            .u32_at(table)
            .and_then(|at| self.styles.checked_add(at as usize))
        else {
            return out;
        };
        while let Some(name) = self.u32_at(at).filter(|&n| n != END) {
            let (Some(first), Some(last)) = (self.u32_at(at + 4), self.u32_at(at + 8)) else {
                break;
            };
            out.push(Span {
                tag: self.get(name).unwrap_or_else(|| "?".into()),
                first,
                last,
            });
            at += 12;
        }
        out
    }

    /// Where the pool is in the file.
    pub fn offset(&self) -> u64 {
        self.offset as u64
    }
}

/// A length of one byte, or two, the first's high bit set; and how many it
/// took.
fn length8(data: &[u8]) -> Option<(usize, usize)> {
    let first = usize::from(*data.first()?);
    if first & 0x80 == 0 {
        return Some((first, 1));
    }
    Some(((first & 0x7F) << 8 | usize::from(*data.get(1)?), 2))
}
