//! Checked reads, and the chunks that compiled XML and resource tables are
//! made of: a type, the size of the chunk's header, and its whole size.

use turbonop_core::{Error, ErrorKind, Result};

pub(crate) fn truncated(at: usize, what: &'static str) -> Error {
    Error::new(ErrorKind::Truncated, at as u64, what)
}

pub(crate) fn malformed(at: usize, what: &'static str) -> Error {
    Error::new(ErrorKind::Malformed, at as u64, what)
}

/// `N` bytes at `at`.
fn array<const N: usize>(data: &[u8], at: usize, what: &'static str) -> Result<[u8; N]> {
    data.get(at..)
        .and_then(|d| d.first_chunk::<N>())
        .copied()
        .ok_or(truncated(at, what))
}

pub(crate) fn le16(data: &[u8], at: usize, what: &'static str) -> Result<u16> {
    array(data, at, what).map(u16::from_le_bytes)
}

pub(crate) fn le32(data: &[u8], at: usize, what: &'static str) -> Result<u32> {
    array(data, at, what).map(u32::from_le_bytes)
}

pub(crate) fn le64(data: &[u8], at: usize, what: &'static str) -> Result<u64> {
    array(data, at, what).map(u64::from_le_bytes)
}

/// The kinds of chunk.
pub(crate) mod kind {
    pub const STRING_POOL: u16 = 0x0001;
    pub const TABLE: u16 = 0x0002;
    pub const XML: u16 = 0x0003;
    pub const XML_START_NAMESPACE: u16 = 0x0100;
    pub const XML_END_NAMESPACE: u16 = 0x0101;
    pub const XML_START_ELEMENT: u16 = 0x0102;
    pub const XML_END_ELEMENT: u16 = 0x0103;
    pub const XML_TEXT: u16 = 0x0104;
    pub const XML_RESOURCE_MAP: u16 = 0x0180;
    pub const PACKAGE: u16 = 0x0200;
    pub const TYPE: u16 = 0x0201;
    pub const TYPE_SPEC: u16 = 0x0202;
    pub const LIBRARY: u16 = 0x0203;
    pub const STAGED_ALIAS: u16 = 0x0206;
}

/// The size of the header every chunk starts with.
pub(crate) const HEADER_SIZE: usize = 8;

/// A chunk.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Chunk<'d> {
    pub kind: u16,
    /// Where it is in the file.
    pub offset: usize,
    /// All of it, its header too.
    pub data: &'d [u8],
    pub header_size: usize,
}

impl<'d> Chunk<'d> {
    /// The chunk at `at` of `data`, whose own first byte is at `base` of the
    /// file.
    pub fn read(data: &'d [u8], at: usize, base: usize) -> Result<Self> {
        let what = "chunk";
        let offset = base + at;
        let failed = |e: Error| Error::new(e.kind, offset as u64, what);
        let kind = le16(data, at, what).map_err(failed)?;
        let header_size = usize::from(le16(data, at + 2, what).map_err(failed)?);
        let size = le32(data, at + 4, what).map_err(failed)? as usize;
        if header_size < HEADER_SIZE || size < header_size {
            return Err(malformed(offset, what));
        }
        let end = at.checked_add(size).ok_or(truncated(offset, what))?;
        let data = data.get(at..end).ok_or(truncated(offset, what))?;
        Ok(Self {
            kind,
            offset,
            data,
            header_size,
        })
    }

    /// The chunks in it, after its header.
    pub fn children(&self) -> Chunks<'d> {
        Chunks {
            data: self.data,
            at: self.header_size,
            base: self.offset,
        }
    }

    pub fn u8(&self, at: usize, what: &'static str) -> Result<u8> {
        array::<1>(self.data, at, what)
            .map(|b| b[0])
            .map_err(|e| self.moved(e))
    }

    pub fn u16(&self, at: usize, what: &'static str) -> Result<u16> {
        le16(self.data, at, what).map_err(|e| self.moved(e))
    }

    pub fn u32(&self, at: usize, what: &'static str) -> Result<u32> {
        le32(self.data, at, what).map_err(|e| self.moved(e))
    }

    /// An error of reading the chunk, its offset the file's.
    fn moved(&self, e: Error) -> Error {
        Error::new(e.kind, e.offset + self.offset as u64, e.what)
    }

    pub fn truncated(&self, at: usize, what: &'static str) -> Error {
        truncated(self.offset.saturating_add(at), what)
    }
}

/// Chunks side by side.
#[derive(Clone, Debug)]
pub(crate) struct Chunks<'d> {
    data: &'d [u8],
    at: usize,
    base: usize,
}

impl<'d> Iterator for Chunks<'d> {
    type Item = Result<Chunk<'d>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.at >= self.data.len() {
            return None;
        }
        let read = Chunk::read(self.data, self.at, self.base);
        // (After one that doesn't read, where the next is isn't known.)
        self.at = match &read {
            Ok(c) => self.at + c.data.len(),
            Err(_) => self.data.len(),
        };
        Some(read)
    }
}
