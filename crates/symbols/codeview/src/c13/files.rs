//! The source files (`DEBUG_S_FILECHKSMS`), and the string table with
//! their names (`DEBUG_S_STRINGTABLE`).

use turbonop_core::Reader;

use super::{Error, padding};
use crate::lines::{FileChecksum, subsection};

/// The entries of a file checksums subsection (`DEBUG_S_FILECHKSMS`), each
/// at its offset (what lines and inlinee lines name files by).
pub fn file_checksums(data: &[u8]) -> Result<Vec<(u32, FileChecksum<'_>)>, Error> {
    let mut r = Reader::new(data);
    let mut out = Vec::new();
    while !r.is_empty() {
        let at = r.position();
        let truncated = Error::Truncated {
            kind: subsection::DEBUG_S_FILECHKSMS,
            at,
        };
        let name = r.u32_le().map_err(|_| truncated)?;
        let len = usize::from(r.u8().map_err(|_| truncated)?);
        let checksum_kind = r.u8().map_err(|_| truncated)?;
        let checksum = r.bytes(len).map_err(|_| truncated)?;
        let pad = r.bytes(padding(6 + len)).map_err(|_| truncated)?;
        if pad.iter().any(|&b| b != 0) {
            return Err(Error::Malformed {
                kind: subsection::DEBUG_S_FILECHKSMS,
                at,
            });
        }
        out.push((
            at as u32,
            FileChecksum {
                name,
                kind: checksum_kind,
                checksum,
            },
        ));
    }
    Ok(out)
}

/// Appends a file checksum entry, padded to 4 bytes; its offset in `out`
/// (the entry's offset in the subsection, if `out` holds only its
/// contents).
pub fn push_file_checksum(out: &mut Vec<u8>, entry: &FileChecksum<'_>) -> u32 {
    let at = out.len() as u32;
    out.extend_from_slice(&entry.name.to_le_bytes());
    out.push(entry.checksum.len() as u8);
    out.push(entry.kind);
    out.extend_from_slice(entry.checksum);
    out.resize(out.len() + padding(6 + entry.checksum.len()), 0);
    at
}

/// The strings of a string table (`DEBUG_S_STRINGTABLE`, a PDB's
/// `/names`' buffer), each at its offset; a last string without its zero
/// is an error.
pub fn strings(table: &[u8]) -> Result<Vec<(u32, &[u8])>, Error> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < table.len() {
        let Some(end) = table[at..].iter().position(|&b| b == 0) else {
            return Err(Error::Truncated {
                kind: subsection::DEBUG_S_STRINGTABLE,
                at,
            });
        };
        out.push((at as u32, &table[at..at + end]));
        at += end + 1;
    }
    Ok(out)
}

/// Builds a string table: each string once, at the offset of its first
/// insertion. It starts with the empty string at 0, as compilers' do.
#[derive(Clone, Debug)]
pub struct StringTableBuilder {
    bytes: Vec<u8>,
    offsets: std::collections::HashMap<Vec<u8>, u32>,
}

impl Default for StringTableBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl StringTableBuilder {
    /// A table holding the empty string, at 0.
    pub fn new() -> Self {
        let mut offsets = std::collections::HashMap::new();
        offsets.insert(Vec::new(), 0);
        Self {
            bytes: vec![0],
            offsets,
        }
    }

    /// The offset of `s` (which must not hold a zero), added if it isn't
    /// in the table yet.
    pub fn insert(&mut self, s: &[u8]) -> u32 {
        debug_assert!(!s.contains(&0));
        if let Some(&at) = self.offsets.get(s) {
            return at;
        }
        let at = self.bytes.len() as u32;
        self.bytes.extend_from_slice(s);
        self.bytes.push(0);
        self.offsets.insert(s.to_vec(), at);
        at
    }

    /// The table's bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
