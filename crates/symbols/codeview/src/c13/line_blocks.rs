//! Line numbers (`DEBUG_S_LINES`): blocks of lines, a file each.

use turbonop_core::Reader;

use super::Error;
use crate::lines::{CV_LINES_HAVE_COLUMNS, ColumnEntry, LineEntry, subsection};

/// A lines subsection (`DEBUG_S_LINES`, and `DEBUG_S_IL_LINES`, which
/// cvdump reads alike): the code it covers, and a block per file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lines {
    /// The code's offset in its section (relocated: `SECREL`).
    pub offset: u32,
    /// The code's section (relocated: `SECTION`).
    pub segment: u16,
    /// `CV_LINES_HAVE_COLUMNS`, ...
    pub flags: u16,
    /// The code's size.
    pub code_size: u32,
    /// The files' blocks.
    pub blocks: Vec<LineBlock>,
}

/// One file's lines in a [`Lines`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineBlock {
    /// The file: an offset in the file checksums.
    pub file: u32,
    /// The lines (`CV_Line_t`): an offset from the code's start, and the
    /// line, end delta, and statement flag.
    pub lines: Vec<(u32, u32)>,
    /// Their columns (`CV_Column_t`), if the subsection has them: start
    /// and end.
    pub columns: Vec<(u16, u16)>,
}

/// A lines subsection's block header's size: its file, count of lines,
/// and size (`CV_SourceFile`).
const LINE_BLOCK_HEADER_SIZE: usize = 12;

/// The size of a block of `lines` lines, with their columns if `columns`.
pub(super) fn line_block_size(lines: usize, columns: bool) -> usize {
    let line = size_of::<LineEntry>() + if columns { size_of::<ColumnEntry>() } else { 0 };
    LINE_BLOCK_HEADER_SIZE + line * lines
}

impl Lines {
    /// Reads a lines subsection's contents.
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(data);
        let truncated = |r: &Reader<'_>| Error::Truncated {
            kind: subsection::DEBUG_S_LINES,
            at: r.position(),
        };
        let offset = r.u32_le().map_err(|_| truncated(&r))?;
        let segment = r.u16_le().map_err(|_| truncated(&r))?;
        let flags = r.u16_le().map_err(|_| truncated(&r))?;
        let code_size = r.u32_le().map_err(|_| truncated(&r))?;
        let columns = flags & CV_LINES_HAVE_COLUMNS != 0;
        let mut blocks = Vec::new();
        while !r.is_empty() {
            let start = r.position();
            let file = r.u32_le().map_err(|_| truncated(&r))?;
            let count = r.u32_le().map_err(|_| truncated(&r))? as usize;
            let size = r.u32_le().map_err(|_| truncated(&r))? as usize;
            let mut block = LineBlock {
                file,
                lines: Vec::with_capacity(count.min(r.remaining().len() / 8)),
                columns: Vec::new(),
            };
            for _ in 0..count {
                let o = r.u32_le().map_err(|_| truncated(&r))?;
                let l = r.u32_le().map_err(|_| truncated(&r))?;
                block.lines.push((o, l));
            }
            if columns {
                block.columns.reserve(count);
                for _ in 0..count {
                    let s = r.u16_le().map_err(|_| truncated(&r))?;
                    let e = r.u16_le().map_err(|_| truncated(&r))?;
                    block.columns.push((s, e));
                }
            }
            // The block's size is what was read: nothing else is in it.
            if r.position() - start != size {
                return Err(Error::Malformed {
                    kind: subsection::DEBUG_S_LINES,
                    at: start + 8,
                });
            }
            blocks.push(block);
        }
        Ok(Self {
            offset,
            segment,
            flags,
            code_size,
            blocks,
        })
    }

    /// Appends the contents.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.offset.to_le_bytes());
        out.extend_from_slice(&self.segment.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.code_size.to_le_bytes());
        let columns = self.flags & CV_LINES_HAVE_COLUMNS != 0;
        for b in &self.blocks {
            let n = b.lines.len();
            let size = line_block_size(n, columns);
            out.extend_from_slice(&b.file.to_le_bytes());
            out.extend_from_slice(&(n as u32).to_le_bytes());
            out.extend_from_slice(&(size as u32).to_le_bytes());
            for &(o, l) in &b.lines {
                out.extend_from_slice(&o.to_le_bytes());
                out.extend_from_slice(&l.to_le_bytes());
            }
            if columns {
                for i in 0..n {
                    let (s, e) = b.columns.get(i).copied().unwrap_or_default();
                    out.extend_from_slice(&s.to_le_bytes());
                    out.extend_from_slice(&e.to_le_bytes());
                }
            }
        }
    }
}
