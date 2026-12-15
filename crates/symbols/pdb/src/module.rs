//! Module (compiland) streams: symbols, and C13 debug subsections (line
//! numbers, file checksums, inlinee lines, ...).

use turbonop_codeview::lines::{self, FileChecksum, LineBlock, LineEntry, subsection};
use turbonop_codeview::symbols::{SymbolIter, SymbolRecord};
use turbonop_core::{Reader, U32Le};

use crate::dbi::Module;
use crate::msf::StreamData;

/// The size of the signature a module stream starts with
/// (`CV_SIGNATURE_C13`).
const SIGNATURE_SIZE: usize = 4;

/// A module's stream.
#[derive(Debug)]
pub struct ModuleStream<'s> {
    data: StreamData<'s>,
    symbols_len: usize,
    c11_len: usize,
    c13_len: usize,
}

impl<'s> ModuleStream<'s> {
    /// The stream `data` of `module` (whose entry gives its parts' sizes).
    pub fn new(data: StreamData<'s>, module: &Module<'_>) -> Self {
        let h = module.header;
        Self {
            data,
            symbols_len: h.sym_byte_size.get() as usize,
            c11_len: h.c11_byte_size.get() as usize,
            c13_len: h.c13_byte_size.get() as usize,
        }
    }

    /// The module's symbol records' bytes, as they are (the signature
    /// aside).
    pub fn symbol_bytes(&self) -> &[u8] {
        let end = self.symbols_end();
        self.data.get(SIGNATURE_SIZE..end).unwrap_or(&[])
    }

    /// The module's symbols. Offsets are relative to the stream start (as
    /// S_PROCREF and parent/end fields use them).
    pub fn symbols(&self) -> SymbolIter<'_> {
        SymbolIter::new(self.symbol_bytes(), SIGNATURE_SIZE as u32)
    }

    /// The symbol at `offset`.
    pub fn symbol_at(&self, offset: u32) -> Option<SymbolRecord<'_>> {
        let end = self.symbols_end();
        SymbolIter::new(self.data.get(offset as usize..end)?, offset).next()
    }

    /// The module's symbols from the one at `offset` on (an offset as
    /// [`ModuleStream::symbols`] gives them); none if it is out of range.
    pub fn symbols_from(&self, offset: u32) -> SymbolIter<'_> {
        let end = self.symbols_end();
        let at = (offset as usize).max(SIGNATURE_SIZE);
        let data = self.data.get(at..end).unwrap_or(&[]);
        SymbolIter::new(data, u32::try_from(at).unwrap_or(u32::MAX))
    }

    /// Where the symbols end: at their size, or the stream's end.
    fn symbols_end(&self) -> usize {
        self.symbols_len.min(self.data.len())
    }

    fn c13(&self) -> &[u8] {
        let start = self.symbols_len.saturating_add(self.c11_len);
        self.data
            .get(start..start.saturating_add(self.c13_len))
            .unwrap_or(&[])
    }

    /// The C13 subsections: (kind, contents).
    pub fn subsections(&self) -> impl Iterator<Item = (u32, &[u8])> + '_ {
        lines::subsections(self.c13())
    }

    /// All line blocks in the module.
    pub fn line_blocks(&self) -> Vec<LineBlock<'_>> {
        let mut out = Vec::new();
        for (kind, body) in self.subsections() {
            if kind != subsection::DEBUG_S_LINES {
                continue;
            }
            let _ = lines::parse_lines(body, &mut out);
        }
        out
    }

    /// The file checksums subsection, keyed by entry offset.
    pub fn file_checksum(&self, offset: u32) -> Option<FileChecksum<'_>> {
        let (_, body) = self
            .subsections()
            .find(|(k, _)| *k == subsection::DEBUG_S_FILECHKSMS)?;
        lines::file_checksum(body, offset)
    }

    /// The source line for `segment:offset`, if this module has one.
    pub fn line_at(&self, segment: u16, offset: u32) -> Option<(LineBlock<'_>, &LineEntry)> {
        for block in self.line_blocks() {
            if block.segment != segment
                || offset < block.offset
                // (Both from the file: a block can't run past the end.)
                || offset >= block.offset.saturating_add(block.code_size)
            {
                continue;
            }
            let rel = offset - block.offset;
            let i = block.lines.partition_point(|l| l.offset.get() <= rel);
            if let Some(line) = i.checked_sub(1).and_then(|i| block.lines.get(i)) {
                return Some((block, line));
            }
        }
        None
    }

    /// Global references: offsets (into the global symbol stream) of the
    /// globals this module refers to.
    pub fn global_refs(&self) -> &[U32Le] {
        let start = self
            .symbols_len
            .saturating_add(self.c11_len)
            .saturating_add(self.c13_len);
        let Some(rest) = self.data.get(start..) else {
            return &[];
        };
        let mut r = Reader::new(rest);
        let Ok(len) = r.u32_le() else { return &[] };
        r.read_slice(len as usize / size_of::<U32Le>())
            .unwrap_or(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sizes whose sum is past what a 32-bit target's `usize` holds name
    /// nothing in the stream (and don't overflow).
    #[test]
    fn sizes_summed_past_32_bits_are_nothing() {
        let data = [0u8; 64];
        let stream = ModuleStream {
            data: StreamData::Borrowed(&data),
            symbols_len: u32::MAX as usize,
            c11_len: u32::MAX as usize,
            c13_len: u32::MAX as usize,
        };
        assert_eq!(stream.subsections().count(), 0);
        assert!(stream.global_refs().is_empty());
    }
}
