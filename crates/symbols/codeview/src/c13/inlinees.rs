//! Inlined functions' source lines (`DEBUG_S_INLINEELINES`).

use turbonop_core::Reader;

use super::Error;
use crate::lines::subsection;

/// `DEBUG_S_INLINEELINES`'s signatures: entries without extra files
/// (`CV_INLINEE_SOURCE_LINE_SIGNATURE`), and with (`..._EX`).
pub const CV_INLINEE_SOURCE_LINE_SIGNATURE: u32 = 0;

/// See [`CV_INLINEE_SOURCE_LINE_SIGNATURE`].
pub const CV_INLINEE_SOURCE_LINE_SIGNATURE_EX: u32 = 1;

/// An inlinee lines subsection (`DEBUG_S_INLINEELINES`): where each inlined
/// function's source starts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InlineeLines {
    /// Whether entries list extra files (`..._SIGNATURE_EX`).
    pub extended: bool,
    /// The entries.
    pub entries: Vec<InlineeSource>,
}

/// One inlined function's source (`InlineeSourceLine`, `...Ex`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InlineeSource {
    /// The function: an id (`LF_FUNC_ID`, `LF_MFUNC_ID`).
    pub inlinee: u32,
    /// Its file: an offset in the file checksums.
    pub file: u32,
    /// The line its definition starts at.
    pub line: u32,
    /// Other files its code comes from (extended entries only): offsets in
    /// the file checksums.
    pub extra_files: Vec<u32>,
}

impl InlineeLines {
    /// Reads an inlinee lines subsection's contents.
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let kind = subsection::DEBUG_S_INLINEELINES;
        let mut r = Reader::new(data);
        let truncated = |r: &Reader<'_>| Error::Truncated {
            kind,
            at: r.position(),
        };
        let extended = match r.u32_le().map_err(|_| truncated(&r))? {
            CV_INLINEE_SOURCE_LINE_SIGNATURE => false,
            CV_INLINEE_SOURCE_LINE_SIGNATURE_EX => true,
            _ => return Err(Error::Malformed { kind, at: 0 }),
        };
        let mut entries = Vec::new();
        while !r.is_empty() {
            let mut e = InlineeSource {
                inlinee: r.u32_le().map_err(|_| truncated(&r))?,
                file: r.u32_le().map_err(|_| truncated(&r))?,
                line: r.u32_le().map_err(|_| truncated(&r))?,
                extra_files: Vec::new(),
            };
            if extended {
                let n = r.u32_le().map_err(|_| truncated(&r))? as usize;
                if n > r.remaining().len() / 4 {
                    return Err(truncated(&r));
                }
                for _ in 0..n {
                    e.extra_files.push(r.u32_le().map_err(|_| truncated(&r))?);
                }
            }
            entries.push(e);
        }
        Ok(Self { extended, entries })
    }

    /// Appends the contents.
    pub fn write(&self, out: &mut Vec<u8>) {
        let signature = if self.extended {
            CV_INLINEE_SOURCE_LINE_SIGNATURE_EX
        } else {
            CV_INLINEE_SOURCE_LINE_SIGNATURE
        };
        out.extend_from_slice(&signature.to_le_bytes());
        for e in &self.entries {
            for v in [e.inlinee, e.file, e.line] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            if self.extended {
                out.extend_from_slice(&(e.extra_files.len() as u32).to_le_bytes());
                for f in &e.extra_files {
                    out.extend_from_slice(&f.to_le_bytes());
                }
            }
        }
    }
}
