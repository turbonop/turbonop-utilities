//! x86 frame data (`DEBUG_S_FRAMEDATA`).

use turbonop_core::Reader;

use super::Error;
use crate::lines::subsection;

/// One function's frame (`FRAMEDATA`), in a frame data subsection: x86's
/// FPO data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    /// The code's start, relative to the subsection's base (`ulRvaStart`).
    pub rva_start: u32,
    /// The code's size (`cbBlock`).
    pub code_size: u32,
    /// Bytes of locals (`cbLocals`).
    pub locals_size: u32,
    /// Bytes of parameters (`cbParams`).
    pub params_size: u32,
    /// The most stack used (`cbStkMax`).
    pub max_stack: u32,
    /// The frame's program: an offset in the string table (`frameFunc`).
    pub frame_func: u32,
    /// The prolog's size (`cbProlog`).
    pub prolog_size: u16,
    /// Bytes of saved registers (`cbSavedRegs`).
    pub saved_regs_size: u16,
    /// `fHasSEH`, `fHasEH`, `fIsFunctionStart`.
    pub flags: u32,
}

/// A frame's size in a frame data subsection.
pub(super) const FRAME_SIZE: usize = 32;

/// Where a frame's program (`frameFunc`) is in it.
pub(super) const FRAME_FUNC_OFFSET: usize = 20;

/// A frame data subsection (`DEBUG_S_FRAMEDATA`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrameData {
    /// The address frames are relative to, which an object relocates
    /// (`ADDR32NB`). A PDB's subsections may lack it: LLVM reads it when
    /// the contents aren't a whole number of frames, as here.
    pub base: Option<u32>,
    /// The frames.
    pub frames: Vec<Frame>,
}

impl FrameData {
    /// Reads a frame data subsection's contents.
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let kind = subsection::DEBUG_S_FRAMEDATA;
        let mut r = Reader::new(data);
        let base = if data.len() % FRAME_SIZE == 4 {
            Some(r.u32_le().map_err(|_| Error::Truncated { kind, at: 0 })?)
        } else {
            None
        };
        if !r.remaining().len().is_multiple_of(FRAME_SIZE) {
            return Err(Error::Malformed {
                kind,
                at: r.position(),
            });
        }
        let mut frames = Vec::with_capacity(r.remaining().len() / FRAME_SIZE);
        while !r.is_empty() {
            let at = r.position();
            let truncated = |_| Error::Truncated { kind, at };
            frames.push(Frame {
                rva_start: r.u32_le().map_err(truncated)?,
                code_size: r.u32_le().map_err(truncated)?,
                locals_size: r.u32_le().map_err(truncated)?,
                params_size: r.u32_le().map_err(truncated)?,
                max_stack: r.u32_le().map_err(truncated)?,
                frame_func: r.u32_le().map_err(truncated)?,
                prolog_size: r.u16_le().map_err(truncated)?,
                saved_regs_size: r.u16_le().map_err(truncated)?,
                flags: r.u32_le().map_err(truncated)?,
            });
        }
        Ok(Self { base, frames })
    }

    /// Appends the contents.
    pub fn write(&self, out: &mut Vec<u8>) {
        if let Some(b) = self.base {
            out.extend_from_slice(&b.to_le_bytes());
        }
        for f in &self.frames {
            for v in [
                f.rva_start,
                f.code_size,
                f.locals_size,
                f.params_size,
                f.max_stack,
                f.frame_func,
            ] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.extend_from_slice(&f.prolog_size.to_le_bytes());
            out.extend_from_slice(&f.saved_regs_size.to_le_bytes());
            out.extend_from_slice(&f.flags.to_le_bytes());
        }
    }
}
