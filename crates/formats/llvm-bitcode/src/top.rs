//! The top-level blocks of an IR bitstream that aren't IR: each module's
//! identification (`IDENTIFICATION_BLOCK`), and the string and symbol
//! tables (`STRTAB`, `SYMTAB`) the file's modules and LTO share.
//! (`MODULE_BLOCK`s are turbonop-llvm-module's.)

use alloc::vec::Vec;

use turbonop_core::{Error, ErrorKind, Result};

use crate::bitstream::{Cursor, Entry, Stream, StreamKind, TopBlock, chars};
use crate::symtab::Symtab;
use crate::tables::{
    IDENTIFICATION_CODE_EPOCH, IDENTIFICATION_CODE_STRING, STRTAB_BLOB, STRTAB_BLOCK_ID,
    SYMTAB_BLOCK_ID,
};

/// A module's producer (`IDENTIFICATION_BLOCK`, before its module).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identification {
    /// Who wrote it (`LLVM24.0.0git`).
    pub producer: Vec<u8>,
    /// The bitcode epoch (0).
    pub epoch: Option<u64>,
}

impl Identification {
    /// The identification block `b` of the stream `data`.
    ///
    /// # Errors
    ///
    /// The block can't be read.
    pub fn read(data: &[u8], b: &TopBlock) -> Result<Identification> {
        let mut c = Cursor::new(data, b.header)?;
        c.enter_block(b.id)?;
        let mut id = Identification::default();
        let mut ops = Vec::new();
        loop {
            match c.advance_skipping_blocks()? {
                Entry::EndBlock => return Ok(id),
                Entry::SubBlock(_) => {}
                Entry::Record(a) => {
                    ops.clear();
                    let head = c.read_record(a, &mut ops)?;
                    match head.code {
                        IDENTIFICATION_CODE_STRING => id.producer = chars(&ops),
                        IDENTIFICATION_CODE_EPOCH => id.epoch = ops.first().copied(),
                        _ => {}
                    }
                }
            }
        }
    }
}

/// The blob of a top-level block holding one blob record (`STRTAB`,
/// `SYMTAB`), `b` of the stream `data`.
///
/// # Errors
///
/// The block can't be read, or holds no blob.
pub fn top_level_blob<'d>(data: &'d [u8], b: &TopBlock) -> Result<&'d [u8]> {
    let mut c = Cursor::new(data, b.header)?;
    c.enter_block(b.id)?;
    let mut ops = Vec::new();
    let mut blob = None;
    loop {
        match c.advance_skipping_blocks()? {
            Entry::EndBlock => break,
            Entry::SubBlock(_) => {}
            Entry::Record(id) => {
                ops.clear();
                let head = c.read_record(id, &mut ops)?;
                if head.code == STRTAB_BLOB && blob.is_none() {
                    blob = head.blob;
                }
            }
        }
    }
    blob.ok_or(Error::new(
        ErrorKind::Malformed,
        b.start / 8,
        "string or symbol table blob",
    ))
}

/// A bitcode file's symbol table (its first `SYMTAB` block, with the
/// first `STRTAB`), read without its modules: `None` if it has none.
///
/// # Errors
///
/// `data` isn't LLVM IR's bitstream, or the tables can't be read.
pub fn read_symtab(data: &[u8]) -> Result<Option<Symtab<'_>>> {
    let stream = Stream::new(data)?;
    if stream.kind != StreamKind::LlvmIr {
        return Err(Error::new(
            ErrorKind::BadMagic,
            stream.offset,
            "bitcode magic",
        ));
    }
    let blocks = stream.top_blocks();
    let bytes = stream.data;
    let Some(symtab) = blocks.iter().find(|b| b.id == SYMTAB_BLOCK_ID) else {
        return Ok(None);
    };
    let strtab = match blocks.iter().find(|b| b.id == STRTAB_BLOCK_ID) {
        Some(b) => top_level_blob(bytes, b)?,
        None => &[],
    };
    Ok(Some(Symtab::new(top_level_blob(bytes, symtab)?, strtab)))
}
