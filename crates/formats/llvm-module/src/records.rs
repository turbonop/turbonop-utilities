//! A function body's records as written: what an instruction's record says
//! beyond its operands (flags, predicates, alignments, orderings, indices),
//! the debug records between instructions, and the order of the basic
//! blocks' uses. [`FunctionBody`] keeps none of it; IR's text needs it all.

use alloc::sync::Arc;
use alloc::vec::Vec;

use turbonop_core::Result;

use crate::function::{FunctionBody, Local};
use crate::ir::Module;
use turbonop_llvm_bitcode::bitstream::{Cursor, Entry, low32};
use turbonop_llvm_bitcode::tables::*;

/// A record of a function's block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    /// Where it starts, in bits from the body's
    /// [`bit_offset`](FunctionBody::bit_offset).
    pub offset: u32,
    /// Its code (`FUNC_CODE_*`).
    pub code: u32,
    /// The next instruction's value ID: what relative value IDs in it are
    /// relative to.
    pub next: u32,
    /// The instruction it is (an index into
    /// [`FunctionBody::instructions`]), if it's one.
    pub instruction: Option<u32>,
    ops: (usize, usize),
}

/// A function body's records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionRecords {
    /// The function block's own records, in order.
    pub records: Vec<Record>,
    ops: Vec<u64>,
    /// The order of basic blocks' uses (`USELIST_CODE_BB`): block, and each
    /// use's place, the last use first.
    pub block_uses: Vec<(u32, Vec<u32>)>,
}

impl FunctionRecords {
    /// Record `r`'s operands.
    pub fn ops(&self, r: &Record) -> &[u64] {
        self.ops
            .get(r.ops.0..r.ops.0.saturating_add(r.ops.1))
            .unwrap_or(&[])
    }
}

impl Module<'_> {
    /// Body `body`'s records, read again from `stream`
    /// ([`Bitcode::stream`](crate::Bitcode::stream)). Where the block can't
    /// be read further, the records before are kept.
    pub fn function_records(&self, stream: &[u8], body: &FunctionBody<'_>) -> FunctionRecords {
        let mut out = FunctionRecords::default();
        // What was read is kept: the body has the error already.
        let _ = self.read_records(stream, body, &mut out);
        out
    }

    fn read_records(
        &self,
        stream: &[u8],
        body: &FunctionBody<'_>,
        out: &mut FunctionRecords,
    ) -> Result<()> {
        let mut c = Cursor::new(stream, body.header)?;
        if let Some(info) = &self.function_info {
            c.set_block_info(Arc::clone(info));
        }
        c.enter_block(FUNCTION_BLOCK_ID)?;
        let before_instructions = body
            .locals
            .iter()
            .position(|l| matches!(l, Local::Instruction(_)))
            .unwrap_or(body.locals.len());
        let mut next = body
            .first_local
            .wrapping_add(low32(before_instructions as u64));
        let mut instruction = 0usize;
        loop {
            let before = c.position();
            match c.advance_with(true)? {
                Entry::EndBlock => return Ok(()),
                Entry::SubBlock(USELIST_BLOCK_ID) => {
                    c.enter_block(USELIST_BLOCK_ID)?;
                    read_uses(&mut c, out)?;
                }
                Entry::SubBlock(_) => c.skip_block()?,
                Entry::Record(DEFINE_ABBREV) => c.read_abbrev()?,
                Entry::Record(a) => {
                    let start = out.ops.len();
                    let head = c.read_record(a, &mut out.ops)?;
                    let offset = low32(before.saturating_sub(body.bit_offset));
                    let this = body
                        .instructions
                        .get(instruction)
                        .filter(|i| i.offset == offset);
                    out.records.push(Record {
                        offset,
                        code: head.code,
                        next,
                        instruction: this.map(|_| low32(instruction as u64)),
                        ops: (start, out.ops.len() - start),
                    });
                    if let Some(i) = this {
                        instruction += 1;
                        if let Some(v) = i.value {
                            next = v.wrapping_add(1);
                        }
                    }
                }
            }
        }
    }
}

/// Reads a function's `USELIST_BLOCK` (entered).
fn read_uses(c: &mut Cursor<'_>, out: &mut FunctionRecords) -> Result<()> {
    let mut ops = Vec::new();
    loop {
        match c.advance_skipping_blocks()? {
            Entry::EndBlock => return Ok(()),
            Entry::SubBlock(_) => {}
            Entry::Record(a) => {
                ops.clear();
                let head = c.read_record(a, &mut ops)?;
                if head.code == USELIST_CODE_BB
                    && let Some((&block, order)) = ops.split_last()
                {
                    out.block_uses
                        .push((low32(block), order.iter().map(|&v| low32(v)).collect()));
                }
            }
        }
    }
}
