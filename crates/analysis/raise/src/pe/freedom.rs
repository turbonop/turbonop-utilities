//! How much of an image's code a shuffle was free to move
//! (docs/raising-images.md, *Free to move*): the ceiling that pinning and
//! layer 3's keeping leave, by bytes and by blocks, and, of the functions
//! whose blocks can be reordered at all, how many were.
//!
//! "Functions moved" alone (a function whose block order changed) can't
//! reach 100%: a function of one block, or of its entry and one unit that
//! may move, has one order only. So:
//!
//! - **Free** code is that of a function in a piece that isn't pinned
//!   ([`PieceFormat::pinned`](super::PieceFormat::pinned)) and that kept
//!   no order for a reason of its own (layer 3's
//!   [`kept`](crate::function::Lowered::kept), or
//!   [`ImageKeep`](super::ImageKeep)): its piece may go anywhere, and its
//!   blocks in any order. The rest of the code (pinned, kept, and code kept
//!   as data) isn't.
//! - **Reorderable** functions are those with 2 or more units that an
//!   order may move ([`movable_units`](crate::function::movable_units)):
//!   the only ones whose order can change.

use alloc::vec;
use alloc::vec::Vec;

use turbonop_coff::section_characteristics as scn;
use turbonop_isa::SectionId;

use super::functions::{ImageFunctions, PinnedLowering};
use crate::function::item_offsets;
use crate::module::{Contents, FormatData, SectionFormat};

/// How free a shuffle of an image's code was ([`freedom`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Freedom {
    /// Bytes of code: every function's, and every piece of code kept as
    /// data.
    pub code_bytes: u64,
    /// Bytes of the free functions.
    pub free_bytes: u64,
    /// Blocks of every function.
    pub blocks: u64,
    /// Blocks of the free functions.
    pub free_blocks: u64,
    /// Functions.
    pub functions: u64,
    /// Free functions.
    pub free_functions: u64,
    /// Functions whose blocks can be reordered (2 or more movable units).
    pub reorderable: u64,
    /// Of those, the free ones.
    pub free_reorderable: u64,
    /// Functions whose order changed.
    pub reordered: u64,
}

impl core::ops::Add for Freedom {
    type Output = Freedom;

    /// The sum of two.
    fn add(self, o: Freedom) -> Freedom {
        Freedom {
            code_bytes: self.code_bytes + o.code_bytes,
            free_bytes: self.free_bytes + o.free_bytes,
            blocks: self.blocks + o.blocks,
            free_blocks: self.free_blocks + o.free_blocks,
            functions: self.functions + o.functions,
            free_functions: self.free_functions + o.free_functions,
            reorderable: self.reorderable + o.reorderable,
            free_reorderable: self.free_reorderable + o.free_reorderable,
            reordered: self.reordered + o.reordered,
        }
    }
}

/// How free `lowered` (a shuffle of `functions`, by
/// [`lower_pinned`](ImageFunctions::lower_pinned)) was, given each
/// function's [`movable_units`](crate::function::movable_units)
/// (`movable`, by function). Each code section is laid out on every core
/// to measure its functions.
#[must_use]
pub fn freedom(
    functions: &ImageFunctions<'_>,
    lowered: &PinnedLowering<'_>,
    movable: &[usize],
) -> Freedom {
    let fm = &functions.functions;
    let module = &fm.module;
    let mut kept = vec![false; fm.functions.len()];
    for k in &lowered.functions.lowered.kept {
        if let Some(x) = kept.get_mut(k.function) {
            *x = true;
        }
    }
    for &(f, _) in &lowered.kept {
        if let Some(x) = kept.get_mut(f) {
            *x = true;
        }
    }
    // Each code section's item offsets.
    let sections: Vec<usize> = (0..functions.pieces.min(module.sections.len()))
        .filter(|&k| matches!(module.sections[k].contents, Contents::Code(_)))
        .collect();
    let laid = turbonop_par::map_balanced(&sections, 4, |&k| {
        let (Some(isa), Contents::Code(code)) = (module.isa.as_ref(), &module.sections[k].contents)
        else {
            return None;
        };
        let id = SectionId(u32::try_from(k).ok()?);
        item_offsets(isa, code, id).ok()
    });
    // (Each item's offset, and the section's length: where its last item
    // ends.)
    let mut offsets: Vec<Option<(Vec<u64>, u64)>> = vec![None; module.sections.len()];
    for (k, o) in sections.into_iter().zip(laid) {
        offsets[k] = o;
    }
    let mut out = Freedom::default();
    // Code kept as data: pieces of data in code sections.
    if let FormatData::Pe(format) = &module.format {
        for s in &module.sections[..functions.pieces.min(module.sections.len())] {
            if let (SectionFormat::Pe(p), Contents::Data(_)) = (&s.format, &s.contents)
                && format
                    .image
                    .sections
                    .get(usize::from(p.output))
                    .is_some_and(|o| o.characteristics & (scn::CNT_CODE | scn::MEM_EXECUTE) != 0)
            {
                out.code_bytes += u64::from(p.size);
            }
        }
    }
    for (f, function) in fm.functions.iter().enumerate() {
        let k = function.section.0 as usize;
        let bytes = offsets
            .get(k)
            .and_then(Option::as_ref)
            .and_then(|(o, len)| {
                let end = o.get(function.items.end).copied().unwrap_or(*len);
                end.checked_sub(*o.get(function.items.start)?)
            })
            .unwrap_or(0);
        let blocks = function.blocks.len() as u64;
        let free = !functions.is_pinned(f) && !kept[f];
        let reorderable = movable.get(f).copied().unwrap_or(0) >= 2;
        out.functions += 1;
        out.code_bytes += bytes;
        out.blocks += blocks;
        out.reorderable += u64::from(reorderable);
        if free {
            out.free_functions += 1;
            out.free_bytes += bytes;
            out.free_blocks += blocks;
            out.free_reorderable += u64::from(reorderable);
        }
        out.reordered += u64::from(matches!(
            lowered.functions.lowered.maps.get(f),
            Some(Some(_))
        ));
    }
    out
}
