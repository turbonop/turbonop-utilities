//! Branches: where they are, and the thunks of those that can't reach.

use super::Image;
use crate::address::Rva;
use crate::config::PAGE;
use crate::index::{ChunkId, FileId, GlobalId, SymbolId};
use crate::layout::{ChunkKind, Target};
use crate::object::scn;
use crate::resolve::FileKind;
use turbonop_coff::relocation::arm64;
use turbonop_hash::Map;

/// An ARM64 branch's offset in its piece of code, relocation type and
/// target's address.
pub type BranchSite = (u32, u16, Rva);

impl<'a> Image<'a> {
    /// Each input section of code with branches (`BRANCH26`, `BRANCH19`,
    /// `BRANCH14`) to places outside it: its chunk and file, and the
    /// branches, each with the symbol it names, in its relocations' order.
    fn branches_out(
        &self,
    ) -> impl Iterator<Item = (ChunkId, FileId, Vec<(BranchSite, SymbolId)>)> + '_ {
        let code = (self.l.sections.iter()).filter(|s| s.characteristics & scn::CNT_CODE != 0);
        code.flat_map(|s| &s.chunks).filter_map(|&c| {
            let chunk = &self.l.chunks[c];
            let ChunkKind::Input(f, s) = chunk.kind else {
                return None;
            };
            let FileKind::Object { object, .. } = &self.r.files[f].kind else {
                return None;
            };
            let inside = chunk.rva..chunk.rva + chunk.size;
            let mine: Vec<(BranchSite, SymbolId)> = object.sections[s]
                .relocations(object)
                .iter()
                .filter_map(|rel| {
                    let (kind, symbol) = (rel.kind.get(), SymbolId::of(rel));
                    let branch =
                        matches!(kind, arm64::BRANCH26 | arm64::BRANCH19 | arm64::BRANCH14);
                    match branch.then(|| self.symbol(f, symbol)) {
                        Some(Target::Rva(t)) if !inside.contains(&t) => {
                            Some(((rel.virtual_address.get(), kind, t), symbol))
                        }
                        _ => None,
                    }
                })
                .collect();
            (!mine.is_empty()).then_some((c, f, mine))
        })
    }

    /// Each input section of code's branches to places outside it: their
    /// offsets, relocation types and targets, in its relocations' order, by
    /// chunk.
    pub fn branches(&self) -> Vec<(ChunkId, Vec<BranchSite>)> {
        self.branches_out()
            .map(|(c, _, mine)| (c, mine.into_iter().map(|(site, _)| site).collect()))
            .collect()
    }

    /// Where branch `kind` at `place` from chunk `c` to `target` goes: to
    /// its range-extension thunk if it can't reach the target and one is
    /// laid out for it, else to the target.
    pub fn through_thunk(&self, c: ChunkId, kind: u16, place: Rva, target: Rva) -> Rva {
        let reach = match kind {
            arm64::BRANCH26 => 0x0800_0000,
            arm64::BRANCH19 => 0x0010_0000,
            arm64::BRANCH14 => 0x8000,
            _ => return target,
        };
        let d = i64::from(target) - i64::from(place);
        if (-reach..reach).contains(&d) {
            return target;
        }
        let Some(&island) = self.l.thunks_of.get(&c) else {
            return target;
        };
        let room = &self.l.chunks[island];
        self.l
            .thunks
            .get(&island)
            .and_then(|t| {
                t.iter()
                    .position(|&(tc, off)| self.l.chunks[tc].rva + off == target)
            })
            .map_or(target, |i| room.rva + room.size + 12 * crate::n32(i))
    }

    /// The range-extension thunks' bytes (`adrp x16`; `add x16`; `br
    /// x16`), each with its address.
    pub fn range_thunk_words(&self) -> Vec<(Rva, [u32; 3])> {
        let mut out = Vec::new();
        for (&island, targets) in &self.l.thunks {
            let room = &self.l.chunks[island];
            for (i, &(tc, off)) in targets.iter().enumerate() {
                let at = room.rva + room.size + 12 * crate::n32(i);
                let to = self.l.chunks[tc].rva + off;
                let pages = i64::from(to.raw() / PAGE) - i64::from(at.raw() / PAGE);
                let imm = crate::low32(pages.cast_unsigned()) & 0x1F_FFFF;
                let adrp = 0x9000_0010 | ((imm & 3) << 29) | ((imm >> 2) << 5);
                let add = 0x9100_0210 | ((to % PAGE) << 10);
                out.push((at, [adrp, add, 0xD61F_0200]));
            }
        }
        out
    }

    /// [`crate::layout::Layout::islands`] with `/OPT:NOLBR`: for each input
    /// section of code with branches (`BRANCH26`, `BRANCH19`, `BRANCH14`)
    /// to places outside it, 12 bytes for each symbol they name (two of one
    /// address are two, as link.exe counts them), by chunk.
    pub fn branch_islands(&self) -> Map<ChunkId, u32> {
        self.branches_out()
            .map(|(c, f, mine)| {
                let FileKind::Object { globals, .. } = &self.r.files[f].kind else {
                    return (c, 0);
                };
                // (A global, or else a symbol of the object's own.)
                let identity = |i: SymbolId| globals.get(i).copied().flatten().ok_or(i);
                let mut targets: Vec<Result<GlobalId, SymbolId>> =
                    mine.iter().map(|&(_, symbol)| identity(symbol)).collect();
                targets.sort_unstable();
                targets.dedup();
                (c, 12 * crate::n32(targets.len()))
            })
            .collect()
    }
}
