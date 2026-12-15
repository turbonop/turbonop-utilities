//! ARM64's branches that can't reach their targets, and the thunks they go by.

use super::Layout;
use crate::address::Rva;
use crate::index::{ChunkId, List};
use crate::object::scn;
use crate::resolve::Resolved;
use turbonop_hash::Map;

/// An ARM64 branch's reach: how far back and forward its displacement goes
/// (`BRANCH26`'s 128 MB, `BRANCH19`'s 1 MB, `BRANCH14`'s 32 KB).
fn branch_reach(kind: u16) -> Option<(u32, u32)> {
    use turbonop_coff::relocation::arm64;
    match kind {
        arm64::BRANCH26 => Some((0x0800_0000, 0x07FF_FFFC)),
        arm64::BRANCH19 => Some((0x0010_0000, 0x000F_FFFC)),
        arm64::BRANCH14 => Some((0x8000, 0x7FFC)),
        _ => None,
    }
}

/// A branch from a piece of code: its offset in it, its reach back and
/// forward, and its target (a chunk and an offset in it).
#[derive(Clone, Copy)]
struct Branch {
    at: u32,
    back: u32,
    forward: u32,
    target: (ChunkId, u32),
}

/// ARM64's range-extension thunks (`adrp x16`; `add x16`; `br x16`), as
/// link.exe 14.52 places them (measured: docs/link-exe/arm64.md).
/// With `/OPT:NOLBR`'s room after each piece of code, its own thunks go there.
/// Else, walking each code section's pieces in order, the branches out of
/// reach wait for a room ("island"): it goes after the last piece it can
/// follow with its end still in reach of the first branch's (forward: never
/// back), with a thunk for each target once (the pieces' latest first, each
/// one's in its relocations' order); targets reached through a thunk
/// before stay as they are. The image is laid out again until the rooms
/// stay the same, as an island can move a target out of reach.
pub(super) fn range_thunks(r: &Resolved, l: &mut Layout) {
    let image = crate::write::Image::new(r, l);
    let found = image.branches();
    drop(image);
    if found.is_empty() {
        return;
    }
    // Where each target is: its chunk and its offset in it.
    let mut starts: Vec<(Rva, ChunkId)> = l
        .chunks
        .enumerate()
        .filter(|(_, c)| c.size > 0)
        .map(|(i, c)| (c.rva, i))
        .collect();
    starts.sort_unstable();
    let place = |rva: Rva| -> Option<(ChunkId, u32)> {
        let i = starts.partition_point(|&(s, _)| s <= rva).checked_sub(1)?;
        let (s, c) = starts[i];
        Some((c, rva - s))
    };
    let mut branches: Map<ChunkId, Vec<Branch>> = Map::default();
    for (c, list) in found {
        let mine: Vec<Branch> = list
            .into_iter()
            .filter_map(|(at, kind, target)| {
                let (back, forward) = branch_reach(kind)?;
                Some(Branch {
                    at,
                    back,
                    forward,
                    target: place(target)?,
                })
            })
            .collect();
        if !mine.is_empty() {
            branches.insert(c, mine);
        }
    }
    let reaches = |from: Rva, to: Rva, b: &Branch| {
        if to >= from {
            to - from <= b.forward
        } else {
            from - to <= b.back
        }
    };
    // (Each piece's branches out of reach: their targets, distinct, in
    // order, and the farthest forward their island may end.)
    let out_of_reach =
        |l: &Layout, c: ChunkId, rva_of: &dyn Fn(ChunkId) -> Rva| -> (Vec<(ChunkId, u32)>, Rva) {
            let mut targets: Vec<(ChunkId, u32)> = Vec::new();
            let mut deadline = Rva::new(u32::MAX);
            let start = l.chunks[c].rva;
            for b in branches.get(&c).map_or(&[][..], Vec::as_slice) {
                let from = start + b.at;
                let to = rva_of(b.target.0) + b.target.1;
                if !reaches(from, to, b) {
                    deadline = deadline.min(from.saturating_add(b.forward));
                    if !targets.contains(&b.target) {
                        targets.push(b.target);
                    }
                }
            }
            (targets, deadline)
        };
    // With /OPT:NOLBR's room: each piece's own thunks there.
    if !l.islands.is_empty() {
        let rvas: List<ChunkId, Rva> = l.chunks.map(|c| c.rva);
        let rva_of = |c: ChunkId| rvas[c];
        let callers: Vec<ChunkId> = branches.keys().copied().collect();
        for c in callers {
            let (targets, _) = out_of_reach(l, c, &rva_of);
            if !targets.is_empty() && l.islands.contains_key(&c) {
                l.thunks.insert(c, targets);
                l.thunks_of.insert(c, c);
            }
        }
        return;
    }
    let code_sections: Vec<usize> = (0..l.sections.len())
        .filter(|&i| l.sections[i].characteristics & scn::CNT_CODE != 0)
        .collect();
    let mut previous: List<ChunkId, Rva> = l.chunks.map(|c| c.rva);
    for _ in 0..8 {
        l.islands.clear();
        l.thunks.clear();
        l.thunks_of.clear();
        l.assign_addresses();
        for &si in &code_sections {
            let chunks = l.sections[si].chunks.clone();
            let index: Map<ChunkId, usize> =
                chunks.iter().enumerate().map(|(i, &c)| (c, i)).collect();
            let mut pending: Vec<(ChunkId, Vec<(ChunkId, u32)>)> = Vec::new();
            let mut deadline = Rva::new(u32::MAX);
            let mut i = 0;
            while i < chunks.len() {
                let c = chunks[i];
                // (A target not yet passed: where the last layout had it,
                // moved as this piece has.)
                let moved = l.chunks[c].rva.wrapping_sub(previous[c]);
                let rva_of = |t: ChunkId| match index.get(&t) {
                    Some(&k) if k > i => previous[t].wrapping_add(moved),
                    _ => l.chunks[t].rva,
                };
                let (mine, mine_deadline) = out_of_reach(l, c, &rva_of);
                if !pending.is_empty() {
                    let mut all: Vec<(ChunkId, u32)> = pending
                        .iter()
                        .flat_map(|(_, t)| t.iter().copied())
                        .collect();
                    all.extend(mine.iter().copied());
                    all.sort_unstable();
                    all.dedup();
                    let chunk = &l.chunks[c];
                    let end = chunk.rva + chunk.size + 12 * crate::n32(all.len());
                    if end > deadline {
                        island(l, chunks[i - 1], &mut pending);
                        deadline = Rva::new(u32::MAX);
                        l.assign_addresses();
                        continue;
                    }
                }
                if !mine.is_empty() {
                    deadline = deadline.min(mine_deadline);
                    pending.push((c, mine));
                }
                i += 1;
            }
            if let Some(&last) = chunks.last()
                && !pending.is_empty()
            {
                island(l, last, &mut pending);
                l.assign_addresses();
            }
        }
        let now = l.chunks.map(|c| c.rva);
        if now == previous {
            break;
        }
        previous = now;
    }
}

/// An island after chunk `after` for the pending pieces' thunks: their
/// targets once each, the latest piece's first.
fn island(l: &mut Layout, after: ChunkId, pending: &mut Vec<(ChunkId, Vec<(ChunkId, u32)>)>) {
    let mut targets: Vec<(ChunkId, u32)> = Vec::new();
    for (c, mine) in pending.drain(..).rev() {
        for t in mine {
            if !targets.contains(&t) {
                targets.push(t);
            }
        }
        l.thunks_of.insert(c, after);
    }
    l.islands.insert(after, 12 * crate::n32(targets.len()));
    l.thunks.insert(after, targets);
}

/// How much code (bytes) an ARM64 `/OPT:NOLBR` image has before link.exe
/// leaves room for thunks after its code ([`Layout::islands`]).
pub(super) const ISLANDS_FROM: u32 = 0x8000;
