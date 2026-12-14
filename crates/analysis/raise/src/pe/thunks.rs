//! ARM64's range-extension thunks, and link.exe's room for them.
//!
//! A branch (`B`/`BL`, `B.cond`/`CBZ`/`CBNZ`, `TBZ`/`TBNZ`) that can't
//! reach its target goes through a thunk: `adrp x16, target; add x16,
//! x16, :lo12:target; br x16` (12 bytes). Under `/DEBUG`, once the image's
//! code is 32 KB or more, link.exe (and turbonop-link) leave room after
//! each piece of code for a thunk to each place outside it that its
//! branches go to: 12 bytes each, zeros but for the thunks its branches
//! out of reach need, packed first in the order its relocations first
//! name their targets (docs/turbonop-link.md, "ARM64"). Every image
//! raised in tier A has a PDB, so `/DEBUG`: its thunks are in rooms.
//!
//! Raising drops the rooms and their thunks: a branch through a thunk
//! becomes a branch to the thunk's target ([`Rooms::find`]). Lowering
//! makes them again for the new layout: each code piece's room from its
//! branches' targets, and a thunk there for each branch that can't reach.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use turbonop_coff::relocation::arm64;
use turbonop_pdb::fixup::Fixup;

/// A thunk's size.
pub(crate) const THUNK: u32 = 12;

/// How much code (bytes) an ARM64 `/DEBUG` image has before link.exe
/// leaves room for thunks after its code.
pub(crate) const ROOMS_FROM: u32 = 0x8000;

/// Whether `kind` is an ARM64 branch's relocation type.
pub(crate) fn is_branch(kind: u16) -> bool {
    matches!(kind, arm64::BRANCH26 | arm64::BRANCH19 | arm64::BRANCH14)
}

/// How far a branch of `kind` reaches: back and forward, in bytes.
fn reach(kind: u16) -> Option<(i64, i64)> {
    let bits = match kind {
        arm64::BRANCH26 => 28,
        arm64::BRANCH19 => 21,
        arm64::BRANCH14 => 16,
        _ => return None,
    };
    Some((1 << (bits - 1), (1 << (bits - 1)) - 4))
}

/// Whether a branch of `kind` at `from` reaches `to`.
pub(crate) fn reaches(kind: u16, from: u32, to: u32) -> bool {
    let Some((back, forward)) = reach(kind) else {
        return true;
    };
    let d = i64::from(to) - i64::from(from);
    -back <= d && d <= forward
}

/// The distance a branch of `kind` whose word is `word` goes, in bytes.
fn distance(kind: u16, word: u32) -> Option<i64> {
    let (field, bits) = match kind {
        arm64::BRANCH26 => (word & 0x03FF_FFFF, 26),
        arm64::BRANCH19 => ((word >> 5) & 0x7_FFFF, 19),
        arm64::BRANCH14 => ((word >> 5) & 0x3FFF, 14),
        _ => return None,
    };
    let v = i64::from(field);
    let half = 1i64 << (bits - 1);
    Some(4 * if v >= half { v - 2 * half } else { v })
}

/// The words of a thunk at `at` to `to`.
pub(crate) fn thunk_words(at: u32, to: u32) -> [u32; 3] {
    let pages = (i64::from(to >> 12) - i64::from(at >> 12)) & 0x1F_FFFF;
    let imm = u32::try_from(pages).unwrap_or(0);
    let adrp = 0x9000_0010 | ((imm & 3) << 29) | ((imm >> 2) << 5);
    let add = 0x9100_0210 | ((to & 0xFFF) << 10);
    [adrp, add, 0xD61F_0200]
}

/// Where the thunk at `at`, whose bytes are `bytes`, goes; `None` if they
/// aren't a thunk.
pub(crate) fn thunk_target(at: u32, bytes: &[u8]) -> Option<u32> {
    let word = |k: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(4 * k..4 * k + 4)?.try_into().ok()?,
        ))
    };
    let (adrp, add, br) = (word(0)?, word(1)?, word(2)?);
    if adrp & 0x9F00_001F != 0x9000_0010 || add & 0xFFC0_03FF != 0x9100_0210 || br != 0xD61F_0200 {
        return None;
    }
    let immhi = i64::from((adrp >> 5) & 0x7_FFFF);
    let immlo = i64::from((adrp >> 29) & 3);
    let pages = (immhi << 2) | immlo;
    let pages = if pages >= 1 << 20 {
        pages - (1 << 21)
    } else {
        pages
    };
    let page = i64::from(at >> 12) + pages;
    u32::try_from(page * 0x1000 + i64::from((add >> 10) & 0xFFF)).ok()
}

/// The rooms of an image raised, as found.
#[derive(Clone, Debug, Default)]
pub(crate) struct Rooms {
    /// Each room: its start (its piece's end) and size, sorted.
    pub spans: Vec<(u32, u32)>,
    /// Each branch through a thunk: its site, and the thunk's target.
    pub through: BTreeMap<u32, u32>,
    /// Whether the image had pieces of code with branches out of them,
    /// and so would have had rooms if its linker made them: then whether
    /// it did. `None` if no piece branches out.
    pub found: Option<bool>,
}

/// A piece of code that may have a room: its RVA, its size, and where its
/// room would end at most (where the next contribution starts, or its
/// section ends).
#[derive(Clone, Copy, Debug)]
pub(crate) struct CodePiece {
    pub rva: u32,
    pub size: u32,
    pub limit: u32,
}

impl Rooms {
    /// The rooms after `pieces` (by RVA), from the FIXUP stream's branches
    /// (`fixups`) and the bytes (`read`: the bytes at an RVA, as many as
    /// the image holds up to a length). The rooms are found if each piece
    /// with branches out of it has room for a thunk to each place they go
    /// to, after it, zeros or thunks; else there are none.
    pub(crate) fn find<'a>(
        pieces: &[CodePiece],
        fixups: &[Fixup],
        read: &dyn Fn(u32, u32) -> Option<&'a [u8]>,
    ) -> Rooms {
        // Each branch's real target: through a thunk, the thunk's.
        let mut through = BTreeMap::new();
        let mut branches: Vec<(u32, u32)> = Vec::new();
        for f in fixups.iter().filter(|f| is_branch(f.kind)) {
            let Some(word) = read(f.site, 4)
                .and_then(|b| b.try_into().ok())
                .map(u32::from_le_bytes)
            else {
                continue;
            };
            let point =
                distance(f.kind, word).and_then(|d| u32::try_from(i64::from(f.site) + d).ok());
            let real = match point.and_then(|p| Some((p, read(p, THUNK)?))) {
                Some((p, bytes)) => match thunk_target(p, bytes) {
                    Some(to) => {
                        through.insert(f.site, to);
                        to
                    }
                    None => f.target,
                },
                None => f.target,
            };
            branches.push((f.site, real));
        }
        branches.sort_unstable();
        let mut spans = Vec::new();
        let mut all = true;
        for p in pieces {
            let end = p.rva + p.size;
            let from = branches.partition_point(|b| b.0 < p.rva);
            let mut targets: Vec<u32> = branches[from..]
                .iter()
                .take_while(|b| b.0 < end)
                .map(|b| b.1)
                .filter(|&t| !(p.rva..end).contains(&t))
                .collect();
            targets.sort_unstable();
            targets.dedup();
            if targets.is_empty() {
                continue;
            }
            let size = THUNK * u32::try_from(targets.len()).unwrap_or(u32::MAX);
            let fits = end.checked_add(size).is_some_and(|e| e <= p.limit)
                && read(end, size).is_some_and(|b| {
                    b.len() == size as usize
                        && b.chunks(THUNK as usize).enumerate().all(|(i, slot)| {
                            let at = end + THUNK * u32::try_from(i).unwrap_or(0);
                            slot.iter().all(|&x| x == 0)
                                || thunk_target(at, slot).is_some_and(|t| targets.contains(&t))
                        })
                });
            all &= fits;
            spans.push((end, size));
        }
        let found = (!spans.is_empty()).then_some(all);
        if !all {
            spans.clear();
            through.clear();
        }
        Rooms {
            spans,
            through,
            found,
        }
    }

    /// Whether `rva` is in a room.
    pub(crate) fn holds(&self, rva: u32) -> bool {
        let k = self.spans.partition_point(|s| s.0 <= rva);
        k > 0 && rva < self.spans[k - 1].0 + self.spans[k - 1].1
    }

    /// The room after the piece that ends at `end`.
    pub(crate) fn after(&self, end: u32) -> u32 {
        self.spans
            .binary_search_by_key(&end, |s| s.0)
            .map_or(0, |k| self.spans[k].1)
    }
}
