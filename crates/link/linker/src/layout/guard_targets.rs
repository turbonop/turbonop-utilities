//! Control Flow Guard's targets: their alignment, and the pages they cross.

use super::addresses::align_up;
use super::chunk::{Chunk, ChunkKind};
use super::delay_load::X86_TAIL_MERGE_DESCRIPTOR;
use crate::config::PAGE;
use crate::resolve::{FileKind, Resolved};
use turbonop_hash::Map;

/// What control-flow guard's targets are aligned to: it checks a call's
/// target by the 16 bytes it starts.
pub(super) const GUARD_TARGET_ALIGN: u32 = 16;

/// Aligns the sections (and import thunks) with guard targets in them, as
/// link.exe does: for all of one's targets to be on [`GUARD_TARGET_ALIGN`],
/// if one place does it for all and its own alignment allows that. (A
/// compiler aligns the functions in a section of several itself.) A target
/// at its start is a matter of its alignment; for others, how far past
/// [`GUARD_TARGET_ALIGN`] they are, by chunk.
pub(super) fn align_guard_targets(
    guard: &crate::guard::Tables,
    chunks: &mut [Chunk],
) -> Map<u32, u32> {
    let targets = || {
        guard.functions.iter().filter_map(|p| match *p {
            crate::guard::Place::Chunk(c, offset) => Some((c, offset % GUARD_TARGET_ALIGN)),
            crate::guard::Place::Slot(_) => None,
        })
    };
    let can_move = |chunk: &Chunk| matches!(chunk.kind, ChunkKind::Thunk(_) | ChunkKind::Input(..));
    // The chunks with a target off the alignment, few: how far past it all
    // their targets are, if that's the same for each.
    let mut past: Map<u32, Option<u32>> = Map::default();
    for (c, offset) in targets().filter(|&(_, offset)| offset != 0) {
        let all = past.entry(c).or_insert(Some(offset));
        if *all != Some(offset) {
            *all = None;
        }
    }
    for (c, _) in targets().filter(|&(_, offset)| offset == 0) {
        if !past.is_empty()
            && let Some(all) = past.get_mut(&c)
        {
            *all = None;
            continue;
        }
        let chunk = &mut chunks[c as usize];
        if can_move(chunk) {
            chunk.align = chunk.align.max(GUARD_TARGET_ALIGN);
        }
    }
    past.into_iter()
        .filter_map(|(c, past)| {
            let (chunk, past) = (&chunks[c as usize], past?);
            (can_move(chunk)
                && chunk.align < GUARD_TARGET_ALIGN
                && past.is_multiple_of(chunk.align))
            .then_some((c, past))
        })
        .collect()
}

/// Each input chunk's places that a base relocation patches (an address,
/// `DIR32`/`ADDR32` or `ADDR64`) and that could cross a page, by its
/// alignment, wherever it is placed: offsets and widths. (None with
/// `/FIXED`: no base relocations. A place its alignment keeps within an
/// aligned block can't cross a page, so the 8-aligned addresses of x64's
/// tables are never here.)
///
/// link.exe never lets such a place cross a page, on any machine: it moves
/// the chunk on by its alignment until none does (measured: x86's
/// msvcrtd cpu_disp.obj `__isa_available_init`, a `DIR32` at 0x3AF, moved
/// from RVA 0x3C50 to 0x3C60; crafted `DIR32`s, x64's `ADDR64`s and
/// `ADDR32`s, ARM64's `ADDR64`s; not a `REL32` or an `ADDR32NB`).
pub(super) fn page_crossers(r: &Resolved, chunks: &[Chunk]) -> Map<u32, Vec<(u32, u32)>> {
    let mut out = Map::default();
    // (Only for an image that moves anywhere: not without `/DYNAMICBASE`,
    // though a DLL has base relocations then, as link.exe places them.)
    if !r.config.dynamic_base() {
        return out;
    }
    let (addr64, addr32) = match r.config.target_machine().relocation_types() {
        turbonop_coff::relocation::Types::Arm64 => {
            use turbonop_coff::relocation::arm64;
            (arm64::ADDR64, arm64::ADDR32)
        }
        turbonop_coff::relocation::Types::I386 => {
            (u16::MAX, turbonop_coff::relocation::i386::DIR32)
        }
        _ => {
            use turbonop_coff::relocation::amd64;
            (amd64::ADDR64, amd64::ADDR32)
        }
    };
    let x86 = r.config.target_machine().is_x86();
    // (By stretches of the chunks, on every core.)
    const STRETCH: usize = 1 << 14;
    // (Each chunk's places, by chunk.)
    type Found = Vec<(u32, Vec<(u32, u32)>)>;
    let stretches: Vec<Found> = turbonop_par::map_range(chunks.len().div_ceil(STRETCH), 1, |k| {
        let mut found = Vec::new();
        let end = ((k + 1) * STRETCH).min(chunks.len());
        for (c, chunk) in chunks.iter().enumerate().take(end).skip(k * STRETCH) {
            // (x86's own code holds addresses too: an import's thunk `jmp
            // [slot]` at 2, a delay-load thunk's `mov eax, slot` at 1, a tail
            // merge's `push descriptor` at 4; link.exe moves them on as any
            // piece.)
            let own = match chunk.kind {
                ChunkKind::Thunk(_) if x86 => Some(2),
                ChunkKind::DelayThunk(_) if x86 => Some(1),
                ChunkKind::TailMerge(_) if x86 => Some(crate::n32(X86_TAIL_MERGE_DESCRIPTOR)),
                _ => None,
            };
            if let Some(at) = own {
                found.push((crate::n32(c), vec![(at, 4)]));
                continue;
            }
            let ChunkKind::Input(f, s) = chunk.kind else {
                continue;
            };
            let FileKind::Object { object, .. } = &r.files[f as usize].kind else {
                continue;
            };
            let Some(section) = object.sections.get(s as usize) else {
                continue;
            };
            let align = chunk.align.max(1);
            let mut places = Vec::new();
            for rel in section.relocations(object) {
                let width = match rel.kind.get() {
                    k if k == addr64 => 8,
                    k if k == addr32 => 4,
                    _ => continue,
                };
                let at = rel.virtual_address.get();
                if align < width || at % align > align - width {
                    places.push((at, width));
                }
            }
            if !places.is_empty() {
                found.push((crate::n32(c), places));
            }
        }
        found
    });
    for (c, places) in stretches.into_iter().flatten() {
        out.insert(c, places);
    }
    out
}

/// The first offset from `at`, on `align`, at which none of `places` (in a
/// chunk at `base + offset`) crosses a page: see [`page_crossers`].
pub(super) fn uncrossed(base: u32, mut at: u32, align: u32, places: &[(u32, u32)]) -> u32 {
    let crosses = |at: u32| {
        places
            .iter()
            .any(|&(o, w)| (base.wrapping_add(at).wrapping_add(o) % PAGE) > PAGE - w)
    };
    // (At most a page's worth of tries: past that, the same pages again.)
    for _ in 0..=PAGE / align.max(1) {
        if !crosses(at) {
            return at;
        }
        at = align_up(at.saturating_add(1), align.max(1));
    }
    at
}

/// Whether a section's `group` (its chunks) is there, for the COFF groups'
/// list: something is in it besides what was dropped. Both its room and
/// what is written there go by this.
pub fn group_is_there(chunks: &[Chunk], group: &[u32]) -> bool {
    group
        .iter()
        .any(|&c| chunks[c as usize].kind != ChunkKind::Empty)
}
