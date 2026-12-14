//! Control Flow Guard's targets: their alignment, and the pages they cross.

use super::addresses::align_up;
use super::chunk::{Chunk, ChunkKind};
use crate::address::Rva;
use crate::config::PAGE;
use crate::index::{ChunkId, List};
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
    chunks: &mut List<ChunkId, Chunk>,
) -> Map<ChunkId, u32> {
    let targets = || {
        guard.functions.iter().filter_map(|p| match *p {
            crate::guard::Place::Chunk(c, offset) => Some((c, offset % GUARD_TARGET_ALIGN)),
            crate::guard::Place::Slot(_) => None,
        })
    };
    let can_move = |chunk: &Chunk| matches!(chunk.kind, ChunkKind::Thunk(_) | ChunkKind::Input(..));
    // The chunks with a target off the alignment, few: how far past it all
    // their targets are, if that's the same for each.
    let mut past: Map<ChunkId, Option<u32>> = Map::default();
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
        let chunk = &mut chunks[c];
        if can_move(chunk) {
            chunk.align = chunk.align.max(GUARD_TARGET_ALIGN);
        }
    }
    past.into_iter()
        .filter_map(|(c, past)| {
            let (chunk, past) = (&chunks[c], past?);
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
pub(super) fn page_crossers(
    r: &Resolved,
    chunks: &List<ChunkId, Chunk>,
) -> Map<ChunkId, Vec<(u32, u32)>> {
    let mut out = Map::default();
    // (Only for an image that moves anywhere: not without `/DYNAMICBASE`,
    // though a DLL has base relocations then, as link.exe places them.)
    if !r.config.dynamic_base() {
        return out;
    }
    let machine = r.config.target_machine();
    let types = machine.relocation_types();
    let (addr64, addr32) = (types.addr64(), types.addr32());
    // (By stretches of the chunks, on every core.)
    const STRETCH: usize = 1 << 14;
    // (Each chunk's places, by chunk.)
    type Found = Vec<(ChunkId, Vec<(u32, u32)>)>;
    let stretches: Vec<Found> = turbonop_par::map_range(chunks.len().div_ceil(STRETCH), 1, |k| {
        let mut found = Vec::new();
        let end = ((k + 1) * STRETCH).min(chunks.len());
        for (c, chunk) in chunks.enumerate().take(end).skip(k * STRETCH) {
            // (The linker's own code too, x86's of which holds addresses:
            // link.exe moves it on as any piece.)
            if let Some(code) = chunk.kind.own_code(machine) {
                let width = machine.pointer_size();
                let places: Vec<_> = code.addresses(machine).map(|at| (at, width)).collect();
                if !places.is_empty() {
                    found.push((c, places));
                }
                continue;
            }
            let ChunkKind::Input(f, s) = chunk.kind else {
                continue;
            };
            let FileKind::Object { object, .. } = &r.files[f].kind else {
                continue;
            };
            let Some(section) = object.sections.get(s) else {
                continue;
            };
            let align = chunk.align.max(1);
            let mut places = Vec::new();
            for rel in section.relocations(object) {
                let width = match rel.kind.get() {
                    k if Some(k) == addr64 => 8,
                    k if k == addr32 => 4,
                    _ => continue,
                };
                let at = rel.virtual_address.get();
                if align < width || at % align > align - width {
                    places.push((at, width));
                }
            }
            if !places.is_empty() {
                found.push((c, places));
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
pub(super) fn uncrossed(base: Rva, mut at: u32, align: u32, places: &[(u32, u32)]) -> u32 {
    let crosses = |at: u32| {
        places
            .iter()
            .any(|&(o, w)| (base.wrapping_add(at).wrapping_add(o).raw() % PAGE) > PAGE - w)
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
pub fn group_is_there(chunks: &List<ChunkId, Chunk>, group: &[ChunkId]) -> bool {
    group.iter().any(|&c| chunks[c].kind != ChunkKind::Empty)
}
