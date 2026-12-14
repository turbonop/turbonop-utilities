//! The incremental layout's room for what the next link adds.

use super::addresses::align_up;
use super::chunk::ChunkKind;
use super::{Layout, OutputSection};
use crate::object::scn;

/// The incremental layout's room after each chunk (see [`Layout::slack`]),
/// by chunk: none for one that can't have room (`Room::NONE`), or how much
/// (perhaps 0).
#[derive(Clone, Debug, Default)]
pub struct Room(pub Vec<u32>);

impl Room {
    pub const NONE: u32 = u32::MAX;

    /// Whether chunk `c` can have room.
    pub fn has(&self, c: u32) -> bool {
        self.0.get(c as usize).is_some_and(|&r| r != Room::NONE)
    }

    /// Chunk `c`'s room (0 if it can't have any).
    pub fn of(&self, c: u32) -> u32 {
        self.0
            .get(c as usize)
            .copied()
            .filter(|&r| r != Room::NONE)
            .unwrap_or(0)
    }

    /// Gives chunk `c` room `r`.
    pub fn set(&mut self, c: u32, r: u32) {
        if self.0.len() <= c as usize {
            self.0.resize(c as usize + 1, Room::NONE);
        }
        self.0[c as usize] = r;
    }
}

/// The incremental layout's room after a contribution, by default: as
/// link.exe's measured, about a fifth of its size. (An option to measure:
/// `/TURBONOP:slack=N`.)
pub(super) const DEFAULT_SLACK: u32 = 20;

/// The incremental layout's room at the end of each section of plain code
/// and data, by default, in percent of its size (the user's: up to 10% is
/// fine; image size matters little in a debug build).
pub(super) const DEFAULT_TAIL: u32 = 10;

/// The room at the end of a section named `name` of `size` bytes in the
/// incremental layout (`incremental`; `percent` of its size): plain code
/// and data's, and `.pdata`'s (a patch's new entries); none in a full
/// link's.
pub(super) fn tail_of(incremental: bool, percent: u32, name: &[u8], size: u32) -> u32 {
    if !incremental
        || !matches!(
            name,
            b".text" | b".rdata" | b".data" | b".pdata" | b".reloc"
        )
    {
        return 0;
    }
    let room = (u64::from(size) * u64::from(percent) / 100).max(u64::from(TAIL_ROOM));
    align_up(u32::try_from(room).unwrap_or(u32::MAX / 2), 16)
}

/// The least room at the end of a section of plain code and data in the
/// incremental layout: a small program's sections' tenth is a few hundred
/// bytes, which a function or two grown past its room fills. (A large
/// program's tenth is far more.)
const TAIL_ROOM: u32 = 64 * 1024;

/// The incremental layout's room for more section headers: about a page's
/// worth (see [`Layout::header_room`]).
pub(super) const HEADER_ROOM: u32 = 100;

/// The room after each contribution of plain code and data, `percent` of
/// its size (see [`Layout::slack`]). Not after what the image reads as
/// one table: initializer and TLS-callback lists (a zero ends the
/// callbacks), the TLS template (each variable's offset is in code), the
/// imports, unwind and exception data, guard and debug data, resources.
pub(super) fn incremental_slack(l: &Layout, percent: u32, groups: Option<&[String]>) -> Room {
    let mut out = Room(vec![Room::NONE; l.chunks.len()]);
    for s in &l.sections {
        for (group, chunks) in &s.groups {
            let base = group
                .iter()
                .position(|&b| b == b'$')
                .map_or(&group[..], |i| &group[..i]);
            let plain = match groups {
                Some(g) => g.iter().any(|g| g.as_bytes() == base),
                None => matches!(base, b".text" | b".data" | b".rdata" | b".bss"),
            } && !matches!(&group[..], b".rdata$voltmd" | b".rdata$zzzdbg");
            if !plain {
                continue;
            }
            for &c in chunks {
                let chunk = &l.chunks[c as usize];
                if matches!(chunk.kind, ChunkKind::Input(..) | ChunkKind::Common(_)) {
                    let mut room = u32::try_from(u64::from(chunk.size) * u64::from(percent) / 100)
                        .unwrap_or(u32::MAX);
                    // (Uninitialized data: at least a few variables' room, a
                    // function's local static and its guard (8 bytes) twice.
                    // It costs addresses, not file bytes; but it moves what
                    // follows in the section's last page, so it's small.)
                    if chunk.uninitialized {
                        room = room.max(UNINITIALIZED_ROOM);
                    }
                    // (Even none: a contribution that can have room, so
                    // that a relink can move it to an overflow section.)
                    out.set(c, room);
                }
            }
        }
        // (Each initializer table: room at its end, before its end
        // marker's piece, null slots (which the CRT skips) for the pieces
        // a patch adds; each slot with a base relocation of type 0, which
        // the patch makes the pointer's: see `initializer_rooms`.)
        for (c, room) in initializer_rooms_of(l, s, percent) {
            out.set(c, room);
        }
        // (The TLS template: room at its end, before `_tls_end`'s
        // `.tls$ZZZ`, for the thread-local variables a patch adds. Its
        // variables' offsets are in code: none of them moves.)
        if s.name == b".tls"
            && let Some(end) = s.groups.iter().position(|g| g.0 == b".tls$ZZZ")
            && let Some(&c) = s.groups[..end].iter().rev().find_map(|g| g.1.last())
            && matches!(l.chunks[c as usize].kind, ChunkKind::Input(..))
        {
            let size: u64 = s.groups[..end]
                .iter()
                .flat_map(|g| &g.1)
                .map(|&c| u64::from(l.chunks[c as usize].size))
                .sum();
            let room = u32::try_from(size * u64::from(percent) / 100)
                .unwrap_or(u32::MAX)
                .max(TLS_ROOM);
            out.set(c, room);
        }
    }
    out
}

/// Each initializer table's pieces' names' start, and its end marker's
/// piece (`.CRT$XCZ`: `__xc_z`'s): the tables whose ends a patch adds
/// pieces before.
const INITIALIZER_TABLES: [(&[u8], &[u8]); 6] = [
    (b".CRT$XC", b".CRT$XCZ"),
    (b".CRT$XI", b".CRT$XIZ"),
    (b".CRT$XP", b".CRT$XPZ"),
    (b".CRT$XT", b".CRT$XTZ"),
    (b".rtc$I", b".rtc$IZZ"),
    (b".rtc$T", b".rtc$TZZ"),
];

/// The least room at an initializer table's end in the incremental layout,
/// in bytes: 16 pointers.
const INITIALIZER_ROOM: u32 = 128;

/// The chunks before section `s`'s initializer tables' end markers, each
/// with its room (`percent` of the table's size, at least
/// [`INITIALIZER_ROOM`], in whole pointers).
fn initializer_rooms_of(l: &Layout, s: &OutputSection, percent: u32) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for (table, end) in INITIALIZER_TABLES {
        let Some(at) = s.groups.iter().position(|g| g.0 == end) else {
            continue;
        };
        // (The table: its pieces from its `A` marker's on.)
        let pieces = s.groups[..at]
            .iter()
            .filter(|g| g.0.starts_with(table))
            .flat_map(|g| &g.1);
        let Some(&c) = pieces.clone().last() else {
            continue;
        };
        if !matches!(l.chunks[c as usize].kind, ChunkKind::Input(..)) {
            continue;
        }
        let size: u64 = pieces.map(|&c| u64::from(l.chunks[c as usize].size)).sum();
        let room = u32::try_from(size * u64::from(percent) / 100)
            .unwrap_or(u32::MAX)
            .max(INITIALIZER_ROOM);
        out.push((c, align_up(room, 8)));
    }
    out
}

/// The least room after a contribution of uninitialized data in the
/// incremental layout.
const UNINITIALIZED_ROOM: u32 = 16;

/// The null slots after each DLL's import lookup and address entries in
/// the incremental layout: imports a patch may add to the DLL.
pub(super) const IMPORT_ROOM: usize = 16;

/// The attributes of the import tables while the link puts its sections
/// together. (In a section of their own, its header says read-only.)
pub(super) const IMPORTS: u32 = scn::CNT_INITIALIZED_DATA | scn::MEM_READ | scn::MEM_WRITE;

/// The room after the import names in the incremental layout, in bytes:
/// added imports' hint/name entries.
pub(super) const IMPORT_NAMES_ROOM: u32 = 1024;

/// The least room at the TLS template's end in the incremental layout:
/// a few variables' worth.
const TLS_ROOM: u32 = 64;

impl Layout {
    /// The incremental layout's room at the end of its initializer tables:
    /// each one's address and size (whole pointers; none in a full link's).
    /// A patch puts the pieces it adds there; each pointer's base
    /// relocation is there already, of type 0 (which the loader skips), for
    /// the patch to make the pointer's.
    pub fn initializer_rooms(&self) -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        for s in &self.sections {
            for (table, end) in INITIALIZER_TABLES {
                let Some(at) = s.groups.iter().position(|g| g.0 == end) else {
                    continue;
                };
                // (The piece that ends last: in a pinned relink, a piece a
                // patch put in the room is there, whatever its group.)
                let Some(&c) = s.groups[..at]
                    .iter()
                    .filter(|g| g.0.starts_with(table))
                    .flat_map(|g| &g.1)
                    .max_by_key(|&&c| {
                        let chunk = &self.chunks[c as usize];
                        chunk.rva + chunk.size
                    })
                else {
                    continue;
                };
                let room = self.slack.of(c);
                if room == 0 {
                    continue;
                }
                let chunk = &self.chunks[c as usize];
                let from = align_up(chunk.rva + chunk.size, 8);
                let to = (chunk.rva + chunk.size + room) & !7;
                if to > from {
                    out.push((from, to - from));
                }
            }
        }
        out
    }
}
