//! The data the linker itself puts in the image: `/GUARD`'s tables, the
//! export directory, the resources, the SafeSEH table, the debug directory
//! and its data.

use super::chunk::{Chunk, ChunkKind};
use super::debug_directory::{debug_data, debug_entries};
use super::groups::Groups;
use super::inputs::Inputs;
use super::safe_seh::safe_seh;
use crate::config::{Config, Subsystem};
use crate::image_headers::DEBUG_ENTRY;
use crate::index::{ChunkId, FileId, GlobalId};
use crate::object::scn;
use crate::resolve::{Def, Resolved};
use turbonop_hash::Map;

/// The characteristics of read-only data.
pub(super) const READ_ONLY_DATA: u32 = scn::CNT_INITIALIZED_DATA | scn::MEM_READ;

/// Adds `/GUARD`'s tables, in link.exe's groups (merged into .rdata).
pub(super) fn add_guard_tables(
    r: &Resolved,
    inputs: &Inputs,
    groups: &mut Groups<'_>,
) -> crate::guard::Tables {
    if !r.config.guard_tables() {
        return crate::guard::Tables::default();
    }
    let guard = crate::guard::tables(
        r,
        &|f, s| inputs.chunk_of(f, s),
        &|f| inputs.thunk_chunks.get(&f).copied(),
        &inputs.delay_loaded.thunks(),
    );
    let entry = crate::guard::entry_size(&guard);
    for (i, name) in (0u8..).zip(crate::guard::GROUPS) {
        let n = guard.count(i);
        if n > 0 {
            let table = Chunk::new(ChunkKind::GuardTable(i), 4, entry * n);
            groups.add(name, READ_ONLY_DATA, table);
        }
    }
    guard
}

/// Adds the export directory, in `.edata` (merged into `.rdata`).
pub(super) fn add_exports(exports: &crate::exports::ExportTable, groups: &mut Groups<'_>) {
    /// What link.exe aligns the export directory to.
    const ALIGN: u32 = 16;
    let directory = Chunk::new(ChunkKind::Exports, ALIGN, exports.directory.size);
    groups.add(b".edata", READ_ONLY_DATA, directory);
}

/// Adds the resources: their directory (`.rsrc$01`, as link.exe's groups),
/// then their data (`.rsrc$02`).
pub(super) fn add_resources(
    config: &Config,
    resources: &crate::resources::Rsrc,
    groups: &mut Groups<'_>,
) {
    // (A native image's, discardable: link.exe's.)
    let discardable = if config.subsystem == Some(Subsystem::Native) {
        scn::MEM_DISCARDABLE
    } else {
        0
    };
    let size = resources.directory_size;
    let directory = Chunk::new(ChunkKind::Resources, 8, size);
    groups.add(b".rsrc$01", READ_ONLY_DATA | discardable, directory);
    let data = Chunk::new(ChunkKind::ResourceData, 8, resources.size - size);
    groups.add(b".rsrc$02", READ_ONLY_DATA | discardable, data);
}

/// x86's SafeSEH table.
pub(super) struct SafeSeh {
    /// The handlers (each a chunk and an offset in it, in no order), if the
    /// image is a SafeSEH image.
    pub handlers: Option<Vec<(ChunkId, u32)>>,
    /// The file whose load configuration keeps it from being one.
    pub refused: Option<FileId>,
}

/// Adds x86's SafeSEH table: the handlers the objects' `.sxdata` sections
/// name, each once (`.rdata$sxdata`, before `.rdata$voltmd`). (Windows finds
/// it by the load configuration: without its place there, no SafeSEH image.)
pub(super) fn add_safe_seh(r: &Resolved, inputs: &Inputs, groups: &mut Groups<'_>) -> SafeSeh {
    let handlers = safe_seh(r, &|f, s| inputs.chunk_of(f, s));
    let count = handlers.as_ref().map_or(0, Vec::len);
    if count == 0 {
        return SafeSeh {
            handlers,
            refused: None,
        };
    }
    if let Some(file) = crate::load_config::without_handlers(r) {
        return SafeSeh {
            handlers: None,
            refused: Some(file),
        };
    }
    let table = Chunk::new(ChunkKind::SafeSehTable, 4, 4 * crate::n32(count));
    groups.add(b".rdata$sxdata", READ_ONLY_DATA, table);
    SafeSeh {
        handlers,
        refused: None,
    }
}

/// What [`add_debug_data`] added.
pub(super) struct DebugData {
    /// Each locally imported `__imp_x` global's pointer chunk.
    pub local_imports: Map<GlobalId, ChunkId>,
    /// The COFF groups' chunk, to be sized once the groups are known.
    pub coff_groups: Option<ChunkId>,
}

/// Adds what link.exe adds to .rdata: the volatile metadata (for the load
/// configuration), the debug directory (at the end of the .rdata group),
/// the locally imported symbols' pointers after it, and the directory's data
/// (the COFF groups, /Brepro's hash, the PDB's name) in .rdata$zzzdbg.
pub(super) fn add_debug_data(
    r: &Resolved,
    pointer: u32,
    pdb_name: &[u8],
    groups: &mut Groups<'_>,
) -> DebugData {
    let config = &r.config;
    // (Load configuration or not: link.exe writes it for an object with no
    // CRT and /NODEFAULTLIB too. Without it, the load configuration's
    // pointer is 0.)
    if config.emits_volatile_metadata() {
        let metadata = Chunk::new(ChunkKind::VolatileMetadata, 4, 24);
        groups.add(b".rdata$voltmd", READ_ONLY_DATA, metadata);
    }
    let entries = debug_entries(config);
    if !entries.is_empty() {
        let size = DEBUG_ENTRY * crate::n32(entries.len());
        let directory = Chunk::new(ChunkKind::DebugDirectory, 4, size);
        groups.add(b".rdata", READ_ONLY_DATA, directory);
    }
    let mut local_imports = Map::default();
    for (g, global) in r.globals.enumerate() {
        if let Def::LocalImport(_) = global.def {
            let chunk = Chunk::new(ChunkKind::LocalImport(g), pointer, pointer);
            local_imports.insert(g, groups.add(b".rdata", READ_ONLY_DATA, chunk));
        }
    }
    let mut coff_groups = None;
    for ty in entries {
        let kind = debug_data(ty);
        let size = match kind {
            // ("RSDS", the PDB's GUID and age, and its name.)
            ChunkKind::CodeView => 24 + crate::n32(pdb_name.len() + 1),
            ChunkKind::VcFeature => 20,
            ChunkKind::Repro => 36,
            // (The COFF groups' sized once the groups are known.)
            _ => 4,
        };
        let c = groups.add(b".rdata$zzzdbg", READ_ONLY_DATA, Chunk::new(kind, 4, size));
        if kind == ChunkKind::CoffGroups {
            coff_groups = Some(c);
        }
    }
    DebugData {
        local_imports,
        coff_groups,
    }
}
