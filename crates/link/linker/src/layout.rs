//! What the image holds, and where: which sections stay (COMDATs chosen,
//! associative sections with theirs, `/OPT:REF`'s mark), the imports'
//! tables, the order of sections (input sections grouped by name, their
//! `$` suffixes sorted, `/MERGE`s applied, as `link.exe` orders them), and
//! every section's address.

mod addresses;
mod chunk;
mod debug_directory;
mod delay_load;
mod groups;
mod guard_targets;
mod import_tables;
mod inputs;
mod islands;
mod linker_data;
mod live;
mod output_sections;
mod padding;
mod room;
mod safe_seh;
mod section_names;

use crate::address::Rva;
use crate::config::Config;
use crate::index::{ChunkId, DelayDllId, DllId, FileId, GlobalId, List, SectionId};
use crate::object::scn;
use crate::resolve::{FileKind, Resolved};
pub use addresses::{LARGEST_IMAGE, Pins, Target, align_up};
pub use chunk::{Chunk, ChunkKind};
pub use debug_directory::{debug_data, debug_entries};
use delay_load::add_delay_tables;
pub use delay_load::tail_merge_name;
use groups::{Discarded, Groups};
pub use guard_targets::group_is_there;
use guard_targets::{align_guard_targets, page_crossers};
use import_tables::{ImportOrder, NullDescriptor, add_import_tables, discard_import_tables};
use inputs::{CODE, Fates, Inputs, add_commons, add_stubs};
use islands::{ISLANDS_FROM, range_thunks};
use linker_data::{
    READ_ONLY_DATA, add_debug_data, add_exports, add_guard_tables, add_resources, add_safe_seh,
};
use live::{Live, MarkGraph, mark};
use output_sections::{apply_order, output_sections};
use padding::{export_pads, padded_chunks};
pub use room::Room;
use room::{DEFAULT_SLACK, DEFAULT_TAIL, HEADER_ROOM, incremental_slack};
pub use safe_seh::safe_seh_compatible;
use section_names::aligned_sections;
pub use section_names::output_section;
use turbonop_coff_object::import_object::ImportType;
use turbonop_hash::Map;

/// An output section.
#[derive(Clone, Debug)]
pub struct OutputSection {
    /// Its name (at most 8 bytes are written).
    pub name: Vec<u8>,
    /// Its characteristics.
    pub characteristics: u32,
    /// Its chunks, in order.
    pub chunks: Vec<ChunkId>,
    /// Its address.
    pub rva: Rva,
    /// Its size in memory.
    pub virtual_size: u32,
    /// Its size in the file (initialized data, aligned to the file
    /// alignment).
    pub raw_size: u32,
    /// Its contents' offset in the file.
    pub file_offset: u32,
    /// Its COFF groups (input section names), in order, with their chunks
    /// (none for a group whose sections hold nothing in the image).
    pub groups: Vec<(Vec<u8>, Vec<ChunkId>)>,
}

/// One DLL's imports.
#[derive(Clone, Debug)]
pub struct Dll {
    /// The DLL's name.
    pub name: &'static [u8],
    /// Its imports: the import files, in order.
    pub imports: Vec<FileId>,
}

/// The image's layout.
#[derive(Default)]
pub struct Layout {
    /// Every chunk.
    pub chunks: List<ChunkId, Chunk>,
    /// A pointer's size in the image (8 bytes; x86's 4): the import and
    /// delay-load tables' entries, a module handle.
    pub pointer: u32,
    /// The output sections, in order.
    pub sections: Vec<OutputSection>,
    /// For each file's sections, its chunk, if it is in the image.
    pub section_chunks: List<FileId, List<SectionId, Option<ChunkId>>>,
    /// For each common global, its chunk.
    pub common_chunks: Map<GlobalId, ChunkId>,
    /// For each import file: its DLL and its position there.
    pub import_slots: Map<FileId, (DllId, u32)>,
    /// For each import file with a thunk, the thunk's chunk.
    pub thunk_chunks: Map<FileId, ChunkId>,
    /// The chunks of the delay-loaded imports' and DLLs' code (the
    /// [`ChunkKind::DelayThunk`]s and [`ChunkKind::TailMerge`]s).
    pub delay_code: Map<ChunkKind, ChunkId>,
    /// The incremental layout's stub of each global defined in code (the
    /// stub's number in the [`ChunkKind::Stubs`] chunk).
    pub stubs: Map<GlobalId, u32>,
    /// Each locally imported `__imp_x` global's pointer chunk.
    pub local_imports: Map<GlobalId, ChunkId>,
    /// The DLLs imported from, in the import tables' order (by name).
    pub dlls: List<DllId, Dll>,
    /// The import directory's order: each DLL as its first import was
    /// loaded.
    pub directory_order: Vec<DllId>,
    /// The delay-loaded DLLs, in the order their first imports loaded.
    pub delay_dlls: List<DelayDllId, Dll>,
    /// For each delay-loaded import file: its DLL and its place in the DLL's name and address tables.
    pub delay_slots: Map<FileId, (DelayDllId, u32)>,
    /// Each delay-loaded DLL's imports in its name, address, and unload
    /// tables' order (link.exe's sort of them: [`delay_tables`]).
    pub delay_tables: List<DelayDllId, Vec<FileId>>,
    /// Each delay-loaded DLL's first import loaded, in the image or not:
    /// the DLL's pieces are that import's, as link.exe has it.
    pub delay_first_loaded: List<DelayDllId, FileId>,
    /// Each delay-loaded DLL's bound address table's entry that the map
    /// names `\x7fx_NULL_THUNK_DATA_DLB`. (link.exe makes that table's
    /// null entry right after the DLL's first import as loaded, then drops
    /// the entries of imports found dead: so 1, or 0 when the first import
    /// was dead, as a /GL object's import can be once code is generated.
    /// The table's contents are all zeros, so only the map shows it.)
    pub delay_bound_mark: List<DelayDllId, u32>,
    /// Each delay-loaded import's hint/name entry's offset in
    /// `DelayHintNames`.
    pub delay_name_offsets: Map<FileId, u32>,
    /// `/OPT:ICF`'s folds: each folded section (file, section) and the one
    /// it folded into (for the map's names in them).
    pub folded: crate::icf::Folds,
    /// `/GUARD:CF`'s tables' entries.
    pub guard: crate::guard::Tables,
    /// x86's SafeSEH handlers (each a chunk and an offset in it, in no
    /// order), if the image is a SafeSEH image ([`safe_seh`]).
    pub safe_seh: Option<Vec<(ChunkId, u32)>>,
    /// The file whose load configuration keeps the image from being a
    /// SafeSEH image ([`crate::load_config`]).
    pub safe_seh_refused: Option<FileId>,
    /// The places in each chunk that a base relocation patches and that
    /// could cross a page where the chunk is placed (each an offset and a
    /// width): link.exe never lets one cross a page, but moves the chunk
    /// on by its alignment until none does ([`page_crossers`]).
    pub page_crossers: Map<ChunkId, Vec<(u32, u32)>>,
    /// The sections moved on from where their alignment puts them, for the
    /// guard targets in them to be on [`GUARD_TARGET_ALIGN`](crate::layout::guard_targets::GUARD_TARGET_ALIGN): how far past
    /// it each target is in its section ([`align_guard_targets`]).
    target_offsets: Map<ChunkId, u32>,
    /// The headers' size (file-aligned).
    pub headers_size: u32,
    /// Whether the image is PE32+, not PE32.
    pub is_64: bool,
    /// `/FUNCTIONPADMIN`'s bytes before each piece of code (0 without it).
    pub function_pad: u32,
    /// The incremental layout's room after each contribution (by chunk),
    /// for a relink to grow it in place: see [`incremental_slack`].
    pub slack: Room,
    /// ARM64's room for range-extension thunks after a piece of code (12
    /// bytes each), by chunk: with `/OPT:NOLBR` (32 KB of code or more), after
    /// each piece of code for each place outside it that it branches to
    /// (zeros but for the thunks it needs); else where link.exe puts the
    /// thunks branches out of reach need (see [`range_thunks`]).
    pub islands: Map<ChunkId, u32>,
    /// The range-extension thunks in each room ([`Layout::islands`]): their
    /// targets, each a chunk and an offset in it, in order.
    pub thunks: Map<ChunkId, Vec<(ChunkId, u32)>>,
    /// The room ([`Layout::islands`]'s chunk) with the thunks for a piece of
    /// code's branches out of reach, by its chunk.
    pub thunks_of: Map<ChunkId, ChunkId>,
    /// The incremental layout's room in the headers for more section
    /// headers (a relink's overflow sections, appended without moving
    /// anything): how many.
    pub header_room: u32,
    /// The incremental layout's room at the end of each section of plain
    /// code and data, in percent of its size (see [`tail_of`](crate::layout::room::tail_of)).
    pub tail_room: u32,
    /// A relink's pins (see [`Layout::pin`]), if it is one.
    pub pins: Option<Pins>,
    /// The chunks that padding goes before: code with a function symbol
    /// in it (COMDAT or not; not an assembler's, whose symbols have no
    /// type) and import thunks.
    pub padded: turbonop_hash::Set<ChunkId>,
    /// `/EXPORTPADMIN`: the bytes before each exported function's chunk
    /// (with `/FUNCTIONPADMIN` too, the larger).
    pub export_pads: Map<ChunkId, u32>,
    /// Each group's start (by its first chunk), where it isn't its first
    /// chunk's: padding before that chunk is the group's.
    pub group_starts: Map<ChunkId, Rva>,
    /// The image's size in memory.
    pub image_size: u32,
    /// The file's size.
    pub file_size: u32,
    /// Section alignment.
    pub section_align: u32,
    /// Whether the file is laid out as memory is, its sections aligned to
    /// less than a page and so not mapped one by one.
    mapped_whole: bool,
    /// The sections aligned to more (`/SECTION`'s `ALIGN=`).
    pub aligned_sections: Vec<(Vec<u8>, u32)>,
    /// File alignment.
    pub file_align: u32,
    /// Offsets of the import names chunk's entries: per import file, the
    /// hint/name entry's offset; per DLL, its name's.
    pub name_offsets: Map<FileId, u32>,
    /// Per DLL, the offset of its name in the names chunk.
    pub dll_name_offsets: List<DllId, u32>,
    /// The base relocations' page RVAs and entries, once computed.
    pub base_relocations: Vec<u8>,
    /// The room link.exe keeps for the base relocations while laying out
    /// (`BaseRelocations::room`): at least their size.
    pub base_relocations_room: u32,
    /// The exports, for a DLL that has any.
    pub exports: Option<crate::exports::ExportTable>,
    /// The resources, if there are any.
    pub resources: Option<crate::resources::Rsrc>,
    /// The Rich header: its entries (none, and there is no Rich header),
    /// its checksum, and the PE header's offset after it.
    pub rich: (Vec<(u32, u32)>, u32, u32),
    /// The DOS header and stub's size: where the Rich header starts.
    pub stub_size: u32,
    /// `/DEBUG`: the PDB's name as the CodeView record gives it.
    pub codeview_name: Vec<u8>,
}

/// Each step's time, for `/TIME`.
struct Laps {
    print: bool,
    step: std::time::Instant,
}

impl Laps {
    /// Ends a step, `what`.
    fn lap(&mut self, what: &str) {
        if self.print {
            crate::tell(&format!(
                "turbonop-link:   layout, {what}: {:.3} ms",
                self.step.elapsed().as_secs_f64() * 1e3
            ));
        }
        self.step = std::time::Instant::now();
    }
}

/// What stays in the image, and `/OPT:ICF`'s folds: each folded section's
/// leader (which comes before it); then the mark again, without the folded
/// copies (what only they referred to isn't kept, as link.exe doesn't keep
/// it).
fn live_sections(r: &Resolved, roots: &[GlobalId], laps: &mut Laps) -> (Live, crate::icf::Folds) {
    let graph = MarkGraph::new(r);
    laps.lap("mark's graph");
    let mut live = mark(r, &graph, roots, &crate::icf::Folds::default());
    laps.lap("mark");
    let mut folded = crate::icf::Folds::default();
    if r.config.icf() {
        folded = crate::icf::fold(r, &live.sections);
        laps.lap("ICF");
    }
    if !folded.is_empty() {
        live = mark(r, &graph, roots, &folded);
        laps.lap("mark again");
    }
    (live, folded)
}

/// What `/OPT:REF` discarded of the linker's own: the import tables, if all
/// of them, and an imported function's thunk, if nothing uses it.
fn discard_linker_pieces(
    r: &Resolved,
    live: &Live,
    plan: &crate::merge::Plan,
    order: &ImportOrder,
    discarded: &mut Discarded,
) {
    if order.dlls.is_empty() && r.loads_imports(false) {
        let pointer = r.config.target_machine().pointer_size();
        discard_import_tables(pointer, plan.import_directory.is_some(), discarded);
    }
    let is_unused_thunk = |(f, file): (FileId, &crate::resolve::File)| {
        matches!(&file.kind, FileKind::Import { import, .. } if import.kind == ImportType::Code)
            && !live.thunks[f]
    };
    if r.files.enumerate().any(is_unused_thunk) {
        discarded.add(b".text$mn", CODE, 1);
    }
}

/// Lays the image out: the pieces that stay, in their groups; the groups, in
/// their sections; and the sections' addresses. `pdb_name` is what the
/// CodeView record calls the PDB, if there's one.
pub fn layout(
    r: &Resolved,
    roots: &[GlobalId],
    exports: Option<crate::exports::ExportTable>,
    resources: Option<crate::resources::Rsrc>,
    order: &Map<(FileId, SectionId), u32>,
    plan: &crate::merge::Plan,
    pdb_name: Vec<u8>,
) -> Layout {
    let config: &Config = &r.config;
    let mut laps = Laps {
        print: config.time,
        step: std::time::Instant::now(),
    };
    let (live, folded) = live_sections(r, roots, &mut laps);
    let pointer = config.target_machine().pointer_size();

    // The pieces, in the order link.exe meets them: the inputs', then the
    // linker's own.
    let mut groups = Groups::new(config, plan);
    let fates = Fates::new(r, &live, &folded);
    let mut discarded = fates.discarded(r);
    let mut inputs = Inputs::new(r, &live, &folded, &fates, &mut groups);
    drop(fates);
    laps.lap("chunks: inputs'");
    let stubs = add_stubs(r, &inputs, &mut groups);
    let imports = ImportOrder::new(r, &live, &inputs.dlls);
    let common_chunks = add_commons(r, &live, &mut groups);
    let null_descriptor = NullDescriptor::find(r);
    let names = add_import_tables(r, &live, &imports, null_descriptor, pointer, &mut groups);
    let mut guard = add_guard_tables(r, &inputs, &mut groups);
    let delay_tables = add_delay_tables(r, &live, &inputs.delay_loaded.dlls, &mut groups);
    if let Some(exports) = &exports {
        add_exports(exports, &mut groups);
    }
    if let Some(resources) = &resources {
        add_resources(config, resources, &mut groups);
    }
    let safe_seh = add_safe_seh(r, &inputs, &mut groups);
    let debug = add_debug_data(r, pointer, &pdb_name, &mut groups);
    laps.lap("chunks: the linker's");
    discard_linker_pieces(r, &live, plan, &imports, &mut discarded);
    groups.add_discarded(discarded);
    for (name, characteristics) in std::mem::take(&mut inputs.empty_groups) {
        groups.add_listed(name, characteristics);
    }
    // (An .edata group is always there, empty without exports, as link.exe
    // lists it.)
    groups.add_listed(b".edata", READ_ONLY_DATA);
    laps.lap("chunks");

    if let Some(null) = null_descriptor {
        null.place(&mut groups);
    }
    apply_order(r, order, &mut groups);
    let sections = output_sections(r, plan, &mut guard, debug.coff_groups, &mut groups);
    let mut chunks = groups.chunks;
    let target_offsets = align_guard_targets(&guard, &mut chunks);

    // The Rich header (its size depends on its checksum and on the room the
    // headers have), then the PE header.
    let rich_entries = if config.tool_version_info {
        crate::rich::entries(r, resources.as_ref())
    } else {
        Vec::new()
    };
    let stub = crate::dos_stub::stub(config);
    let key = crate::rich::key(&stub, &rich_entries);
    let header_sections = sections.len() + usize::from(!config.fixed());
    let delay_first_loaded = inputs.delay_loaded.first_loaded();
    let mut l = Layout {
        page_crossers: page_crossers(r, &chunks),
        chunks,
        pointer,
        safe_seh: safe_seh.handlers,
        safe_seh_refused: safe_seh.refused,
        target_offsets,
        sections,
        common_chunks,
        import_slots: imports.slots,
        stubs,
        local_imports: debug.local_imports,
        dlls: imports.dlls,
        directory_order: imports.directory,
        delay_bound_mark: delay_first_loaded.map(|&f| u32::from(live.imports[f])),
        delay_first_loaded,
        delay_slots: delay_tables.slots,
        delay_tables: delay_tables.imports,
        delay_name_offsets: delay_tables.name_offsets,
        folded,
        guard,
        is_64: config.target_machine().is_64(),
        function_pad: crate::hot_patch::padding(config),
        section_align: config.section_alignment(),
        mapped_whole: config.is_mapped_whole(),
        aligned_sections: aligned_sections(config, config.section_alignment()),
        file_align: config.file_alignment(),
        name_offsets: names.imports,
        dll_name_offsets: names.dlls,
        exports,
        resources,
        rich: (rich_entries, key, 0),
        stub_size: crate::n32(stub.len()),
        codeview_name: pdb_name,
        ..Layout::default()
    };
    laps.lap("sections");
    if l.function_pad > 0 {
        l.padded = padded_chunks(r, &l.chunks);
    }
    if let Some(n) = config.export_pad_min {
        l.export_pads = export_pads(r, &inputs, n);
    }
    l.section_chunks = inputs.section_chunks;
    l.thunk_chunks = inputs.thunk_chunks;
    l.delay_code = inputs.delay_loaded.code;
    l.delay_dlls = inputs.delay_loaded.dlls;
    laps.lap("function padding");
    if config.incremental_layout() {
        l.slack = incremental_slack(
            &l,
            config.turbonop.slack.unwrap_or(DEFAULT_SLACK),
            config.turbonop.slack_in.as_deref(),
        );
        l.header_room = HEADER_ROOM;
        l.tail_room = config.turbonop.tail.unwrap_or(DEFAULT_TAIL);
    }
    laps.lap("slack");
    l.size_headers(header_sections);
    l.assign_addresses();
    if !l.is_too_large() && config.target_machine().is_arm64() {
        l.make_room_for_thunks(r);
        // Thunks for the branches out of reach.
        range_thunks(r, &mut l);
    }
    laps.lap("addresses");
    l
}

impl Layout {
    /// ARM64 with `/OPT:NOLBR` (`/DEBUG`'s default): once the code is 32 KB
    /// or more (the reach of a test-and-branch), link.exe leaves room after
    /// each piece of code for a thunk (12 bytes) to each place outside it
    /// that it branches to, and lays the image out again.
    fn make_room_for_thunks(&mut self, r: &Resolved) {
        if r.config.long_branches_optimized() {
            return;
        }
        let code: u32 = self
            .sections
            .iter()
            .filter(|s| s.characteristics & scn::CNT_CODE != 0)
            .fold(0, |sum: u32, s| sum.saturating_add(s.virtual_size));
        if code >= ISLANDS_FROM {
            self.islands = crate::write::Image::new(r, self).branch_islands();
            if !self.islands.is_empty() {
                self.assign_addresses();
            }
        }
    }

    /// The function table (`.pdata`): its section (by index), its RVA and
    /// its size. Its own section, or where `/MERGE` put its group.
    pub fn function_table(&self) -> Option<(usize, Rva, u32)> {
        if let Some(i) = self.sections.iter().position(|s| s.name == b".pdata") {
            let s = &self.sections[i];
            return Some((i, s.rva, s.virtual_size));
        }
        self.sections.iter().enumerate().find_map(|(i, s)| {
            let (_, chunks) = s.groups.iter().find(|(g, _)| g == b".pdata")?;
            let mut chunks = chunks.iter().map(|&c| &self.chunks[c]);
            let first = chunks.next()?;
            let end = chunks
                .map(|c| c.rva + c.size)
                .max()
                .unwrap_or_default()
                .max(first.rva + first.size);
            Some((i, first.rva, end - first.rva))
        })
    }
}

/// The name link.exe sorts a module's pieces by: its file name, without
/// directory or extension (as `_wsplitpath` splits it), of the archive
/// member for a library's (`x.lib(KERNEL32.dll)`: `KERNEL32`), of the
/// file otherwise; in UTF-16, as link.exe compares it.
fn module_file_name(file: &crate::resolve::File) -> Vec<u16> {
    let name = file.name.as_str();
    let path = match file.library {
        Some(_) => crate::diagnostic::member_name(name).unwrap_or(name),
        None => name,
    };
    let base = path.rsplit(['\\', '/', ':']).next().unwrap_or(path);
    let stem = base.rfind('.').map_or(base, |p| &base[..p]);
    stem.encode_utf16().collect()
}

/// Whether a section named `name` refers to each function through its stub
/// in the incremental layout, as code and data do (a driver's discardable
/// data too): a patch that moves a function rewrites its stub alone. Unwind
/// data and DWARF are about the function itself, in its own object.
pub fn refers_through_stubs(name: &[u8]) -> bool {
    ![&b".pdata"[..], b".xdata", b".debug"]
        .iter()
        .any(|own| name.starts_with(own))
}
