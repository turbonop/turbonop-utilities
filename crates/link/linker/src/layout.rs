//! What the image holds, and where: which sections stay (COMDATs chosen,
//! associative sections with theirs, `/OPT:REF`'s mark), the imports'
//! tables, the order of sections (input sections grouped by name, their
//! `$` suffixes sorted, `/MERGE`s applied, as `link.exe` orders them), and
//! every section's address.

mod addresses;
mod chunk;
mod debug_directory;
mod delay_load;
mod guard_targets;
mod islands;
mod live;
mod room;
mod safe_seh;
mod section_names;

use crate::config::Config;
use crate::image_headers::{DEBUG_ENTRY, DELAY_LOAD_DESCRIPTOR, IMPORT_DESCRIPTOR};
use crate::object::{Selection, SymbolKind, scn};
use crate::resolve::{Def, FileKind, Resolved};
pub use addresses::{LARGEST_IMAGE, Pins, Target, align_up};
pub use chunk::{Chunk, ChunkKind};
pub use debug_directory::{debug_data, debug_entries};
use delay_load::delay_tables;
pub use delay_load::{
    ARM64_TAIL_MERGE, ARM64_TAIL_MERGE_DESCRIPTOR, ARM64_TAIL_MERGE_UNWIND, TAIL_MERGE,
    TAIL_MERGE_DESCRIPTOR, TAIL_MERGE_FUNCTION, TAIL_MERGE_HELPER, TAIL_MERGE_UNWIND,
    X86_TAIL_MERGE, X86_TAIL_MERGE_DESCRIPTOR, X86_TAIL_MERGE_HELPER, tail_merge_name,
};
pub use guard_targets::group_is_there;
use guard_targets::{align_guard_targets, page_crossers};
use islands::{ISLANDS_FROM, range_thunks};
use live::{MarkGraph, keep_executed, kept_section, mark, pdata_function};
pub use room::Room;
use room::{
    DEFAULT_SLACK, DEFAULT_TAIL, HEADER_ROOM, IMPORT_NAMES_ROOM, IMPORT_ROOM, IMPORTS,
    incremental_slack,
};
use safe_seh::safe_seh;
pub use safe_seh::safe_seh_compatible;
pub use section_names::output_section;
use section_names::{aligned_sections, discardable_section, dropped, kept_in_memory, output_name};
use turbonop_coff_object::import_object::ImportType;
use turbonop_hash::Map;

/// Adds a chunk to an output section's piece (its name and
/// characteristics), to the chunks: its index.
type AddChunk<'a> = dyn FnMut(&'static [u8], u32, Chunk, &mut Vec<Chunk>) -> u32 + 'a;

/// An output section.
#[derive(Clone, Debug)]
pub struct OutputSection {
    /// Its name (at most 8 bytes are written).
    pub name: Vec<u8>,
    /// Its characteristics.
    pub characteristics: u32,
    /// Its chunks' indices, in order.
    pub chunks: Vec<u32>,
    /// Its address.
    pub rva: u32,
    /// Its size in memory.
    pub virtual_size: u32,
    /// Its size in the file (initialized data, aligned to the file
    /// alignment).
    pub raw_size: u32,
    /// Its contents' offset in the file.
    pub file_offset: u32,
    /// Its COFF groups (input section names), in order, with their chunks
    /// (none for a group whose sections hold nothing in the image).
    pub groups: Vec<(Vec<u8>, Vec<u32>)>,
}

/// One DLL's imports.
#[derive(Clone, Debug)]
pub struct Dll {
    /// The DLL's name.
    pub name: &'static [u8],
    /// Its imports: the import files, in order.
    pub imports: Vec<u32>,
}

/// The image's layout.
pub struct Layout {
    /// Every chunk.
    pub chunks: Vec<Chunk>,
    /// A pointer's size in the image (8 bytes; x86's 4): the import and
    /// delay-load tables' entries, a module handle.
    pub pointer: u32,
    /// The output sections, in order.
    pub sections: Vec<OutputSection>,
    /// For each file's sections, its chunk (`u32::MAX`: not in the image).
    pub section_chunks: Vec<Vec<u32>>,
    /// For each common global, its chunk.
    pub common_chunks: Map<u32, u32>,
    /// For each import file: its DLL's index and its position there.
    pub import_slots: Map<u32, (u32, u32)>,
    /// For each import file with a thunk, the thunk's chunk.
    pub thunk_chunks: Map<u32, u32>,
    /// The chunks of the delay-loaded imports' and DLLs' code (the
    /// [`ChunkKind::DelayThunk`]s and [`ChunkKind::TailMerge`]s).
    pub delay_code: Map<ChunkKind, u32>,
    /// The incremental layout's stub of each global defined in code (the
    /// stub's number in the [`ChunkKind::Stubs`] chunk).
    pub stubs: Map<u32, u32>,
    /// Each locally imported `__imp_x` global's pointer chunk.
    pub local_imports: Map<u32, u32>,
    /// The DLLs imported from, in the import tables' order (by name).
    pub dlls: Vec<Dll>,
    /// The import directory's order: each DLL (its index in `dlls`) as
    /// its first import was loaded.
    pub directory_order: Vec<u32>,
    /// The delay-loaded DLLs, in the order their first imports loaded.
    pub delay_dlls: Vec<Dll>,
    /// For each delay-loaded import file: its DLL's index (in `delay_dlls`)
    /// and its place in the DLL's name and address tables.
    pub delay_slots: Map<u32, (u32, u32)>,
    /// Each delay-loaded DLL's imports in its name, address, and unload
    /// tables' order (link.exe's sort of them: [`delay_tables`]).
    pub delay_tables: Vec<Vec<u32>>,
    /// Each delay-loaded DLL's first import loaded, in the image or not:
    /// the DLL's pieces are that import's, as link.exe has it.
    pub delay_first_loaded: Vec<u32>,
    /// Each delay-loaded DLL's bound address table's entry that the map
    /// names `\x7fx_NULL_THUNK_DATA_DLB`. (link.exe makes that table's
    /// null entry right after the DLL's first import as loaded, then drops
    /// the entries of imports found dead: so 1, or 0 when the first import
    /// was dead, as a /GL object's import can be once code is generated.
    /// The table's contents are all zeros, so only the map shows it.)
    pub delay_bound_mark: Vec<u32>,
    /// Each delay-loaded import's hint/name entry's offset in
    /// `DelayHintNames`.
    pub delay_name_offsets: Map<u32, u32>,
    /// `/OPT:ICF`'s folds: each folded section (file, section) and the one
    /// it folded into (for the map's names in them).
    pub folded: crate::icf::Folds,
    /// `/GUARD:CF`'s tables' entries.
    pub guard: crate::guard::Tables,
    /// x86's SafeSEH handlers (each a chunk and an offset in it, in no
    /// order), if the image is a SafeSEH image ([`safe_seh`]).
    pub safe_seh: Option<Vec<(u32, u32)>>,
    /// The file whose load configuration keeps the image from being a
    /// SafeSEH image ([`crate::load_config`]).
    pub safe_seh_refused: Option<u32>,
    /// The places in each chunk that a base relocation patches and that
    /// could cross a page where the chunk is placed (each an offset and a
    /// width): link.exe never lets one cross a page, but moves the chunk
    /// on by its alignment until none does ([`page_crossers`]).
    pub page_crossers: Map<u32, Vec<(u32, u32)>>,
    /// The sections moved on from where their alignment puts them, for the
    /// guard targets in them to be on [`GUARD_TARGET_ALIGN`](crate::layout::guard_targets::GUARD_TARGET_ALIGN): how far past
    /// it each target is in its section ([`align_guard_targets`]).
    target_offsets: Map<u32, u32>,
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
    pub islands: Map<u32, u32>,
    /// The range-extension thunks in each room ([`Layout::islands`]): their
    /// targets, each a chunk and an offset in it, in order.
    pub thunks: Map<u32, Vec<(u32, u32)>>,
    /// The room ([`Layout::islands`]'s chunk) with the thunks for a piece of
    /// code's branches out of reach, by its chunk.
    pub thunks_of: Map<u32, u32>,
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
    pub padded: turbonop_hash::Set<u32>,
    /// `/EXPORTPADMIN`: the bytes before each exported function's chunk
    /// (with `/FUNCTIONPADMIN` too, the larger).
    pub export_pads: Map<u32, u32>,
    /// Each group's start (by its first chunk), where it isn't its first
    /// chunk's: padding before that chunk is the group's.
    pub group_starts: Map<u32, u32>,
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
    pub name_offsets: Map<u32, u32>,
    /// Per DLL, the offset of its name in the names chunk.
    pub dll_name_offsets: Vec<u32>,
    /// The base relocations' page RVAs and entries, once computed.
    pub base_relocations: Vec<u8>,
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

/// The characteristics of `.bss`, which commons go in.
const COMMON_DATA: u32 = scn::CNT_UNINITIALIZED_DATA | scn::MEM_READ | scn::MEM_WRITE;

/// What a common of `size` bytes is aligned to: its size, up to 32 bytes.
fn common_alignment(size: u32) -> u32 {
    size.min(32).next_power_of_two()
}

/// A partial section's key (output name, input name, characteristics)
/// and its chunks.
type Partial = ((Vec<u8>, Vec<u8>, u32), Vec<u32>);

/// Where the output sections are, by name: those of one name each with its
/// own groups' attributes, or none if it has merged groups only.
#[derive(Default)]
struct SectionPlaces(Map<Vec<u8>, Vec<(Option<u32>, usize)>>);

impl SectionPlaces {
    /// `name`'s section of the attributes `own` is at `at`.
    fn add(&mut self, name: &[u8], own: Option<u32>, at: usize) {
        self.0.entry(name.to_vec()).or_default().push((own, at));
    }

    /// Where `name`'s section of the attributes `own` is, or its first.
    fn find(&self, name: &[u8], own: Option<u32>) -> Option<usize> {
        let same = |of: &&(Option<u32>, usize)| own.is_none() || of.0 == own;
        Some(self.0.get(name)?.iter().find(same)?.1)
    }
}

/// Which of a file's sections the layout takes at a visit.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    /// All of them.
    All,
    /// Code (and what isn't a chunk).
    Code,
    /// What isn't code.
    Rest,
}

/// What becomes of an object's section in the layout.
enum Fate {
    /// A chunk: the section, its alignment, its name's hash; its name,
    /// characteristics and size (read here, on every core, rather than
    /// from each object's section headers as the chunks are made, in
    /// order).
    Chunk {
        s: u32,
        align: u32,
        hash: u32,
        name: &'static [u8],
        characteristics: u32,
        size: u32,
    },
    /// Discarded or folded: its group stays (name, characteristics,
    /// alignment).
    Discarded(&'static [u8], u32, u32),
    /// A /GUARD table not kept: its group is listed, empty.
    EmptyGroup(&'static [u8], u32),
}

/// Lays the image out.
pub fn layout(
    r: &Resolved,
    roots: &[u32],
    exports: Option<crate::exports::ExportTable>,
    resources: Option<crate::resources::Rsrc>,
    order: &Map<(u32, u32), u32>,
    plan: &crate::merge::Plan,
) -> Layout {
    let config: &Config = &r.config;
    // (/TIME's breakdown of the layout.)
    let mut lap = std::time::Instant::now();
    let mut note = |what: &str| {
        if r.config.time {
            eprintln!(
                "turbonop-link:   layout, {what}: {:.3} ms",
                lap.elapsed().as_secs_f64() * 1e3
            );
        }
        lap = std::time::Instant::now();
    };
    let graph = MarkGraph::new(r);
    note("mark's graph");
    let mut live = mark(r, &graph, roots, &crate::icf::Folds::default());
    note("mark");
    // /OPT:ICF: each folded section's leader (which comes before it); then
    // the mark again, without the folded copies (what only they referred
    // to isn't kept, as link.exe doesn't keep it).
    let folded = if config.icf() {
        let f = crate::icf::fold(r, &live.sections);
        note("ICF");
        f
    } else {
        crate::icf::Folds::default()
    };
    if !folded.is_empty() {
        live = mark(r, &graph, roots, &folded);
        note("mark again");
    }
    let merges = plan.merges.clone();
    // A pointer's size: the import and delay-load tables' entries.
    let pointer: u32 = if config.target_machine().is_64() {
        8
    } else {
        4
    };
    // An import's thunk: x64's `jmp [rip+x]` (6 bytes, packed), ARM64's
    // `adrp x16; ldr x16, [x16]; br x16` (12 bytes, 4-aligned).
    let arm64 = config.target_machine().is_arm64();
    let (thunk_size, thunk_align) = if arm64 { (12, 4) } else { (6, 1) };

    note("chunks: folds' leaders");
    let mut chunks: Vec<Chunk> = Vec::new();
    // Partial sections: (output name, input name, characteristics) and
    // their chunks in input order.
    let mut partials: Vec<Partial> = Vec::new();
    // Each (input name, characteristics)'s partial section: the names are
    // the inputs' own bytes, so finding one copies nothing; the output
    // name is worked out once per distinct one.
    let mut partial_index: Map<(&'static [u8], u32), usize> = Map::default();
    // Each name's first characteristics (`$` suffix aside): a `/MERGE`
    // moves only the first section of its name, as link.exe does it; the
    // name's groups of other characteristics stay a section of their own.
    let mut first_chars: Map<Vec<u8>, u32> = Map::default();
    let user_merges: Vec<&[u8]> = config.merges.iter().map(|m| m.from.as_bytes()).collect();
    let guard_tables = config.guard_tables();
    // (The input sections' names' hashes, found in parallel with their
    // fates: `hint` gives the next call's, and `hashed` finds its partial
    // section by it, without hashing the name again.)
    let hint: std::cell::Cell<Option<u32>> = std::cell::Cell::new(None);
    let mut hashed: turbonop_hash::Names<'static, Vec<(u32, usize)>> =
        turbonop_hash::Names::default();
    let x86 = config.target_machine().is_x86();
    let mut add = |name: &'static [u8], chars: u32, chunk: Chunk, chunks: &mut Vec<Chunk>| -> u32 {
        let chars = crate::merge::output_characteristics(name, chars, x86);
        let c = u32::try_from(chunks.len()).expect("fewer than 4 billion chunks");
        chunks.push(chunk);
        let hash = hint.take();
        if let Some(h) = hash
            && let Some(&(_, p)) = hashed
                .get_hashed(h, name)
                .and_then(|v| v.iter().find(|e| e.0 == chars))
        {
            partials[p].1.push(c);
            return c;
        }
        let p = *partial_index.entry((name, chars)).or_insert_with(|| {
            // (A delay-load address table, written to as its DLL loads,
            // goes to .data as link.exe puts it, the rest of .didat to
            // .rdata.)
            let out = if name.starts_with(b".didat") && chars & scn::MEM_WRITE != 0 {
                // (With /GUARD's tables, in a section of its own, which the
                // loader can protect once the DLLs load.)
                if guard_tables {
                    b".didat".to_vec()
                } else {
                    output_name(b".data", &merges)
                }
            } else if name.starts_with(b".idata$") && chars & scn::MEM_WRITE == 0 {
                // (An object's, read-only: not the imports' section, which
                // link.exe makes writable, so not placed as that is.)
                b".idata".to_vec()
            } else if let Some(directory) = &plan.import_directory
                && name.starts_with(b".idata$")
                && name != b".idata$5"
            {
                output_name(directory, &merges)
            } else {
                let base = name
                    .iter()
                    .position(|&b| b == b'$')
                    .map_or(name, |i| &name[..i]);
                let first = *first_chars.entry(base.to_vec()).or_insert(chars);
                if first != chars && user_merges.contains(&base) {
                    base.to_vec()
                } else {
                    output_name(name, &merges)
                }
            };
            let key = (out, name.to_vec(), chars);
            partials.push((key, Vec::new()));
            partials.len() - 1
        });
        if let Some(h) = hash {
            hashed
                .get_mut_or_insert_with(h, name, Vec::new)
                .push((chars, p));
        }
        partials[p].1.push(c);
        c
    };

    let mut section_chunks: Vec<Vec<u32>> = Vec::with_capacity(r.files.len());
    let mut empty_groups: Vec<(&'static [u8], u32)> = Vec::new();
    let mut dll_index: Map<&'static [u8], u32> = Map::default();
    let mut dlls: Vec<Dll> = Vec::new();
    let mut import_slots = Map::default();
    let mut thunk_chunks = Map::default();
    let mut delay_code = Map::default();
    let mut delay_index: Map<&'static [u8], u32> = Map::default();
    let mut delay_dlls: Vec<Dll> = Vec::new();
    let mut delay_slots: Map<u32, (u32, u32)> = Map::default();
    // Whether each delay-loaded DLL's first import (as loaded, live or not)
    // is live: see `Layout::delay_bound_mark`.
    let mut delay_first_loaded: Map<&'static [u8], u32> = Map::default();
    // What becomes of each object's sections, worked out file by file in
    // parallel; then, in order, the chunks are made.
    let fates: Vec<Vec<Fate>> = turbonop_par::map_range(r.files.len(), 64, |f| {
        let file = &r.files[f];
        let FileKind::Object { object, .. } = &file.kind else {
            return Vec::new();
        };
        // An import library's own pieces: the tables are built without
        // them.
        if file.idata.is_some() {
            return Vec::new();
        }
        // (Room for each section's: most have one; not grown from none.)
        let mut fates = Vec::with_capacity(object.sections.len());
        for (s, sec) in object.sections.iter().enumerate() {
            let key = (crate::n32(f), crate::n32(s));
            if folded.contains(key.0, key.1) {
                // Folded: its symbols are its leader's (once every file's
                // chunks are known: the leader may come later). Its group
                // stays, as a discarded section's does (all of .text$yd
                // folded into .text$di: an empty .text$yd still on 16
                // bytes).
                fates.push(Fate::Discarded(
                    sec.name(object),
                    sec.characteristics,
                    sec.alignment(),
                ));
                continue;
            }
            if !live.sections[f][s] {
                // /GUARD's tables: no contents, but their group is listed
                // (as link.exe lists it). A COMDAT's other copies count as
                // any discarded section does (an x86 or x64 group starts on
                // 64 bytes when a discarded copy of one of its COMDATs
                // wants 64, the copy kept 1).
                if (kept_section(r, f, s) || sec.comdat.is_some()) && sec.is_image(object) {
                    if dropped(config, sec.name(object)) {
                        fates.push(Fate::EmptyGroup(sec.name(object), sec.characteristics));
                    } else {
                        fates.push(Fate::Discarded(
                            sec.name(object),
                            sec.characteristics,
                            sec.alignment(),
                        ));
                    }
                }
                continue;
            }
            if let Some(Selection::Associative(parent)) = sec.comdat
                && folded.contains(key.0, parent)
                && folded.leader_align(key.0, key.1).is_none()
            {
                // A folded section's unwind data goes with it (unless other
                // copies' unwind data was folded into it).
                continue;
            }
            if !folded.is_empty()
                && sec.name(object) == b".pdata"
                && pdata_function(r, f, s).is_some_and(|t| folded.contains(t.0, t.1))
            {
                // The .pdata of a function folded into another (a C++
                // funclet, .text$x, whose parent isn't folded): link.exe
                // keeps one entry per function.
                continue;
            }
            let align = sec
                .alignment()
                .max(folded.leader_align(key.0, key.1).unwrap_or(1));
            fates.push(Fate::Chunk {
                s: crate::n32(s),
                align,
                hash: turbonop_hash::name_hash(sec.name(object)),
                name: sec.name(object),
                characteristics: sec.characteristics,
                size: sec.size,
            });
        }
        fates
    });
    // The sections /OPT:REF discarded: each name and characteristics'
    // largest alignment (every discarded section's fate is taken once,
    // below: found here on every core, by stretches of the files).
    const FILES: usize = 256;
    let reduced: Vec<Map<(&'static [u8], u32), u32>> =
        turbonop_par::map_range(fates.len().div_ceil(FILES), 1, |k| {
            let mut m: Map<(&'static [u8], u32), u32> = Map::default();
            let end = ((k + 1) * FILES).min(fates.len());
            for fate in fates[k * FILES..end].iter().flatten() {
                if let Fate::Discarded(name, chars, align) = *fate {
                    let a = m.entry((name, chars)).or_insert(1);
                    *a = (*a).max(align);
                }
            }
            m
        });
    let mut discarded: Map<(&'static [u8], u32), u32> = Map::default();
    for m in reduced {
        for (key, align) in m {
            let a = discarded.entry(key).or_insert(1);
            *a = (*a).max(align);
        }
    }
    // (A common /OPT:REF discarded is one too: .bss still starts at its
    // alignment.)
    for &g in &r.commons {
        if let Def::Common { size, .. } = r.globals[g as usize].def {
            let a = discarded.entry((b".bss", COMMON_DATA)).or_insert(1);
            *a = (*a).max(common_alignment(size));
        }
    }
    // The files in order, but the code generated for /GL objects in two
    // parts, as link.exe lays it out: its functions in COMDATs (compiled
    // with /Gy, as /O1 and /O2 do) first, the rest where it joined the link
    // (after the files loaded before code generation, before those loaded
    // after).
    let generated = r
        .files
        .iter()
        .position(|f| f.name == crate::resolve::LTCG_FILE);
    let join = (r.ltcg_join as usize).min(r.files.len());
    let mut visits: Vec<(usize, Part)> = Vec::with_capacity(r.files.len() + 1);
    for f in 0..r.files.len() {
        if generated.is_some_and(|g| g != f) && f == join {
            visits.push((generated.unwrap_or(0), Part::Rest));
        }
        visits.push((
            f,
            if generated == Some(f) {
                Part::Code
            } else {
                Part::All
            },
        ));
    }
    if generated.is_some() && join >= r.files.len() {
        visits.push((generated.unwrap_or(0), Part::Rest));
    }
    for (f, part) in visits {
        let file = &r.files[f];
        match &file.kind {
            FileKind::Object { object, .. } => {
                let mut mine = if part == Part::Rest {
                    std::mem::take(&mut section_chunks[f])
                } else {
                    vec![u32::MAX; object.sections.len()]
                };
                // (A COMDAT of code or its unwind data, and what goes with
                // code.)
                let code_section = |s: usize| {
                    object.sections.get(s).is_some_and(|sec| {
                        sec.comdat.is_some()
                            && (sec.characteristics & scn::CNT_CODE != 0
                                || sec.name(object) == b".xdata"
                                || sec.name(object) == b".pdata")
                    })
                };
                let code = |s: u32| {
                    code_section(s as usize)
                        || matches!(
                            object.sections[s as usize].comdat,
                            Some(Selection::Associative(parent)) if code_section(parent as usize)
                        )
                };
                for fate in &fates[f] {
                    let s = match *fate {
                        Fate::Chunk { s, .. } => Some(s),
                        _ => None,
                    };
                    let take = match part {
                        Part::All => true,
                        Part::Code => s.is_none_or(code),
                        Part::Rest => s.is_some_and(|s| !code(s)),
                    };
                    if !take {
                        continue;
                    }
                    match *fate {
                        // (Gathered from the fates at once, above.)
                        Fate::Discarded(..) => {}
                        Fate::EmptyGroup(name, chars) => empty_groups.push((name, chars)),
                        Fate::Chunk {
                            s,
                            align,
                            hash,
                            name,
                            characteristics,
                            size,
                        } => {
                            hint.set(Some(hash));
                            let uninitialized = characteristics & scn::CNT_UNINITIALIZED_DATA != 0;
                            mine[s as usize] = add(
                                name,
                                characteristics,
                                Chunk {
                                    kind: ChunkKind::Input(crate::n32(f), s),
                                    align,
                                    size,
                                    uninitialized,
                                    rva: 0,
                                },
                                &mut chunks,
                            );
                        }
                    }
                }
                if part == Part::Rest {
                    section_chunks[f] = mine;
                } else {
                    section_chunks.push(mine);
                }
            }
            FileKind::Import { import, delay, .. } => {
                section_chunks.push(Vec::new());
                if *delay {
                    delay_first_loaded
                        .entry(import.dll)
                        .or_insert(crate::n32(f));
                }
                if !live.imports[f] {
                    continue;
                }
                let code = scn::CNT_CODE | scn::MEM_EXECUTE | scn::MEM_READ;
                if *delay {
                    // A call to the import itself (not through __imp_) goes
                    // through an ordinary thunk to its delay-load slot: before
                    // its `__imp_load_` (x86's after it). The DLL's tail merge
                    // is with the first import kept: between those two, or
                    // after x86's; or before both when the DLL's first import
                    // loaded isn't kept (LLVM's clang, whose shell32 thunk
                    // follows __tailMerge_shell32_dll).
                    let own_first = delay_index.contains_key(import.dll)
                        || delay_first_loaded
                            .get(import.dll)
                            .is_none_or(|&first| live.imports[first as usize]);
                    macro_rules! thunk {
                        () => {
                            if live.thunks[f] {
                                let c = add(
                                    b".text$mn",
                                    code,
                                    Chunk {
                                        kind: ChunkKind::Thunk(crate::n32(f)),
                                        align: thunk_align,
                                        size: thunk_size,
                                        uninitialized: false,
                                        rva: 0,
                                    },
                                    &mut chunks,
                                );
                                thunk_chunks.insert(crate::n32(f), c);
                            }
                        };
                    }
                    let own_load = ChunkKind::DelayThunk(crate::n32(f));
                    let delay_thunk = |chunks: &mut Vec<Chunk>, add: &mut AddChunk<'_>| {
                        add(
                            b".text$mn",
                            code,
                            Chunk {
                                kind: own_load,
                                align: thunk_align,
                                // (x86's `mov eax, slot; jmp tail merge`: 10.)
                                size: if x86 { 10 } else { 12 },
                                uninitialized: false,
                                rva: 0,
                            },
                            chunks,
                        )
                    };
                    if own_first {
                        if x86 {
                            let c = delay_thunk(&mut chunks, &mut add);
                            delay_code.insert(own_load, c);
                        }
                        thunk!();
                    }
                    // A delay-loaded DLL's pieces, where its first import
                    // loads (as link.exe places them): the tail merge (code),
                    // its unwind data and .pdata entry, the DLL's name, its
                    // module handle.
                    let d = match delay_index.get(import.dll) {
                        Some(&d) => d,
                        None => {
                            let d = crate::n32(delay_dlls.len());
                            delay_index.insert(import.dll, d);
                            delay_dlls.push(Dll {
                                name: import.dll,
                                imports: Vec::new(),
                            });
                            let data = scn::CNT_INITIALIZED_DATA | scn::MEM_READ;
                            // (ARM64's: 4-aligned code, and its unwind data
                            // packed in its .pdata entry.)
                            let (tail_size, tail_align, entry) = if arm64 {
                                (4 * ARM64_TAIL_MERGE.len(), 4, 8)
                            } else if x86 {
                                (X86_TAIL_MERGE.len(), 1, 0)
                            } else {
                                (TAIL_MERGE.len(), 1, 12)
                            };
                            let pieces = [
                                (
                                    &b".text$mn"[..],
                                    code,
                                    ChunkKind::TailMerge(d),
                                    tail_align,
                                    tail_size,
                                ),
                                (
                                    b".rdata",
                                    data,
                                    ChunkKind::DelayDllName(d),
                                    16,
                                    import.dll.len() + 1,
                                ),
                                (
                                    b".bss",
                                    scn::CNT_UNINITIALIZED_DATA | scn::MEM_READ | scn::MEM_WRITE,
                                    ChunkKind::DelayHandle(d),
                                    pointer,
                                    pointer as usize,
                                ),
                                (
                                    b".xdata",
                                    data,
                                    ChunkKind::TailMergeUnwind(d),
                                    4,
                                    TAIL_MERGE_UNWIND.len(),
                                ),
                                (b".pdata", data, ChunkKind::TailMergeFunction(d), 4, entry),
                            ];
                            // (x86 has no function table: no unwind data.)
                            let pieces = if x86 { &pieces[..3] } else { &pieces[..] };
                            for &(name, chars, kind, align, size) in pieces {
                                // (ARM64's tail merge has no unwind data, but
                                // link.exe still has its .xdata group, empty.)
                                let size = if arm64 && kind == ChunkKind::TailMergeUnwind(d) {
                                    0
                                } else {
                                    size
                                };
                                let c = add(
                                    name,
                                    chars,
                                    Chunk {
                                        kind,
                                        align,
                                        size: crate::n32(size),
                                        uninitialized: kind == ChunkKind::DelayHandle(d),
                                        rva: 0,
                                    },
                                    &mut chunks,
                                );
                                if kind == ChunkKind::TailMerge(d) {
                                    delay_code.insert(kind, c);
                                }
                            }
                            // (With /GUARD's the address tables are a
                            // section of their own, .didat, which link.exe
                            // places as the first delay-loaded import
                            // loads, before sections later files bring
                            // (the CRT's .fptable): its group begun here,
                            // empty, the tables added to it later.)
                            if d == 0 && config.guard_tables() {
                                add(
                                    b".didat$5",
                                    data | scn::MEM_WRITE,
                                    Chunk {
                                        kind: ChunkKind::Empty,
                                        align: 1,
                                        size: 0,
                                        uninitialized: false,
                                        rva: 0,
                                    },
                                    &mut chunks,
                                );
                            }
                            d
                        }
                    };
                    if !own_first && x86 {
                        let c = delay_thunk(&mut chunks, &mut add);
                        delay_code.insert(own_load, c);
                    }
                    if !own_first {
                        thunk!();
                    }
                    let slot = &mut delay_dlls[d as usize].imports;
                    delay_slots.insert(crate::n32(f), (d, crate::n32(slot.len())));
                    slot.push(crate::n32(f));
                    if !x86 {
                        let c = delay_thunk(&mut chunks, &mut add);
                        delay_code.insert(own_load, c);
                    }
                    continue;
                }
                let d = *dll_index.entry(import.dll).or_insert_with(|| {
                    dlls.push(Dll {
                        name: import.dll,
                        imports: Vec::new(),
                    });
                    u32::try_from(dlls.len() - 1).unwrap_or(u32::MAX)
                });
                let slot = &mut dlls[d as usize].imports;
                import_slots.insert(crate::n32(f), (d, u32::try_from(slot.len()).unwrap_or(0)));
                slot.push(crate::n32(f));
                if live.thunks[f] {
                    let c = add(
                        // Among the code (link.exe's .text$mn group).
                        b".text$mn",
                        code,
                        Chunk {
                            kind: ChunkKind::Thunk(crate::n32(f)),
                            align: thunk_align, // (link.exe packs thunks)
                            size: thunk_size,
                            uninitialized: false,
                            rva: 0,
                        },
                        &mut chunks,
                    );
                    thunk_chunks.insert(crate::n32(f), c);
                }
            }
        }
    }
    note("chunks: inputs'");
    // The folded sections: each one's chunk is its leader's.
    for ((f, s), (lf, ls)) in folded.iter() {
        let c = section_chunks[lf as usize][ls as usize];
        section_chunks[f as usize][s as usize] = c;
    }
    // The incremental layout's stubs: one for each global defined in code
    // that's kept, in the globals' order, and room for more (as after each
    // contribution). First in .text (`.text$il` before `.text$mn`), as
    // link.exe's incremental linking table. (Not with /GUARD yet: its
    // tables would list the stubs.)
    let mut stubs: Map<u32, u32> = Map::default();
    if config.incremental_layout() && !config.guard_tables() {
        for (g, global) in r.globals.iter().enumerate() {
            if let Def::Section { file, section, .. } = global.def
                && section_chunks
                    .get(file as usize)
                    .and_then(|s| s.get(section as usize))
                    .is_some_and(|&c| c != u32::MAX)
                && let FileKind::Object { object, .. } = &r.files[file as usize].kind
                && object.sections[section as usize].characteristics & scn::MEM_EXECUTE != 0
            {
                let n = crate::n32(stubs.len());
                stubs.insert(crate::n32(g), n);
            }
        }
        if !stubs.is_empty() {
            let n = crate::n32(stubs.len());
            let room = n * config.turbonop.slack.unwrap_or(DEFAULT_SLACK) / 100;
            add(
                b".text$il",
                scn::CNT_CODE | scn::MEM_EXECUTE | scn::MEM_READ,
                Chunk {
                    kind: ChunkKind::Stubs,
                    align: 16,
                    size: 5 * (n + room),
                    uninitialized: false,
                    rva: 0,
                },
                &mut chunks,
            );
        }
    }

    // The import tables' order, as link.exe's (see docs/link-exe/imports.md): the
    // pieces in the order they loaded (each import; each DLL's import
    // descriptor and null thunk, from its import library). The directory
    // and the names keep that order; the lookup tables and the IAT are
    // sorted with qsort (not stable) by the DLL's name without its
    // extension, a null thunk after the imports. Every DLL's pieces are in
    // the sort, even a DLL none of whose imports /OPT:REF keeps (its
    // pieces then dropped with it): their places count.
    #[derive(Clone, Copy)]
    enum Piece {
        Import(u32),
        Descriptor(u32),
        NullThunk(u32),
    }
    // Each DLL's name without its extension: the image's DLLs (as `dlls`
    // indexes them), then those with nothing live.
    let mut stem_names: Vec<&[u8]> = dlls
        .iter()
        .map(|dll| crate::resolve::dll_stem(dll.name))
        .collect();
    // (Two of one stem, foo.dll and foo.drv: the first has the imports of
    // both, as link.exe has it.)
    let mut stems: Map<&[u8], u32> = Map::default();
    for (d, &s) in stem_names.iter().enumerate() {
        stems.entry(s).or_insert(crate::n32(d));
    }
    fn stem_index<'a>(
        stems: &mut Map<&'a [u8], u32>,
        names: &mut Vec<&'a [u8]>,
        s: &'a [u8],
    ) -> u32 {
        *stems.entry(s).or_insert_with(|| {
            names.push(s);
            crate::n32(names.len() - 1)
        })
    }
    let mut pieces = Vec::new();
    let mut dll_of: Map<u32, u32> = Map::default();
    for (f, file) in r.files.iter().enumerate() {
        match (&file.idata, &file.kind) {
            // Every import loaded, used or not: link.exe sorts before
            // /OPT:REF drops the unused ones (their places count).
            (_, FileKind::Import { import, delay, .. }) => {
                if !delay {
                    let d = stem_index(
                        &mut stems,
                        &mut stem_names,
                        crate::resolve::dll_stem(import.dll),
                    );
                    dll_of.insert(crate::n32(f), d);
                    pieces.push(Piece::Import(crate::n32(f)));
                }
            }
            (Some(crate::resolve::IdataPiece::Descriptor(x)), _) => {
                if let Some(&d) = stems.get(x.as_slice()) {
                    pieces.push(Piece::Descriptor(d));
                }
            }
            (Some(crate::resolve::IdataPiece::NullThunk(x)), _) => {
                pieces.push(Piece::NullThunk(stem_index(&mut stems, &mut stem_names, x)));
            }
            _ => {}
        }
    }
    let mut iat: Vec<(u32, Option<u32>)> = pieces
        .iter()
        .filter_map(|p| match *p {
            Piece::Import(f) => Some((dll_of[&f], Some(f))),
            Piece::NullThunk(d) => Some((d, None)),
            Piece::Descriptor(_) => None,
        })
        .collect();
    crate::fixed_tie_sort::sort_with_fixed_ties(&mut iat, |a, b| {
        let (sa, sb) = (stem_names[a.0 as usize], stem_names[b.0 as usize]);
        sa.cmp(sb).then(a.1.is_none().cmp(&b.1.is_none()))
    });
    // The DLLs in the tables' order; each one's imports in it.
    // (A DLL with nothing live, past `dlls`, has no tables: u32::MAX.)
    let mut new_index = vec![u32::MAX; stem_names.len()];
    let mut sorted: Vec<Dll> = Vec::with_capacity(dlls.len());
    for &(d, f) in &iat {
        if d as usize >= dlls.len() {
            continue;
        }
        if new_index[d as usize] == u32::MAX {
            new_index[d as usize] = crate::n32(sorted.len());
            sorted.push(Dll {
                name: dlls[d as usize].name,
                imports: Vec::new(),
            });
        }
        if let Some(f) = f
            && live.imports[f as usize]
        {
            let n = new_index[d as usize];
            let slot = &mut sorted[n as usize].imports;
            import_slots.insert(f, (n, crate::n32(slot.len())));
            slot.push(f);
        }
    }
    dlls = sorted;
    // The directory: as the descriptors loaded (then any DLL without one).
    let mut directory_order: Vec<u32> = Vec::with_capacity(dlls.len());
    for p in &pieces {
        if let Piece::Descriptor(d) = *p {
            let n = new_index[d as usize];
            if n != u32::MAX && !directory_order.contains(&n) {
                directory_order.push(n);
            }
        }
    }
    for p in &pieces {
        if let Piece::Import(f) = *p
            && let Some(&(n, _)) = import_slots.get(&f)
            && !directory_order.contains(&n)
        {
            directory_order.push(n);
        }
    }
    let mut common_chunks = Map::default();
    for &g in &live.commons {
        if let Def::Common { size, .. } = r.globals[g as usize].def {
            let c = add(
                b".bss",
                COMMON_DATA,
                Chunk {
                    kind: ChunkKind::Common(g),
                    align: common_alignment(size),
                    size,
                    uninitialized: true,
                    rva: 0,
                },
                &mut chunks,
            );
            common_chunks.insert(g, c);
        }
    }

    // The imports' tables, in `.idata$2` (directory), `$4` (lookup), `$5`
    // (addresses), `$6` (names): merged into `.rdata`.
    let mut name_offsets = Map::default();
    let mut dll_name_offsets = Vec::new();
    // The null import descriptor's object (the first loaded) and its
    // section's characteristics: link.exe keeps its .idata$3 where the
    // object loaded, among the other objects' .idata$3 (rustc's raw-dylib
    // import libraries' null descriptors, `__NULL_IMPORT_DESCRIPTOR_x`).
    let null_descriptor =
        r.files
            .iter()
            .enumerate()
            .find_map(|(f, file)| match (&file.idata, &file.kind) {
                (
                    Some(crate::resolve::IdataPiece::NullDescriptor),
                    FileKind::Object { object, .. },
                ) => Some((
                    crate::n32(f),
                    object
                        .sections
                        .iter()
                        .find(|s| s.name(object) == b".idata$3")
                        .map_or(scn::CNT_INITIALIZED_DATA | scn::MEM_READ, |s| {
                            s.characteristics
                        }),
                )),
                _ => None,
            });
    if !dlls.is_empty() {
        // (Merged into `.rdata`, the tables take its characteristics. Kept
        // apart, as the incremental layout keeps them, they take the null
        // import descriptor's, as the import libraries' own tables have
        // them: with other characteristics its `.idata$3` would be a section
        // of its own, and the directory would have no null entry after it.
        // Otherwise they're writable while the link puts its sections
        // together, as link.exe has them, so that objects' writable
        // `.idata$` sections join them, as rustc's raw-dylib null
        // descriptors do.)
        let data = match null_descriptor {
            Some((_, chars)) if config.incremental_layout() => chars,
            _ => IMPORTS,
        };
        // (In the incremental layout, null slots after each DLL's entries:
        // room for the imports a patch adds; the loader stops at the first
        // null.)
        let room = if config.incremental_layout() {
            IMPORT_ROOM
        } else {
            0
        };
        let table = |n: usize| u32::try_from((n + 1 + room) * pointer as usize).unwrap_or(u32::MAX);
        // The DLLs' entries (`.idata$2`, from each import descriptor), and
        // the null entry after them (`.idata$3`, the null import
        // descriptor's): link.exe's groups.
        // (Each aligned as the import libraries' own pieces are: an import
        // descriptor's .idata$2 may want 8.)
        let piece_align = |name: &[u8]| {
            r.files
                .iter()
                .filter(|f| f.idata.is_some())
                .filter_map(|f| match &f.kind {
                    FileKind::Object { object, .. } => Some(object),
                    FileKind::Import { .. } => None,
                })
                .flat_map(|o| o.sections.iter().filter(move |s| s.name(o) == name))
                .map(crate::object::Section::alignment)
                .fold(4, u32::max)
        };
        add(
            b".idata$2",
            data,
            Chunk {
                kind: ChunkKind::ImportDirectory,
                align: piece_align(b".idata$2"),
                size: crate::n32(dlls.len()) * IMPORT_DESCRIPTOR,
                uninitialized: false,
                rva: 0,
            },
            &mut chunks,
        );
        // (In one group with the other objects' .idata$3, put in its
        // object's place below.)
        add(
            b".idata$3",
            data,
            Chunk {
                kind: ChunkKind::NullImportDescriptor,
                align: piece_align(b".idata$3"),
                size: IMPORT_DESCRIPTOR,
                uninitialized: false,
                rva: 0,
            },
            &mut chunks,
        );
        for (d, dll) in dlls.iter().enumerate() {
            let size = table(dll.imports.len());
            add(
                b".idata$4",
                data,
                Chunk {
                    kind: ChunkKind::ImportLookup(crate::n32(d)),
                    align: pointer,
                    size,
                    uninitialized: false,
                    rva: 0,
                },
                &mut chunks,
            );
            add(
                b".idata$5",
                data,
                Chunk {
                    kind: ChunkKind::ImportAddresses(crate::n32(d)),
                    align: pointer,
                    size,
                    uninitialized: false,
                    rva: 0,
                },
                &mut chunks,
            );
        }
        // The names in load order: each import's hint/name entry, each
        // DLL's name where its import descriptor loaded (a DLL without one:
        // its name last).
        let mut at = 0u32;
        dll_name_offsets = vec![u32::MAX; dlls.len()];
        for p in &pieces {
            match *p {
                Piece::Import(f) => {
                    let FileKind::Import { import, .. } = &r.files[f as usize].kind else {
                        continue;
                    };
                    if !live.imports[f as usize] {
                        continue;
                    }
                    if let Some(n) = import.import_name() {
                        name_offsets.insert(f, at);
                        at += (2 + crate::n32(n.len()) + 1 + 1) & !1;
                    }
                }
                Piece::Descriptor(d) => {
                    let n = new_index[d as usize];
                    if n != u32::MAX && dll_name_offsets[n as usize] == u32::MAX {
                        dll_name_offsets[n as usize] = at;
                        at += (crate::n32(dlls[n as usize].name.len()) + 1 + 1) & !1;
                    }
                }
                Piece::NullThunk(_) => {}
            }
        }
        for (n, dll) in dlls.iter().enumerate() {
            if dll_name_offsets[n] == u32::MAX {
                dll_name_offsets[n] = at;
                at += (crate::n32(dll.name.len()) + 1 + 1) & !1;
            }
        }
        // (And room after the names, for added imports' hint/name entries.)
        if config.incremental_layout() {
            at += IMPORT_NAMES_ROOM;
        }
        add(
            b".idata$6",
            data,
            Chunk {
                kind: ChunkKind::ImportNames,
                align: 2,
                size: at,
                uninitialized: false,
                rva: 0,
            },
            &mut chunks,
        );
    }

    // /GUARD's tables, in link.exe's groups (merged into .rdata).
    let mut guard = if config.guard_tables() {
        let chunk_of = |f: u32, s: u32| {
            section_chunks
                .get(f as usize)
                .and_then(|c| c.get(s as usize))
                .copied()
                .unwrap_or(u32::MAX)
        };
        let thunk_of = |f: u32| thunk_chunks.get(&f).copied();
        let mut delay_thunks: Vec<u32> = delay_code
            .iter()
            .filter(|(kind, _)| matches!(kind, ChunkKind::DelayThunk(_)))
            .map(|(_, &c)| c)
            .collect();
        delay_thunks.sort_unstable();
        crate::guard::tables(r, &chunk_of, &thunk_of, &delay_thunks)
    } else {
        crate::guard::Tables::default()
    };
    for (i, group) in crate::guard::GROUPS.into_iter().enumerate() {
        let n = guard.count(u8::try_from(i).unwrap_or(0));
        let entry = crate::guard::entry_size(&guard);
        if n > 0 {
            add(
                group,
                scn::CNT_INITIALIZED_DATA | scn::MEM_READ,
                Chunk {
                    kind: ChunkKind::GuardTable(u8::try_from(i).unwrap_or(0)),
                    align: 4,
                    size: entry * n,
                    uninitialized: false,
                    rva: 0,
                },
                &mut chunks,
            );
        }
    }

    // The delay-load tables (`.didat$`, as link.exe's groups): the
    // descriptors and their null one, each DLL's name table, the hint/name
    // entries, each DLL's bound table (zeros, and room after them all; not
    // with /DELAY:NOBIND), each one's unload table (with
    // /DELAY:UNLOAD), and each one's address table (in .data). The
    // hint/names and bound tables are in the order the imports (and DLLs)
    // loaded; the name, unload and address tables in link.exe's sort of
    // them (`delay_tables`).
    let mut delay_name_offsets = Map::default();
    let (delay_table_dlls, delay_tables, delay_room) = delay_tables(r, &live.imports, &delay_dlls);
    for (d, table) in delay_tables.iter().enumerate() {
        for (k, &f) in table.iter().enumerate() {
            delay_slots.insert(f, (crate::n32(d), crate::n32(k)));
        }
    }
    if !delay_dlls.is_empty() {
        let data = scn::CNT_INITIALIZED_DATA | scn::MEM_READ;
        let table = |n: usize| crate::n32((n + 1) * pointer as usize);
        let mut tables: Vec<(&'static [u8], u32, ChunkKind, u32, u32)> = vec![
            (
                b".didat$2",
                data,
                ChunkKind::DelayDirectory,
                4,
                crate::n32(delay_dlls.len()) * DELAY_LOAD_DESCRIPTOR,
            ),
            (
                b".didat$3",
                data,
                ChunkKind::DelayNullDescriptor,
                4,
                DELAY_LOAD_DESCRIPTOR,
            ),
        ];
        for &d in &delay_table_dlls {
            tables.push((
                b".didat$4",
                data,
                ChunkKind::DelayNames(d),
                pointer,
                table(delay_dlls[d as usize].imports.len()),
            ));
        }
        let mut at = 0u32;
        for dll in &delay_dlls {
            for &f in &dll.imports {
                if let FileKind::Import { import, .. } = &r.files[f as usize].kind
                    && let Some(n) = import.import_name()
                {
                    delay_name_offsets.insert(f, at);
                    at += (2 + crate::n32(n.len()) + 1 + 1) & !1;
                }
            }
        }
        tables.push((b".didat$6", data, ChunkKind::DelayHintNames, 2, at));
        if !config.delay_nobind {
            for (d, dll) in delay_dlls.iter().enumerate() {
                tables.push((
                    b".didat$7",
                    data,
                    ChunkKind::DelayBound(crate::n32(d)),
                    pointer,
                    table(dll.imports.len()),
                ));
            }
            if let Some(room) = delay_room {
                tables.push((b".didat$7", data, ChunkKind::DelayBoundRoom, 1, room));
            }
        }
        if config.delay_unload {
            for &d in &delay_table_dlls {
                tables.push((
                    b".didat$8",
                    data,
                    ChunkKind::DelayUnload(d),
                    pointer,
                    table(delay_dlls[d as usize].imports.len()),
                ));
            }
        }
        for &d in &delay_table_dlls {
            tables.push((
                b".didat$5",
                data | scn::MEM_WRITE,
                ChunkKind::DelayAddresses(d),
                pointer,
                table(delay_dlls[d as usize].imports.len()),
            ));
        }
        for (name, chars, kind, align, size) in tables {
            add(
                name,
                chars,
                Chunk {
                    kind,
                    align,
                    size,
                    uninitialized: false,
                    rva: 0,
                },
                &mut chunks,
            );
        }
    }

    // The export directory, in `.edata` (merged into `.rdata`).
    if let Some(t) = &exports {
        add(
            b".edata",
            scn::CNT_INITIALIZED_DATA | scn::MEM_READ,
            Chunk {
                kind: ChunkKind::Exports,
                align: 16, // (as link.exe aligns the export directory)
                size: t.directory.size,
                uninitialized: false,
                rva: 0,
            },
            &mut chunks,
        );
    }

    // The resources: their directory (`.rsrc$01`, as link.exe's groups),
    // then their data (`.rsrc$02`).
    if let Some(res) = &resources {
        for (name, kind, size) in [
            (&b".rsrc$01"[..], ChunkKind::Resources, res.directory_size),
            (
                b".rsrc$02",
                ChunkKind::ResourceData,
                res.size - res.directory_size,
            ),
        ] {
            // (A native image's, discardable: link.exe's.)
            let discardable = if config.subsystem == Some(crate::config::Subsystem::Native) {
                scn::MEM_DISCARDABLE
            } else {
                0
            };
            add(
                name,
                scn::CNT_INITIALIZED_DATA | scn::MEM_READ | discardable,
                Chunk {
                    kind,
                    align: 8,
                    size,
                    uninitialized: false,
                    rva: 0,
                },
                &mut chunks,
            );
        }
    }

    // x86's SafeSEH table: the handlers the objects' `.sxdata` sections
    // name, each once (`.rdata$sxdata`, before `.rdata$voltmd`).
    // (Windows finds it by the load configuration: without its place there,
    // no SafeSEH image.)
    let mut safe_seh = safe_seh(r, &section_chunks);
    let safe_seh_refused = safe_seh
        .as_ref()
        .filter(|handlers| !handlers.is_empty())
        .and_then(|_| crate::load_config::without_handlers(r));
    if safe_seh_refused.is_some() {
        safe_seh = None;
    }
    if let Some(handlers) = &safe_seh
        && !handlers.is_empty()
    {
        add(
            b".rdata$sxdata",
            scn::CNT_INITIALIZED_DATA | scn::MEM_READ,
            Chunk {
                kind: ChunkKind::SafeSehTable,
                align: 4,
                size: 4 * crate::n32(handlers.len()),
                uninitialized: false,
                rva: 0,
            },
            &mut chunks,
        );
    }

    // What link.exe adds to .rdata: the volatile metadata (x64, for the
    // load configuration), the debug directory (at the end of the .rdata
    // group), and its data (the COFF groups, /Brepro's hash) in
    // .rdata$zzzdbg.
    let data_ro = scn::CNT_INITIALIZED_DATA | scn::MEM_READ;
    // (In every x64 image, load configuration or not: link.exe writes it
    // for an object with no CRT and /NODEFAULTLIB too, and in x86's. Without
    // it, the load configuration's pointer is 0.)
    if config.emits_volatile_metadata() {
        add(
            b".rdata$voltmd",
            data_ro,
            Chunk {
                kind: ChunkKind::VolatileMetadata,
                align: 4,
                size: 24,
                uninitialized: false,
                rva: 0,
            },
            &mut chunks,
        );
    }
    let entries = debug_entries(config);
    let mut coff_groups = None;
    let mut local_imports: Map<u32, u32> = Map::default();
    if !entries.is_empty() {
        add(
            b".rdata",
            data_ro,
            Chunk {
                kind: ChunkKind::DebugDirectory,
                align: 4,
                size: DEBUG_ENTRY * crate::n32(entries.len()),
                uninitialized: false,
                rva: 0,
            },
            &mut chunks,
        );
    }
    // The locally imported symbols' pointers, after the debug directory
    // in the .rdata group, as link.exe places them.
    for (g, global) in r.globals.iter().enumerate() {
        if let Def::LocalImport(_) = global.def {
            let g = crate::n32(g);
            let c = add(
                b".rdata",
                data_ro,
                Chunk {
                    kind: ChunkKind::LocalImport(g),
                    align: pointer,
                    size: pointer,
                    uninitialized: false,
                    rva: 0,
                },
                &mut chunks,
            );
            local_imports.insert(g, c);
        }
    }
    for ty in entries {
        let kind = debug_data(ty);
        let size = match kind {
            // Sized once the PDB's name is known (`set_codeview_name`).
            ChunkKind::CodeView => 24,
            ChunkKind::VcFeature => 20,
            ChunkKind::Repro => 36,
            // (The COFF groups' sized once the groups are known, below.)
            _ => 4,
        };
        let c = add(
            b".rdata$zzzdbg",
            data_ro,
            Chunk {
                kind,
                align: 4,
                size,
                uninitialized: false,
                rva: 0,
            },
            &mut chunks,
        );
        if kind == ChunkKind::CoffGroups {
            coff_groups = Some(c);
        }
    }
    note("chunks: the linker's");
    // The groups only discarded sections were in; and the groups with a
    // discarded section aligned more than what stays: such a group still
    // starts at that alignment, as link.exe places it (LIBCMTD's .rdata on
    // 32 bytes though nothing kept in it wants more than 16).
    // (And the tables of imports, if /OPT:REF discarded them all.)
    if dlls.is_empty() && r.loads_imports(false) {
        let others = [
            (&b".idata$2"[..], 4),
            (b".idata$3", 4),
            (b".idata$4", pointer),
            (b".idata$6", 2),
        ];
        // (A driver's others go to `INIT`, which the image then hasn't.)
        let others = others
            .iter()
            .filter(|_| plan.import_directory.is_none())
            .copied();
        for (name, align) in others.chain([(&b".idata$5"[..], pointer)]) {
            let a = discarded.entry((name, IMPORTS)).or_insert(1);
            *a = (*a).max(align);
        }
    }
    // (And an imported function's thunk, if nothing uses it.)
    let is_unused_thunk = |(f, file): (usize, &crate::resolve::File)| {
        matches!(&file.kind, FileKind::Import { import, .. } if import.kind == ImportType::Code)
            && !live.thunks[f]
    };
    if r.files.iter().enumerate().any(is_unused_thunk) {
        let code = scn::CNT_CODE | scn::MEM_EXECUTE | scn::MEM_READ;
        discarded.entry((b".text$mn", code)).or_insert(1);
    }
    let mut emptied: Map<(&'static [u8], u32), u32> = Map::default();
    let mut aligned: Map<usize, u32> = Map::default();
    for ((name, chars), align) in discarded {
        let chars = crate::merge::output_characteristics(name, chars, x86);
        match partial_index.get(&(name, chars)) {
            Some(&p) => {
                let a = aligned.entry(p).or_insert(1);
                *a = (*a).max(align);
            }
            None => {
                let a = emptied.entry((name, chars)).or_insert(1);
                *a = (*a).max(align);
            }
        }
    }
    let mut aligned: Vec<_> = aligned.into_iter().collect();
    aligned.sort_unstable();
    for (p, align) in aligned {
        let most = partials[p]
            .1
            .iter()
            .map(|&c| chunks[c as usize].align)
            .max()
            .unwrap_or(1);
        if align > most {
            let c = crate::n32(chunks.len());
            chunks.push(Chunk {
                kind: ChunkKind::Empty,
                align,
                size: 0,
                uninitialized: partials[p].0.2 & scn::CNT_UNINITIALIZED_DATA != 0,
                rva: 0,
            });
            partials[p].1.insert(0, c);
        }
    }
    let mut emptied: Vec<_> = emptied.into_iter().collect();
    emptied.sort_unstable();
    for ((name, chars), align) in emptied {
        let c = crate::n32(chunks.len());
        chunks.push(Chunk {
            kind: ChunkKind::Empty,
            align,
            size: 0,
            uninitialized: chars & scn::CNT_UNINITIALIZED_DATA != 0,
            rva: 0,
        });
        partials.push(((output_name(name, &merges), name.to_vec(), chars), vec![c]));
        partial_index.insert((name, chars), partials.len() - 1);
    }
    // An .edata group is always there (empty without exports), as link.exe
    // lists it.
    if exports.is_none() {
        empty_groups.push((b".edata", scn::CNT_INITIALIZED_DATA | scn::MEM_READ));
    }
    for (name, chars) in empty_groups {
        let chars = crate::merge::output_characteristics(name, chars, x86);
        partial_index.entry((name, chars)).or_insert_with(|| {
            partials.push((
                (output_name(name, &merges), name.to_vec(), chars),
                Vec::new(),
            ));
            partials.len() - 1
        });
    }

    // Output sections: link.exe's order first, then the others in input
    // order (as link.exe meets them); within each, partial sections by name
    // (the output section's own name's before those merged into it), and
    // uninitialized data last.
    note("chunks");
    // The null import descriptor where its object loaded among the other
    // objects' .idata$3 (rustc's raw-dylib null descriptors, from rlibs
    // loaded before the SDK's import libraries, come first).
    if let Some((null_file, _)) = null_descriptor {
        for (key, list) in &mut partials {
            if key.1.as_slice() != b".idata$3" {
                continue;
            }
            let Some(at) = list
                .iter()
                .position(|&c| chunks[c as usize].kind == ChunkKind::NullImportDescriptor)
            else {
                continue;
            };
            let c = list.remove(at);
            let to = list
                .iter()
                .position(
                    |&o| matches!(chunks[o as usize].kind, ChunkKind::Input(f, _) if f > null_file),
                )
                .unwrap_or(list.len());
            list.insert(to, c);
        }
    }
    // /ORDER: in each group, the functions it names first, in its order,
    // then the rest as they were (as link.exe orders them).
    if !order.is_empty() {
        for (_, list) in &mut partials {
            // A function's associative sections (its unwind data) follow
            // it.
            list.sort_by_key(|&c| match chunks[c as usize].kind {
                ChunkKind::Input(f, mut s) => {
                    if let FileKind::Object { object, .. } = &r.files[f as usize].kind {
                        for _ in 0..16 {
                            match object.sections[s as usize].comdat {
                                Some(Selection::Associative(p)) => s = p,
                                _ => break,
                            }
                        }
                    }
                    order.get(&(f, s)).copied().unwrap_or(u32::MAX)
                }
                _ => u32::MAX,
            });
        }
    }
    // Where each partial section was first seen (they're in input order
    // here): sections outside link.exe's fixed order go in input order.
    // (A section's place is its own groups', not those merged into it; a
    // section of merged groups only is where the first of them was.)
    let own_group = |p: &Partial| {
        let input = &p.0.1;
        let base = input
            .iter()
            .position(|&b| b == b'$')
            .map_or(&input[..], |i| &input[..i]);
        base == p.0.0.as_slice()
    };
    // (Where each name was first met: by the inputs' sections, discarded
    // ones too, in the link's order, as link.exe makes its sections; the
    // linker's own after them.)
    let met: Map<&[u8], usize> = plan
        .inputs
        .iter()
        .enumerate()
        .map(|(i, (n, _))| (*n, i))
        .collect();
    // (A section of the linker's own goes where it was made among the
    // inputs': after the input sections made before it.)
    let mut last_met = 0;
    let mut seen_name: Map<Vec<u8>, (usize, usize)> = Map::default();
    let mut seen_merged: Map<Vec<u8>, (usize, usize)> = Map::default();
    let mut seen_key: Map<(Vec<u8>, u32), usize> = Map::default();
    for (i, p) in partials.iter().enumerate() {
        let input = &p.0.1;
        let base = input
            .iter()
            .position(|&b| b == b'$')
            .map_or(&input[..], |i| &input[..i]);
        let at = match met.get(base) {
            Some(&m) => {
                last_met = last_met.max(m);
                (m, 0)
            }
            None => (last_met, i + 1),
        };
        let earliest = |m: &mut Map<Vec<u8>, (usize, usize)>, k: Vec<u8>| {
            let e = m.entry(k).or_insert(at);
            *e = (*e).min(at);
        };
        if own_group(p) {
            earliest(&mut seen_name, p.0.0.clone());
            seen_key.entry((p.0.0.clone(), p.0.2)).or_insert(i);
        } else {
            earliest(&mut seen_merged, p.0.0.clone());
        }
    }
    partials.sort_by(|a, b| a.0.cmp(&b.0));
    const ORDER: &[&[u8]] = &[
        b".bss", b".rdata", b".data", b".pdata", b".idata", b".didat", b".edata", b".xdata",
        b".tls",
    ];
    // The output sections: each a name and its own groups'
    // characteristics (a group is the section's own when its name is the
    // section's, `$` suffix aside; the rest were merged into it). Sections
    // of one name whose own groups' characteristics differ stay apart, as
    // link.exe writes them (warning LNK4078: a read-only .CRT and a
    // writable one); a merged group goes to its name's first section.
    let own = own_group;
    let mut out_names: Vec<(Vec<u8>, Option<u32>, u32)> = Vec::new();
    let mut places = SectionPlaces::default();
    for p in &partials {
        let ((out, _, chars), _) = p;
        if own(p) && places.find(out, Some(*chars)).is_none() {
            places.add(out, Some(*chars), out_names.len());
            out_names.push((out.clone(), Some(*chars), *chars));
        }
    }
    // (A section of merged groups only: the attributes a merge made it
    // with, or link.exe's own section's, or else its groups', combined.)
    let mut settled: turbonop_hash::Set<Vec<u8>> = turbonop_hash::Set::default();
    for p in &partials {
        let ((out, _, chars), _) = p;
        if !own(p) {
            match places.find(out, None).map(|i| &mut out_names[i]) {
                Some((n, None, c)) if !settled.contains(n) => *c |= *chars,
                Some(_) => {}
                None => {
                    let made = plan
                        .made
                        .iter()
                        .find(|(n, _)| n == out)
                        .map(|&(_, c)| c)
                        .or_else(|| crate::merge::made_by_link(out));
                    if made.is_some() {
                        settled.insert(out.clone());
                    }
                    places.add(out, None, out_names.len());
                    out_names.push((out.clone(), None, made.unwrap_or(*chars)));
                }
            }
        }
    }
    // Which output section each partial section goes to: one of its
    // name whose own groups' attributes are the partial's, or (a group
    // merged into it) the first of its name.
    let section_index = |p: &Partial, places: &SectionPlaces| {
        let ((out, _, chars), _) = p;
        places.find(out, own(p).then_some(*chars))
    };
    // Each section's contents: the strongest of everything in it (its
    // groups', discarded ones' too), as link.exe's merges make them: code
    // over initialized data over uninitialized data. (Not what came by a
    // placing that changes nothing, `.tls`'s: see `Plan::unchanging`.)
    let unchanged = |p: &Partial| {
        let name = &p.0.1;
        let mut at = name
            .iter()
            .position(|&b| b == b'$')
            .map_or(name.as_slice(), |i| &name[..i])
            .to_vec();
        for _ in 0..=merges.len() {
            if plan.unchanging.contains(&at) {
                return true;
            }
            match merges.iter().find(|(from, _)| *from == at) {
                Some((_, to)) => at.clone_from(to),
                None => break,
            }
        }
        false
    };
    let mut contents: Vec<u32> = out_names.iter().map(|o| o.2).collect();
    for p in partials.iter().filter(|p| !unchanged(p)) {
        if let Some(i) = section_index(p, &places) {
            contents[i] = crate::merge::stronger_contents(contents[i], p.0.2);
        }
    }
    for (o, c) in out_names.iter_mut().zip(contents) {
        o.2 = (o.2 & !crate::merge::CONTENTS) | c;
    }
    // (`/GUARD`'s function table lists only what the image can execute,
    // and only that is aligned for it.)
    if !guard.functions.is_empty() {
        let executed = |p: &Partial| {
            section_index(p, &places).is_some_and(|i| {
                let (name, _, chars) = &out_names[i];
                crate::merge::attributes_given(config, name, *chars) & scn::MEM_EXECUTE != 0
            })
        };
        keep_executed(r, &mut guard, &chunks, &partials, &executed);
        let functions = guard.count(0);
        let table = |c: &u32| matches!(chunks[*c as usize].kind, ChunkKind::GuardTable(0));
        let has_table = |p: &Partial| p.0.1 == crate::guard::GROUPS[0] && p.1.iter().any(table);
        if let Some(p) = partials.iter().position(has_table) {
            for &c in &partials[p].1 {
                chunks[c as usize].size = functions * crate::guard::entry_size(&guard);
            }
            if functions == 0 {
                partials.remove(p);
            }
        }
    }
    let target_offsets = align_guard_targets(&guard, &mut chunks);
    let made_rank: Map<&[u8], usize> = plan
        .made
        .iter()
        .enumerate()
        .map(|(i, (n, _))| (n.as_slice(), i))
        .collect();
    // What `/SECTION` and `/DRIVER` make discardable or pageable, by the
    // section's name.
    let discardable = |name: &[u8], chars: u32| discardable_section(config, name, chars);
    let kept_in_memory = |name: &[u8]| kept_in_memory(config, name);
    // link.exe's order: what is never paged (a driver's sections, but the
    // pageable, or `/SECTION`'s `!P`), then the rest, then the resources,
    // then what is discardable (`/SECTION`'s `D` and a driver's `INIT`
    // too); within each, code, then uninitialized data, then initialized
    // data; within those,
    // the sections link.exe makes first (in `ORDER`'s order), then as the
    // link met them, then those the merges made.
    let rank = |name: &[u8],
                own: Option<u32>,
                chars: u32|
     -> (u32, u32, usize, (usize, usize), (bool, usize)) {
        let fixed = ORDER.iter().position(|o| *o == name).unwrap_or(ORDER.len());
        let first = match made_rank.get(name) {
            Some(&i) if !seen_name.contains_key(name) => (usize::MAX / 2, i),
            _ => seen_name
                .get(name)
                .or_else(|| seen_merged.get(name))
                .copied()
                .unwrap_or((usize::MAX, 0)),
        };
        // (The imports' own section before an object's read-only one.)
        let imports = name == b".idata" && own == Some(IMPORTS);
        let first_own = own
            .and_then(|c| seen_key.get(&(name.to_vec(), c)).copied())
            .unwrap_or(usize::MAX);
        let first_own = (!imports, first_own);
        let order = if discardable(name, chars) {
            3
        } else if name == b".rsrc" {
            2
        } else if kept_in_memory(name) {
            0
        } else {
            1
        };
        let kind = if chars & scn::CNT_CODE != 0 {
            0
        } else if chars & scn::CNT_UNINITIALIZED_DATA != 0 {
            1
        } else {
            2
        };
        (order, kind, fixed, first, first_own)
    };
    out_names.sort_by_key(|(n, k, c)| rank(n, *k, *c));
    let mut places = SectionPlaces::default();
    for (i, (name, own, _)) in out_names.iter().enumerate() {
        places.add(name, *own, i);
    }
    let mut sections: Vec<OutputSection> = out_names
        .into_iter()
        .map(|(name, _, characteristics)| OutputSection {
            characteristics: if name == b".idata" && !config.incremental_layout() {
                characteristics & !scn::MEM_WRITE
            } else {
                characteristics
            },
            name,
            chunks: Vec::new(),
            rva: 0,
            virtual_size: 0,
            raw_size: 0,
            file_offset: 0,
            groups: Vec::new(),
        })
        .collect();
    // Each output section's partial sections.
    let mut partials_of: Vec<Vec<&Partial>> = vec![Vec::new(); sections.len()];
    for p in &partials {
        partials_of[section_index(p, &places).unwrap_or(0)].push(p);
    }
    // The groups that went by link.exe's own merge of uninitialized data
    // to where .data goes (by their input names): after the rest.
    let tail_groups: turbonop_hash::Set<&[u8]> = match plan.bss_follows {
        Some(i) => {
            let without: Vec<(Vec<u8>, Vec<u8>)> = merges
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != i)
                .map(|(_, m)| m.clone())
                .collect();
            partials
                .iter()
                .filter(|p| p.0.0 != b".bss" && output_name(&p.0.1, &without) == b".bss")
                .map(|p| p.0.1.as_slice())
                .collect()
        }
        None => turbonop_hash::Set::default(),
    };
    for (s, mut mine) in sections.iter_mut().zip(partials_of) {
        // link.exe's order (as its COFF groups record it): every group
        // (input section name) by its name, the merged ones among the
        // section's own; except the imports': the address table
        // (`.idata$5`) first, the rest of `.idata$` last, after the
        // delay-load tables, then uninitialized data that went where .data
        // went.
        // (The export directory goes in below.)
        mine.sort_by(|a, b| {
            let rank = |p: &Partial| {
                let i = p.0.1.as_slice();
                if i == b".idata$5" {
                    0
                } else if tail_groups.contains(i) {
                    3
                } else if i.starts_with(b".idata$") {
                    4
                } else if i.starts_with(b".didat$") && (i != b".didat$5" || p.0.0 == b".didat") {
                    2
                } else {
                    1
                }
            };
            let (ia, ib) = (&a.0.1, &b.0.1);
            (rank(a), ia).cmp(&(rank(b), ib))
        });
        // The export directory, as link.exe places it: after the inputs'
        // groups, among the last ones by name (after .didat$, before
        // .idata$; after uninitialized data that went where .data went),
        // and its own .rdata$voltmd and
        // .rdata$zzzdbg then each go before the first group that sorts after
        // them: a DLL without imports or unwind data has .rdata, .edata,
        // .rdata$voltmd; with unwind data, .rdata, .rdata$voltmd,
        // .rdata$zzzdbg, .xdata, .edata.
        // (Not where a `/MERGE` put it: there it is a group as any.)
        if plan.exports_placed
            && let Some(e) = mine.iter().position(|p| p.0.1.as_slice() == b".edata")
        {
            let edata = mine.remove(e);
            let late =
                |p: &Partial| matches!(p.0.1.as_slice(), b".rdata$voltmd" | b".rdata$zzzdbg");
            let (late_groups, rest): (Vec<&Partial>, Vec<&Partial>) =
                mine.into_iter().partition(|p| late(p));
            let tail = |p: &Partial| {
                let i = p.0.1.as_slice();
                (i.starts_with(b".idata$") && i != b".idata$5") || i.starts_with(b".didat$")
            };
            // (Among the last groups by name: after .didat$, before .idata$.)
            let cut = rest
                .iter()
                .position(|p| tail(p) && p.0.1.as_slice() > b".edata".as_slice())
                .unwrap_or(rest.len());
            let mut order: Vec<&Partial> = rest[..cut].to_vec();
            order.push(edata);
            for g in late_groups {
                let at = order
                    .iter()
                    .position(|p| p.0.1 > g.0.1)
                    .unwrap_or(order.len());
                order.insert(at, g);
            }
            order.extend_from_slice(&rest[cut..]);
            mine = order;
        }
        s.groups = mine.iter().map(|p| (p.0.1.clone(), p.1.clone())).collect();
        // (In the groups' order: uninitialized data among the rest takes
        // room in the file too, as link.exe lays it out.)
        s.chunks = mine.iter().flat_map(|p| p.1.iter().copied()).collect();
    }
    // The COFF groups' list: each section's groups, each 8 bytes and its
    // name (NUL-terminated, to 4 bytes), after a 4-byte signature. Its
    // room is for every group something is in, empty or not (an
    // assembler's empty .gssep$x and .gsspr$y, whose sections aren't
    // written), as link.exe reserves it; only those not empty are listed.
    if let Some(c) = coff_groups {
        chunks[c as usize].size = 4 + sections
            .iter()
            .flat_map(|s| &s.groups)
            .filter(|(_, group)| group_is_there(&chunks, group))
            .map(|(name, _)| 8 + ((crate::n32(name.len()) + 1 + 3) & !3))
            .sum::<u32>();
    }
    // Empty sections aren't written (the loader refuses a section of no
    // size).
    sections.retain(|s| s.chunks.iter().any(|&c| chunks[c as usize].size > 0));
    // `/SECTION`'s attributes, every section of the name's, as link.exe sets
    // them.
    for s in &mut sections {
        s.characteristics = crate::merge::attributes_given(config, &s.name, s.characteristics);
    }
    // A driver's sections stay in memory (NOT_PAGED) but for its pageable
    // ones and what is discardable (unless `/SECTION` gives them `!P`); its
    // `INIT` is discardable, whatever `/SECTION` says (and stays in memory
    // if no input has one: the import tables' alone).
    if config.driver.is_some() {
        for s in &mut sections {
            if s.name == b"INIT" {
                s.characteristics |= scn::MEM_DISCARDABLE;
                if !plan.inputs.iter().any(|i| i.0 == b"INIT") {
                    s.characteristics |= scn::MEM_NOT_PAGED;
                }
            }
            if kept_in_memory(&s.name) && s.characteristics & scn::MEM_DISCARDABLE == 0 {
                s.characteristics |= scn::MEM_NOT_PAGED;
            }
        }
    }

    let section_align = config.section_alignment();
    let file_align = config.file_alignment();
    let is_64 = config.machine.is_none_or(crate::config::Machine::is_64);
    // The Rich header (its size depends on its checksum and on the room
    // the headers have), then the PE header.
    let rich_entries = if config.tool_version_info {
        crate::rich::entries(r, resources.as_ref())
    } else {
        Vec::new()
    };
    let key = crate::rich::key(&crate::dos_stub::stub(config), &rich_entries);
    let header_sections = sections.len() + usize::from(!config.fixed());
    let page_crossers = page_crossers(r, &chunks);
    let mut l = Layout {
        chunks,
        pointer,
        safe_seh,
        safe_seh_refused,
        page_crossers,
        target_offsets,
        sections,
        section_chunks,
        common_chunks,
        import_slots,
        thunk_chunks,
        delay_code,
        stubs,
        local_imports,
        dlls,
        directory_order,
        delay_first_loaded: delay_dlls
            .iter()
            .filter_map(|dll| delay_first_loaded.get(dll.name).copied())
            .collect(),
        delay_bound_mark: delay_dlls
            .iter()
            .map(|dll| {
                let first = delay_first_loaded.get(dll.name);
                u32::from(first.is_none_or(|&f| live.imports[f as usize]))
            })
            .collect(),
        delay_dlls,
        delay_slots,
        delay_tables,
        delay_name_offsets,
        folded,
        guard,
        headers_size: 0,
        is_64,
        padded: turbonop_hash::Set::default(),
        export_pads: Map::default(),
        group_starts: Map::default(),
        // (link.exe's default: 6 bytes on x64, 5 on x86.)
        slack: Room::default(),
        islands: Map::default(),
        thunks: Map::default(),
        thunks_of: Map::default(),
        header_room: 0,
        tail_room: 0,
        pins: None,
        function_pad: crate::hot_patch::padding(config),
        image_size: 0,
        file_size: 0,
        section_align,
        mapped_whole: config.is_mapped_whole(),
        aligned_sections: aligned_sections(config, section_align),
        file_align,
        name_offsets,
        dll_name_offsets,
        base_relocations: Vec::new(),
        exports,
        resources,
        rich: (rich_entries, key, 0),
        stub_size: crate::n32(crate::dos_stub::stub(config).len()),
        codeview_name: Vec::new(),
    };
    note("sections");
    if l.function_pad > 0 {
        // link.exe pads code with a function in it: a symbol, external or
        // static, whose type is a function's (an assembler's code has none).
        let mut functions = turbonop_hash::Set::<(u32, u32)>::default();
        for (f, file) in r.files.iter().enumerate() {
            if let FileKind::Object { object, .. } = &file.kind {
                for s in &object.symbols {
                    if let SymbolKind::Defined { section, value: 0 }
                    | SymbolKind::Local { section, value: 0 } = s.kind
                        && (s.ty >> 4) & 3 == 2
                    {
                        functions.insert((crate::n32(f), section));
                    }
                }
            }
        }
        for (i, c) in l.chunks.iter().enumerate() {
            let pad = match c.kind {
                ChunkKind::Input(f, s) => match &r.files[f as usize].kind {
                    FileKind::Object { object, .. } => {
                        object.sections[s as usize].characteristics & scn::MEM_EXECUTE != 0
                            && functions.contains(&(f, s))
                    }
                    FileKind::Import { .. } => false,
                },
                ChunkKind::Thunk(_) | ChunkKind::DelayThunk(_) | ChunkKind::TailMerge(_) => true,
                _ => false,
            };
            if pad {
                l.padded.insert(crate::n32(i));
            }
        }
    }
    // /EXPORTPADMIN: padding before each exported function's code (6 bytes
    // on x64 without a number, as /FUNCTIONPADMIN's), then its alignment.
    if let Some(n) = config.export_pad_min {
        let pad = match n {
            0 if is_64 => 6,
            0 => 5,
            n => n,
        };
        for e in config.exports.iter().filter(|e| !e.data) {
            let name = crate::exports::target(e);
            let Some(g) = r.names.get(name.as_bytes()) else {
                continue;
            };
            let Def::Section { file, section, .. } = r.globals[g as usize].def else {
                continue;
            };
            let FileKind::Object { object, .. } = &r.files[file as usize].kind else {
                continue;
            };
            let code = object
                .sections
                .get(section as usize)
                .is_some_and(|s| s.characteristics & scn::MEM_EXECUTE != 0);
            if let Some(&c) = l
                .section_chunks
                .get(file as usize)
                .and_then(|v| v.get(section as usize))
                .filter(|&&c| code && c != u32::MAX)
            {
                l.export_pads.insert(c, pad);
            }
        }
    }
    note("function padding");
    if config.incremental_layout() {
        l.slack = incremental_slack(
            &l,
            config.turbonop.slack.unwrap_or(DEFAULT_SLACK),
            config.turbonop.slack_in.as_deref(),
        );
        l.header_room = HEADER_ROOM;
        l.tail_room = config.turbonop.tail.unwrap_or(DEFAULT_TAIL);
    }
    note("slack");
    l.size_headers(header_sections);
    l.assign_addresses();
    if l.is_too_large() {
        return l;
    }
    // ARM64 with /OPT:NOLBR (/DEBUG's default): once the code is 32 KB or more (the reach of a
    // test-and-branch), link.exe leaves room after each piece of code for
    // a thunk (12 bytes) to each place outside it that it branches to,
    // and lays the image out again.
    if config.target_machine().is_arm64() && !config.long_branches_optimized() {
        let code: u32 = l
            .sections
            .iter()
            .filter(|s| s.characteristics & scn::CNT_CODE != 0)
            .fold(0, |sum: u32, s| sum.saturating_add(s.virtual_size));
        if code >= ISLANDS_FROM {
            l.islands = crate::write::Image::new(r, &l).branch_islands();
            if !l.islands.is_empty() {
                l.assign_addresses();
            }
        }
    }
    // ARM64: thunks for the branches out of reach.
    if config.target_machine().is_arm64() {
        range_thunks(r, &mut l);
    }
    note("addresses");
    l
}

impl Layout {
    /// The function table (`.pdata`): its section (by index), its RVA and
    /// its size. Its own section, or where `/MERGE` put its group.
    pub fn function_table(&self) -> Option<(usize, u32, u32)> {
        if let Some(i) = self.sections.iter().position(|s| s.name == b".pdata") {
            let s = &self.sections[i];
            return Some((i, s.rva, s.virtual_size));
        }
        self.sections.iter().enumerate().find_map(|(i, s)| {
            let (_, chunks) = s.groups.iter().find(|(g, _)| g == b".pdata")?;
            let mut chunks = chunks.iter().map(|&c| &self.chunks[c as usize]);
            let first = chunks.next()?;
            let end = chunks
                .map(|c| c.rva + c.size)
                .max()
                .unwrap_or(0)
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
