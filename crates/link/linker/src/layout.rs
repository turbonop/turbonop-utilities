//! What the image holds, and where: which sections stay (COMDATs chosen,
//! associative sections with theirs, `/OPT:REF`'s mark), the imports'
//! tables, the order of sections (input sections grouped by name, their
//! `$` suffixes sorted, `/MERGE`s applied, as `link.exe` orders them), and
//! every section's address.

use turbonop_coff_object::import_object::ImportType;
use turbonop_hash::Map;

use crate::config::{Config, PAGE, SectionAlign};
use crate::image_headers::{DEBUG_ENTRY, DELAY_LOAD_DESCRIPTOR, IMPORT_DESCRIPTOR};
use crate::object::{Selection, SymbolKind, scn};
use crate::resolve::{Def, FileKind, Resolved};
use turbonop_pe_image::debug_type;

/// A delay-loaded DLL's `__tailMerge_dll`, as link.exe writes it (x64): the
/// argument registers saved, `__delayLoadHelper2(descriptor, rax)` called
/// (rax: the import's slot), the registers restored, then a jump to what
/// it returned. The descriptor's displacement is at `TAIL_MERGE_DESCRIPTOR`,
/// the helper's at `TAIL_MERGE_HELPER` (each relative to the 4 bytes' end).
pub const TAIL_MERGE: [u8; 0x79] = [
    0x48, 0x89, 0x4C, 0x24, 0x08, // mov [rsp+8], rcx
    0x48, 0x89, 0x54, 0x24, 0x10, // mov [rsp+10h], rdx
    0x4C, 0x89, 0x44, 0x24, 0x18, // mov [rsp+18h], r8
    0x4C, 0x89, 0x4C, 0x24, 0x20, // mov [rsp+20h], r9
    0x48, 0x83, 0xEC, 0x68, // sub rsp, 68h
    0x66, 0x0F, 0x7F, 0x44, 0x24, 0x20, // movdqa [rsp+20h], xmm0
    0x66, 0x0F, 0x7F, 0x4C, 0x24, 0x30, // movdqa [rsp+30h], xmm1
    0x66, 0x0F, 0x7F, 0x54, 0x24, 0x40, // movdqa [rsp+40h], xmm2
    0x66, 0x0F, 0x7F, 0x5C, 0x24, 0x50, // movdqa [rsp+50h], xmm3
    0x48, 0x8B, 0xD0, // mov rdx, rax
    0x48, 0x8D, 0x0D, 0, 0, 0, 0, // lea rcx, [descriptor]
    0xE8, 0, 0, 0, 0, // call __delayLoadHelper2
    0x66, 0x0F, 0x6F, 0x44, 0x24, 0x20, // movdqa xmm0, [rsp+20h]
    0x66, 0x0F, 0x6F, 0x4C, 0x24, 0x30, // movdqa xmm1, [rsp+30h]
    0x66, 0x0F, 0x6F, 0x54, 0x24, 0x40, // movdqa xmm2, [rsp+40h]
    0x66, 0x0F, 0x6F, 0x5C, 0x24, 0x50, // movdqa xmm3, [rsp+50h]
    0x48, 0x8B, 0x4C, 0x24, 0x70, // mov rcx, [rsp+70h]
    0x48, 0x8B, 0x54, 0x24, 0x78, // mov rdx, [rsp+78h]
    0x4C, 0x8B, 0x84, 0x24, 0x80, 0, 0, 0, // mov r8, [rsp+80h]
    0x4C, 0x8B, 0x8C, 0x24, 0x88, 0, 0, 0, // mov r9, [rsp+88h]
    0x48, 0x83, 0xC4, 0x68, // add rsp, 68h
    0xEB, 0x00, // jmp $+2
    0xFF, 0xE0, // jmp rax
];
/// Where `TAIL_MERGE`'s descriptor displacement is.
pub const TAIL_MERGE_DESCRIPTOR: usize = 0x36;
/// Where `TAIL_MERGE`'s call displacement is.
pub const TAIL_MERGE_HELPER: usize = 0x3B;
/// How much of `TAIL_MERGE` its `.pdata` entry covers (all but `jmp rax`).
pub const TAIL_MERGE_FUNCTION: u32 = 0x77;
/// The tail merge's unwind data: a 0x18-byte prologue that allocates 0x68
/// bytes (`sub rsp, 68h`).
pub const TAIL_MERGE_UNWIND: [u8; 8] = [0x01, 0x18, 0x01, 0x00, 0x18, 0xC2, 0x00, 0x00];

/// x86's `__tailMerge_<dll>` (link.exe's, 0x11 bytes, packed): saves
/// `ecx` and `edx`, calls `___delayLoadHelper2@8` with the DLL's
/// descriptor's address and the slot's (`eax`, from the import's
/// `__imp_load_`), restores them and jumps to what the helper returned.
pub const X86_TAIL_MERGE: [u8; 0x11] = [
    0x51, // push ecx
    0x52, // push edx
    0x50, // push eax
    0x68, 0, 0, 0, 0, // push descriptor
    0xE8, 0, 0, 0, 0,    // call ___delayLoadHelper2@8
    0x5A, // pop edx
    0x59, // pop ecx
    0xFF, 0xE0, // jmp eax
];
/// Adds a chunk to an output section's piece (its name and
/// characteristics), to the chunks: its index.
type AddChunk<'a> = dyn FnMut(&'static [u8], u32, Chunk, &mut Vec<Chunk>) -> u32 + 'a;

/// Where `X86_TAIL_MERGE`'s descriptor's address is.
pub const X86_TAIL_MERGE_DESCRIPTOR: usize = 4;
/// Where `X86_TAIL_MERGE`'s call displacement is.
pub const X86_TAIL_MERGE_HELPER: usize = 9;

/// ARM64's `__tailMerge_<dll>` (link.exe's, 0x6C bytes): saves the
/// argument registers (x0-x8, q0-q7) in a 0xE0-byte frame, calls
/// `__delayLoadHelper2` with the DLL's descriptor (`adrp x0`; `add x0`;
/// `bl`, zeros here, at [`ARM64_TAIL_MERGE_DESCRIPTOR`]) and the slot
/// (x17, from the import's `__imp_load_`), restores them, and branches to
/// what the helper returned (`br x16`).
pub const ARM64_TAIL_MERGE: [u32; 27] = [
    0xA9B2_7BFD,
    0x9100_03FD,
    0xA901_07E0,
    0xA902_0FE2,
    0xA903_17E4,
    0xA904_1FE6,
    0xF900_2BE8,
    0xAD03_07E0,
    0xAD04_0FE2,
    0xAD05_17E4,
    0xAD06_1FE6,
    0xAA11_03E1,
    0x9000_0000,
    0x9100_0000,
    0x9400_0000,
    0xAA00_03F0,
    0xAD46_1FE6,
    0xAD45_17E4,
    0xAD44_0FE2,
    0xAD43_07E0,
    0xF940_2BE8,
    0xA944_1FE6,
    0xA943_17E4,
    0xA942_0FE2,
    0xA941_07E0,
    0xA8CE_7BFD,
    0xD61F_0200,
];
/// Where [`ARM64_TAIL_MERGE`]'s `adrp x0` (then `add x0`, `bl`) is.
pub const ARM64_TAIL_MERGE_DESCRIPTOR: usize = 0x30;
/// ARM64's tail merge's `.pdata` entry's packed unwind data (link.exe's: a
/// 0x6C-byte function, a 0xE0-byte frame with fp and lr saved, no
/// `.xdata`).
pub const ARM64_TAIL_MERGE_UNWIND: u32 = 0x0760_006D;

/// One piece of an output section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChunkKind {
    /// An input section: file, 0-based section.
    Input(u32, u32),
    /// Common data: the global.
    Common(u32),
    /// An import's thunk (`jmp [__imp_x]`): the import's file.
    Thunk(u32),
    /// The incremental layout's stubs (`jmp rel32`, five bytes each): what
    /// code and data refer to for each function, so that a relink that
    /// moves a function rewrites its stub alone (see [`Layout::stubs`]).
    Stubs,
    /// The import directory's entries (one per DLL).
    ImportDirectory,
    /// The import directory's null entry (`.idata$3`).
    NullImportDescriptor,
    /// A DLL's import lookup table: its index among the DLLs.
    ImportLookup(u32),
    /// A DLL's import address table.
    ImportAddresses(u32),
    /// The imports' hint/name entries and the DLLs' names.
    ImportNames,
    /// The base relocations.
    BaseRelocations,
    /// The export directory.
    Exports,
    /// The resources' directory (`.rsrc$01`).
    Resources,
    /// The resources' data (`.rsrc$02`, right after the directory).
    ResourceData,
    /// The debug directory (at the end of the `.rdata` group).
    DebugDirectory,
    /// A locally imported symbol's pointer (`__imp_x`, global `.0`).
    LocalImport(u32),
    /// The `coffgrp` debug data: every COFF group's address, size, name.
    CoffGroups,
    /// `/Brepro`'s debug data: its hash.
    Repro,
    /// `/DEBUG`'s CodeView record (`RSDS`: the PDB's GUID, age, path).
    CodeView,
    /// `/DEBUG`'s VC feature counts (how many objects were compiled how).
    VcFeature,
    /// The CET options' extended DLL characteristics (4 bytes).
    ExDllCharacteristics,
    /// The volatile metadata the load configuration points to (x64).
    VolatileMetadata,
    /// x86's SafeSEH table (`.rdata$sxdata`): the handlers' RVAs.
    SafeSehTable,
    /// A group whose every section /OPT:REF discarded: no bytes, but where
    /// it starts is aligned as they were (as link.exe keeps the group:
    /// guard_support.obj's 128-byte `.rdata$CastGuardVftablesA` puts the
    /// next group on 128 bytes).
    Empty,
    /// The delay-load directory (`.didat$2`): a descriptor per delay-loaded
    /// DLL.
    DelayDirectory,
    /// Its null descriptor (`.didat$3`).
    DelayNullDescriptor,
    /// A delay-loaded DLL's name table (`.didat$4`): its index among them.
    DelayNames(u32),
    /// The delay-loaded imports' hint/name entries (`.didat$6`).
    DelayHintNames,
    /// A delay-loaded DLL's bound address table (`.didat$7`, zeros).
    DelayBound(u32),
    /// The room link.exe leaves after the bound tables (zeros: 0x100 bytes
    /// and a tenth of the bound tables' size).
    DelayBoundRoom,
    /// A delay-loaded DLL's unload table (`.didat$8`, `/DELAY:UNLOAD`: a
    /// copy of its address table).
    DelayUnload(u32),
    /// A delay-loaded DLL's address table (`.didat$5`, in `.data`).
    DelayAddresses(u32),
    /// A delay-loaded DLL's name (in `.rdata`, where its first import loads).
    DelayDllName(u32),
    /// A delay-loaded DLL's module handle (`__hmod__dll`, in `.bss`).
    DelayHandle(u32),
    /// A delay-loaded DLL's `__tailMerge_dll`: saves the arguments, calls
    /// `__delayLoadHelper2` with the DLL's descriptor, jumps to the import.
    TailMerge(u32),
    /// The tail merge's unwind data (in `.xdata`).
    TailMergeUnwind(u32),
    /// The tail merge's `.pdata` entry.
    TailMergeFunction(u32),
    /// A delay-loaded import's `__imp_load_x`: `lea rax, [__imp_x]`, then a
    /// jump to its DLL's tail merge (the import's file).
    DelayThunk(u32),
    /// One of `/GUARD`'s tables (as `crate::resolve::GuardSymbol::Table` numbers them).
    GuardTable(u8),
}

/// A chunk placed.
#[derive(Clone, Copy, Debug)]
pub struct Chunk {
    /// What it is.
    pub kind: ChunkKind,
    /// Its alignment.
    pub align: u32,
    /// Its size.
    pub size: u32,
    /// Whether it has no contents in the file (uninitialized data).
    pub uninitialized: bool,
    /// Its address (relative to the image base), once laid out.
    pub rva: u32,
}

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
    /// guard targets in them to be on [`GUARD_TARGET_ALIGN`]: how far past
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
    /// code and data, in percent of its size (see [`tail_of`]).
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

/// The output section an input section's name goes to: the name without
/// its `$` suffix, through the `/MERGE`s (and the defaults
/// `link.exe` has: `.idata`, `.didat`, `.edata`, `.xdata`, `.00cfg` to
/// `.rdata`; `.bss` to `.data`).
fn output_name(name: &[u8], merges: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let base = match name.iter().position(|&b| b == b'$') {
        Some(p) => &name[..p],
        None => name,
    };
    let mut out = base.to_vec();
    // Merges chain (a=b, b=c); a cycle stops after as many steps as
    // there are merges.
    for _ in 0..=merges.len() {
        match merges.iter().find(|(from, _)| *from == out) {
            Some((_, to)) => out.clone_from(to),
            None => break,
        }
    }
    out
}

/// The output section an input section named `name` goes to in a link
/// with `config`.
pub(crate) fn output_section(name: &[u8], config: &Config) -> Vec<u8> {
    output_name(name, &crate::merge::usual(config))
}

/// Whether a section is one of `/GUARD`'s tables, as objects have them.
fn is_guard_table(name: &[u8]) -> bool {
    matches!(
        name,
        b".gfids$y" | b".gfids$x" | b".giats$y" | b".gljmp$y" | b".gehcont$y"
    )
}

/// Whether the objects' `/GUARD` tables are left in the image: with
/// `/GUARD:MEMCPY` alone, when nothing reads them. (link.exe 14.52's
/// omission: they tell the program nothing.)
fn guard_tables_left_in(config: &Config) -> bool {
    config.guard_memcpy && !config.guard_tables()
}

/// Sections that are never in the image: `/GUARD`'s tables, which the link
/// reads instead (unless they are left in), and the objects' debug
/// information: `.debug`, `.debug$S`...; DWARF's `.debug_info` and the like
/// are in it.
fn dropped(config: &Config, name: &[u8]) -> bool {
    matches!(name, b".chks64" | b".debug")
        || name.starts_with(b".debug$")
        || (is_guard_table(name) && !guard_tables_left_in(config))
}

/// The characteristics of `.bss`, which commons go in.
const COMMON_DATA: u32 = scn::CNT_UNINITIALIZED_DATA | scn::MEM_READ | scn::MEM_WRITE;

/// What a common of `size` bytes is aligned to: its size, up to 32 bytes.
fn common_alignment(size: u32) -> u32 {
    size.min(32).next_power_of_two()
}

/// What is live: input sections, commons, imports, thunks.
struct Live {
    sections: Vec<Vec<bool>>,
    commons: Vec<u32>,
    imports: Vec<bool>,
    thunks: Vec<bool>,
}

/// What [`mark`] walks: every file's sections, numbered one after another
/// (file `f`'s from `base[f]`); which can be in the image; each one's
/// associative sections (a list through `first_child` and
/// `next_sibling`); and the sections live whatever refers to them (all
/// but COMDATs, under /OPT:REF). The same for both of the layout's marks.
struct MarkGraph {
    base: Vec<usize>,
    eligible: Vec<bool>,
    first_child: Vec<u32>,
    next_sibling: Vec<u32>,
    frontier: Vec<u32>,
}

impl MarkGraph {
    /// `r`'s graph, file by file in parallel.
    fn new(r: &Resolved) -> MarkGraph {
        let gc = r.config.gc_sections();
        let n = r.files.len();
        let mut base = Vec::with_capacity(n + 1);
        let mut total = 0usize;
        for f in &r.files {
            base.push(total);
            if let FileKind::Object { object, .. } = &f.kind {
                total += object.sections.len();
            }
        }
        base.push(total);
        // (Made in place: each file's stretch of the arrays filled on
        // whichever core is free, its frontier beside it.)
        let mut eligible = vec![false; total];
        let mut first_child = vec![u32::MAX; total];
        let mut next_sibling = vec![u32::MAX; total];
        type Piece<'a> = (
            usize,
            &'a mut [bool],
            &'a mut [u32],
            &'a mut [u32],
            Vec<u32>,
        );
        let mut pieces: Vec<Piece<'_>> = Vec::with_capacity(n);
        {
            let (mut e, mut c, mut x) = (
                &mut eligible[..],
                &mut first_child[..],
                &mut next_sibling[..],
            );
            for f in 0..n {
                let len = base[f + 1] - base[f];
                let (e1, e2) = e.split_at_mut(len);
                let (c1, c2) = c.split_at_mut(len);
                let (x1, x2) = x.split_at_mut(len);
                pieces.push((f, e1, c1, x1, Vec::new()));
                (e, c, x) = (e2, c2, x2);
            }
        }
        let guard_left_in = guard_tables_left_in(&r.config);
        turbonop_par::for_each_chunk_mut(&mut pieces, 64, |part| {
            for (f, eligible, first_child, next_sibling, frontier) in part.iter_mut() {
                let f = *f;
                let FileKind::Object { object, kept, .. } = &r.files[f].kind else {
                    continue;
                };
                let m = object.sections.len();
                for (s, sec) in object.sections.iter().enumerate() {
                    if !kept[s] || !sec.is_image(object) || dropped(&r.config, sec.name(object)) {
                        continue;
                    }
                    let i = base[f] + s;
                    eligible[s] = true;
                    // (Even one of a function nothing refers to; not of
                    // one another object's copy replaced.)
                    if guard_left_in
                        && is_guard_table(sec.name(object))
                        && let Some(Selection::Associative(parent)) = sec.comdat
                    {
                        if kept.get(parent as usize) == Some(&true) {
                            frontier.push(crate::n32(i));
                        }
                        continue;
                    }
                    match sec.comdat {
                        Some(Selection::Associative(parent)) => {
                            let p = parent as usize;
                            if p < m {
                                next_sibling[s] = first_child[p];
                                first_child[p] = crate::n32(i);
                            }
                        }
                        Some(_) if gc => {}
                        _ => frontier.push(crate::n32(i)),
                    }
                }
            }
        });
        let frontier: Vec<u32> = pieces.into_iter().flat_map(|p| p.4).collect();
        MarkGraph {
            base,
            eligible,
            first_child,
            next_sibling,
            frontier,
        }
    }
}

/// Marks what the image keeps: every kept non-COMDAT section and what
/// it refers to (with `/OPT:REF`, COMDATs only if something live refers
/// to them; without, every kept one), associative sections with theirs.
///
/// Breadth first, on every core: each step's sections are split across
/// the threads, and a section is claimed by the first thread to flag it,
/// so each is visited once. What is live is a set, the same whatever the
/// threads' order.
fn mark(r: &Resolved, graph: &MarkGraph, roots: &[u32], folded: &crate::icf::Folds) -> Live {
    use std::sync::atomic::{AtomicBool, Ordering};
    let gc = r.config.gc_sections();
    let n = r.files.len();
    let started = std::time::Instant::now();
    let base = &graph.base;
    let total = base[n];
    let (first_child, next_sibling) = (&graph.first_child, &graph.next_sibling);
    let mut frontier = graph.frontier.clone();
    // A folded section's references are its leader's (and it is never
    // live itself).
    let mut eligible = std::borrow::Cow::Borrowed(&graph.eligible[..]);
    let mut redirect: Vec<u32> = Vec::new();
    if !folded.is_empty() {
        redirect = (0..crate::n32(total)).collect();
        let e = eligible.to_mut();
        for ((f, s), (lf, ls)) in folded.iter() {
            let i = base[f as usize] + s as usize;
            redirect[i] = crate::n32(base[lf as usize] + ls as usize);
            e[i] = false;
        }
    }
    let redirect = |i: usize| redirect.get(i).map_or(i, |&t| t as usize);
    let live: Vec<AtomicBool> = (0..total).map(|_| AtomicBool::new(false)).collect();
    let imports: Vec<AtomicBool> = (0..n).map(|_| AtomicBool::new(false)).collect();
    let thunks: Vec<AtomicBool> = (0..n).map(|_| AtomicBool::new(false)).collect();
    // Section `i`'s file, by its number.
    let file_of = |i: usize| base.partition_point(|&b| b <= i) - 1;
    // Claims section `i` if it can be in the image and isn't yet live.
    // (Read first: most are live already, and a read leaves the line
    // shared where a swap takes it from every other core: a section
    // everything refers to was taken back and forth by all of them.)
    let claim = |i: usize| {
        let i = redirect(i);
        eligible[i] && !live[i].load(Ordering::Relaxed) && !live[i].swap(true, Ordering::Relaxed)
    };
    // Sets `flag` (read first, as `claim`).
    let set = |flag: &AtomicBool| {
        if !flag.load(Ordering::Relaxed) {
            flag.store(true, Ordering::Relaxed);
        }
    };
    // What global `g` keeps: a section (pushed to `next` if newly
    // claimed), a common, an import.
    // (A delay-loaded import keeps the helper that its DLL's tail merge
    // calls.)
    let helper = (!r.config.delay_load.is_empty())
        .then(|| r.names.get(r.config.target_machine().delay_load_helper()))
        .flatten();
    let helper_of = |f: u32| {
        helper.filter(|_| {
            matches!(
                r.files[f as usize].kind,
                FileKind::Import { delay: true, .. }
            )
        })
    };
    let global = |g: u32, next: &mut Vec<u32>, commons: &mut Vec<u32>| {
        let (mut g, mut helped) = (g, false);
        loop {
            g = r.definition(g);
            match r.globals[g as usize].def {
                // (A locally imported symbol's pointer keeps what it
                // points to, whose name is shorter: they end.)
                Def::LocalImport(t) => g = t,
                Def::Section { file, section, .. } => {
                    let i = redirect(base[file as usize] + section as usize);
                    if claim(i) {
                        next.push(crate::n32(i));
                    }
                    return;
                }
                Def::Common { .. } => {
                    commons.push(g);
                    return;
                }
                Def::ImportAddress(f) => {
                    set(&imports[f as usize]);
                    match helper_of(f).filter(|_| !helped) {
                        Some(h) => (g, helped) = (h, true),
                        None => return,
                    }
                }
                Def::ImportThunk(f) => {
                    set(&imports[f as usize]);
                    set(&thunks[f as usize]);
                    match helper_of(f).filter(|_| !helped) {
                        Some(h) => (g, helped) = (h, true),
                        None => return,
                    }
                }
                _ => return,
            }
        }
    };
    let mut commons = Vec::new();
    let setup = started.elapsed();
    frontier.retain(|&i| claim(i as usize));
    for &g in roots {
        global(g, &mut frontier, &mut commons);
    }
    // Every section reachable from the frontier, by whichever thread is
    // free (no steps to wait at: see turbonop_par::traverse).
    let parallel = total >= 4096;
    let found = turbonop_par::traverse(frontier, parallel, Vec::new, |i, more, commons| {
        let i = i as usize;
        let f = file_of(i);
        let s = i - base[f];
        let mut c = first_child[i];
        while c != u32::MAX {
            if claim(c as usize) {
                more.push(crate::n32(redirect(c as usize)));
            }
            c = next_sibling[c as usize];
        }
        let FileKind::Object {
            object, globals, ..
        } = &r.files[f].kind
        else {
            return;
        };
        for rel in object.sections[s].relocations(object) {
            let k = rel.symbol_table_index.get() as usize;
            match globals.get(k) {
                Some(&g) if g != crate::resolve::NONE => global(g, more, commons),
                _ => {
                    if let Some(sym) = object.symbols.get(k)
                        && let SymbolKind::Local { section, .. } = sym.kind
                    {
                        let t = redirect(base[f] + section as usize);
                        if claim(t) {
                            more.push(crate::n32(t));
                        }
                    }
                }
            }
        }
    });
    for c in found {
        commons.extend(c);
    }
    if r.config.time {
        eprintln!(
            "turbonop-link:     mark: setup {:.3} ms, traversal {:.3} ms, {total} sections",
            setup.as_secs_f64() * 1e3,
            (started.elapsed() - setup).as_secs_f64() * 1e3
        );
    }
    // Commons go at the end of .bss, by the first file that defines each
    // (link.exe allocates them module by module): the command line's, then
    // each library's, the last loaded first in each (LIBCMT's
    // ucrt_detection.obj's __scrt_ucrt_dll_is_in_use before
    // dyn_tls_dtor.obj's __dyn_tls_dtor_callback before dyn_tls_init.obj's
    // __dyn_tls_init_callback); one file's from its last symbol to its
    // first. The code generated for /GL objects joins the link last, and so
    // do its commons.
    let owner = |g: u32| -> (u32, u32) {
        let Def::Common { file, .. } = r.globals[g as usize].def else {
            return (0, 0);
        };
        if r.files[file as usize].name == crate::resolve::LTCG_FILE {
            return (u32::MAX, 0);
        }
        match r.files[file as usize].library {
            None => (0, u32::MAX - file),
            Some(lib) => (lib + 1, u32::MAX - file),
        }
    };
    // (Without /OPT:REF, every common, referenced or not, as link.exe
    // keeps them.)
    if !gc {
        commons.extend(
            (r.commons.iter().copied())
                .filter(|&g| matches!(r.globals[g as usize].def, Def::Common { .. })),
        );
    }
    // (Each one's place among its file's symbols.)
    let mut symbol_of: Map<u32, usize> = Map::default();
    let mut definers: Vec<u32> = commons
        .iter()
        .filter_map(|&g| match r.globals[g as usize].def {
            Def::Common { file, .. } => Some(file),
            _ => None,
        })
        .collect();
    definers.sort_unstable();
    definers.dedup();
    for f in definers {
        let FileKind::Object {
            object, globals, ..
        } = &r.files[f as usize].kind
        else {
            continue;
        };
        for (i, (s, &g)) in object.symbols.iter().zip(globals.iter()).enumerate() {
            if matches!(s.kind, SymbolKind::Common(_))
                && matches!(r.globals.get(g as usize), Some(g) if matches!(g.def, Def::Common { file, .. } if file == f))
            {
                symbol_of.insert(g, i);
            }
        }
    }
    commons.sort_unstable_by_key(|g| (owner(*g), std::cmp::Reverse(symbol_of.get(g)), *g));
    commons.dedup();
    let sections = turbonop_par::map_range(n, 256, |f| {
        (base[f]..base[f + 1])
            .map(|i| live[i].load(Ordering::Relaxed))
            .collect()
    });
    let mut live = Live {
        sections,
        commons,
        imports: imports.iter().map(|b| b.load(Ordering::Relaxed)).collect(),
        thunks: thunks.iter().map(|b| b.load(Ordering::Relaxed)).collect(),
    };
    // Without /OPT:REF, link.exe keeps every loaded import, and a thunk for
    // each loaded function import, referenced or not.
    if !gc {
        for (f, file) in r.files.iter().enumerate() {
            if let FileKind::Import { thunk, .. } = &file.kind {
                live.imports[f] = true;
                live.thunks[f] |= thunk.is_some();
            }
        }
    }
    live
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
    target: (u32, u32),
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
fn range_thunks(r: &Resolved, l: &mut Layout) {
    let image = crate::write::Image::new(r, l);
    let found = image.branches();
    drop(image);
    if found.is_empty() {
        return;
    }
    // Where each target is: its chunk and its offset in it.
    let mut starts: Vec<(u32, u32)> = l
        .chunks
        .iter()
        .enumerate()
        .filter(|(_, c)| c.size > 0)
        .map(|(i, c)| (c.rva, crate::n32(i)))
        .collect();
    starts.sort_unstable();
    let place = |rva: u32| -> Option<(u32, u32)> {
        let i = starts.partition_point(|&(s, _)| s <= rva).checked_sub(1)?;
        let (s, c) = starts[i];
        Some((c, rva - s))
    };
    let mut branches: Map<u32, Vec<Branch>> = Map::default();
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
    let reaches = |from: u32, to: u32, b: &Branch| {
        if to >= from {
            to - from <= b.forward
        } else {
            from - to <= b.back
        }
    };
    // (Each piece's branches out of reach: their targets, distinct, in
    // order, and the farthest forward their island may end.)
    let out_of_reach =
        |l: &Layout, c: u32, rva_of: &dyn Fn(u32) -> u32| -> (Vec<(u32, u32)>, u32) {
            let mut targets: Vec<(u32, u32)> = Vec::new();
            let mut deadline = u32::MAX;
            let start = l.chunks[c as usize].rva;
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
        let rvas: Vec<u32> = l.chunks.iter().map(|c| c.rva).collect();
        let rva_of = |c: u32| rvas[c as usize];
        let callers: Vec<u32> = branches.keys().copied().collect();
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
    let mut previous: Vec<u32> = l.chunks.iter().map(|c| c.rva).collect();
    for _ in 0..8 {
        l.islands.clear();
        l.thunks.clear();
        l.thunks_of.clear();
        l.assign_addresses();
        for &si in &code_sections {
            let chunks = l.sections[si].chunks.clone();
            let index: Map<u32, usize> = chunks.iter().enumerate().map(|(i, &c)| (c, i)).collect();
            let mut pending: Vec<(u32, Vec<(u32, u32)>)> = Vec::new();
            let mut deadline = u32::MAX;
            let mut i = 0;
            while i < chunks.len() {
                let c = chunks[i];
                // (A target not yet passed: where the last layout had it,
                // moved as this piece has.)
                let moved = l.chunks[c as usize].rva.wrapping_sub(previous[c as usize]);
                let rva_of = |t: u32| match index.get(&t) {
                    Some(&k) if k > i => previous[t as usize].wrapping_add(moved),
                    _ => l.chunks[t as usize].rva,
                };
                let (mine, mine_deadline) = out_of_reach(l, c, &rva_of);
                if !pending.is_empty() {
                    let mut all: Vec<(u32, u32)> = pending
                        .iter()
                        .flat_map(|(_, t)| t.iter().copied())
                        .collect();
                    all.extend(mine.iter().copied());
                    all.sort_unstable();
                    all.dedup();
                    let chunk = &l.chunks[c as usize];
                    let end = chunk.rva + chunk.size + 12 * crate::n32(all.len());
                    if end > deadline {
                        island(l, chunks[i - 1], &mut pending);
                        deadline = u32::MAX;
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
        let now: Vec<u32> = l.chunks.iter().map(|c| c.rva).collect();
        if now == previous {
            break;
        }
        previous = now;
    }
}

/// An island after chunk `after` for the pending pieces' thunks: their
/// targets once each, the latest piece's first.
fn island(l: &mut Layout, after: u32, pending: &mut Vec<(u32, Vec<(u32, u32)>)>) {
    let mut targets: Vec<(u32, u32)> = Vec::new();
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
const ISLANDS_FROM: u32 = 0x8000;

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

/// A relink's pins: where the last link put what this one keeps in place
/// (see [`Layout::pin`]).
#[derive(Clone, Debug, Default)]
pub struct Pins {
    /// Each pinned chunk's RVA.
    pub at: Map<u32, u32>,
    /// The last link's sections (but `.reloc`), in order: name,
    /// characteristics, RVA, virtual size, file offset.
    pub sections: Vec<(Vec<u8>, u32, u32, u32, u32)>,
}

/// An overflow section's name, by its characteristics: where a relink puts
/// what no longer fits its place.
fn overflow_name(chars: u32) -> &'static [u8] {
    if chars & scn::MEM_EXECUTE != 0 {
        b".ovtext"
    } else if chars & scn::CNT_UNINITIALIZED_DATA != 0 {
        b".ovbss"
    } else if chars & scn::MEM_WRITE != 0 {
        b".ovdata"
    } else {
        b".ovrdata"
    }
}

/// The incremental layout's room after a contribution, by default: as
/// link.exe's measured, about a fifth of its size. (An option to measure:
/// `/TURBONOP:slack=N`.)
const DEFAULT_SLACK: u32 = 20;

/// The incremental layout's room at the end of each section of plain code
/// and data, by default, in percent of its size (the user's: up to 10% is
/// fine; image size matters little in a debug build).
const DEFAULT_TAIL: u32 = 10;

/// The room at the end of a section named `name` of `size` bytes in the
/// incremental layout (`incremental`; `percent` of its size): plain code
/// and data's, and `.pdata`'s (a patch's new entries); none in a full
/// link's.
fn tail_of(incremental: bool, percent: u32, name: &[u8], size: u32) -> u32 {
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

impl Layout {
    /// Section `i`'s virtual size as its header gives it: its own, but in
    /// the incremental layout as far as the next section, the room at its
    /// end too (the loader takes an image whose sections leave a gap in
    /// its addresses for none).
    pub fn header_virtual_size(&self, i: usize) -> u32 {
        let s = &self.sections[i];
        match self.sections.get(i + 1) {
            Some(next) if self.header_room > 0 => s.virtual_size.max(next.rva - s.rva),
            _ => s.virtual_size,
        }
    }
}

/// The incremental layout's room for more section headers: about a page's
/// worth (see [`Layout::header_room`]).
const HEADER_ROOM: u32 = 100;

/// The room after each contribution of plain code and data, `percent` of
/// its size (see [`Layout::slack`]). Not after what the image reads as
/// one table: initializer and TLS-callback lists (a zero ends the
/// callbacks), the TLS template (each variable's offset is in code), the
/// imports, unwind and exception data, guard and debug data, resources.
fn incremental_slack(l: &Layout, percent: u32, groups: Option<&[String]>) -> Room {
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

/// The least room after a contribution of uninitialized data in the
/// incremental layout.
const UNINITIALIZED_ROOM: u32 = 16;

/// The null slots after each DLL's import lookup and address entries in
/// the incremental layout: imports a patch may add to the DLL.
const IMPORT_ROOM: usize = 16;

/// The attributes of the import tables while the link puts its sections
/// together. (In a section of their own, its header says read-only.)
const IMPORTS: u32 = scn::CNT_INITIALIZED_DATA | scn::MEM_READ | scn::MEM_WRITE;

/// The room after the import names in the incremental layout, in bytes:
/// added imports' hint/name entries.
const IMPORT_NAMES_ROOM: u32 = 1024;

/// The least room at the TLS template's end in the incremental layout:
/// a few variables' worth.
const TLS_ROOM: u32 = 64;

/// What control-flow guard's targets are aligned to: it checks a call's
/// target by the 16 bytes it starts.
const GUARD_TARGET_ALIGN: u32 = 16;

/// The largest image: 2 GB.
pub const LARGEST_IMAGE: u32 = 1 << 31;

/// Leaves in `guard`'s function table those in sections the image can
/// execute: `executed` says whether a partial section's output section is
/// (its attributes the inputs', a merge's or `/SECTION`'s).
///
/// On every core: a large program has many targets, each in an object's
/// section, whose characteristics are all that's looked at unless code
/// went where nothing is executed.
fn keep_executed(
    r: &Resolved,
    guard: &mut crate::guard::Tables,
    chunks: &[Chunk],
    partials: &[Partial],
    executed: &dyn Fn(&Partial) -> bool,
) {
    let x86 = r.config.target_machine().is_x86();
    let functions = &guard.functions;
    let not: turbonop_hash::Set<(&[u8], u32)> = partials
        .iter()
        .filter(|p| !executed(p))
        .map(|p| (p.0.1.as_slice(), p.0.2))
        .collect();
    // (What the linker makes that a table lists, its thunks, is in .text.)
    const CODE: u32 = scn::CNT_CODE | scn::MEM_EXECUTE | scn::MEM_READ;
    let is_code_kept = !not.iter().any(|(_, c)| c & scn::MEM_EXECUTE != 0);
    let is_executed = |p: &crate::guard::Place| {
        let crate::guard::Place::Chunk(c, _) = *p else {
            return true;
        };
        let key = match chunks[c as usize].kind {
            ChunkKind::Input(f, s) => match &r.files[f as usize].kind {
                FileKind::Object { object, .. } => {
                    let section = &object.sections[s as usize];
                    let c = section.characteristics;
                    if is_code_kept && c & scn::MEM_EXECUTE != 0 {
                        return true;
                    }
                    let name = section.name(object);
                    (name, crate::merge::output_characteristics(name, c, x86))
                }
                _ => return true,
            },
            _ => (b".text".as_slice(), CODE),
        };
        !not.contains(&key)
    };
    const STRETCH: usize = 1 << 12;
    let stretch = |i: usize| &functions[i * STRETCH..functions.len().min((i + 1) * STRETCH)];
    let all = turbonop_par::map_range(functions.len().div_ceil(STRETCH), 1, |i| {
        stretch(i).iter().all(is_executed)
    });
    if all.contains(&false) {
        guard.functions = turbonop_par::kept(functions, |i| is_executed(&functions[i]));
    }
}

/// Aligns the sections (and import thunks) with guard targets in them, as
/// link.exe does: for all of one's targets to be on [`GUARD_TARGET_ALIGN`],
/// if one place does it for all and its own alignment allows that. (A
/// compiler aligns the functions in a section of several itself.) A target
/// at its start is a matter of its alignment; for others, how far past
/// [`GUARD_TARGET_ALIGN`] they are, by chunk.
fn align_guard_targets(guard: &crate::guard::Tables, chunks: &mut [Chunk]) -> Map<u32, u32> {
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
fn page_crossers(r: &Resolved, chunks: &[Chunk]) -> Map<u32, Vec<(u32, u32)>> {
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
fn uncrossed(base: u32, mut at: u32, align: u32, places: &[(u32, u32)]) -> u32 {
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
pub(crate) fn group_is_there(chunks: &[Chunk], group: &[u32]) -> bool {
    group
        .iter()
        .any(|&c| chunks[c as usize].kind != ChunkKind::Empty)
}

pub(crate) fn align_up(v: u32, a: u32) -> u32 {
    v.div_ceil(a.max(1)).saturating_mul(a.max(1))
}

/// Whether section `name` (of characteristics `chars`, as its inputs
/// have them) is discardable in the image: by its inputs, `/SECTION`'s
/// `D` (or `!D`), or, a driver's `INIT`.
fn discardable_section(config: &crate::config::Config, name: &[u8], chars: u32) -> bool {
    if config.driver.is_some() && name == b"INIT" {
        return true;
    }
    let mut discardable = chars & scn::MEM_DISCARDABLE != 0;
    for a in config.sections.iter().filter(|a| a.name.as_bytes() == name) {
        if a.set & scn::MEM_DISCARDABLE != 0 {
            discardable = true;
        }
        if a.clear & scn::MEM_DISCARDABLE != 0 {
            discardable = false;
        }
    }
    discardable
}

/// The sections `/SECTION` aligns to more than the others.
fn aligned_sections(config: &Config, section_align: u32) -> Vec<(Vec<u8>, u32)> {
    let mut aligned = Vec::new();
    for s in &config.sections {
        if let Some(SectionAlign::To(align)) = s.align
            && align > section_align
        {
            aligned.push((s.name.clone().into_bytes(), align));
        }
    }
    aligned
}

/// Whether section `name` is never paged: `/SECTION` gives it `!P`, or it
/// is a driver's, but for those named `PAGE...` (in that case) and the
/// export directory.
fn kept_in_memory(config: &crate::config::Config, name: &[u8]) -> bool {
    config
        .sections
        .iter()
        .any(|a| a.not_paged && a.name.as_bytes() == name)
        || config.driver.is_some() && !name.starts_with(b"PAGE") && name != b".edata"
}

impl Layout {
    /// Sizes the headers for `header_sections` section headers: the Rich
    /// header (its padding depends on the room the headers have), the PE
    /// header after it.
    fn size_headers(&mut self, header_sections: usize) {
        let (entries, key, _) = &self.rich;
        let pe = if entries.is_empty() {
            self.stub_size
        } else {
            let padding = crate::rich::padding(
                *key,
                self.stub_size,
                entries.len(),
                header_sections,
                self.is_64,
                self.file_align,
            );
            crate::rich::pe_offset(self.stub_size, entries.len(), padding)
        };
        self.rich.2 = pe;
        let headers = pe
            + crate::n32(crate::image_headers::headers_size(
                self.is_64,
                header_sections + self.header_room as usize,
            ));
        self.headers_size = align_up(headers, self.file_align);
    }

    /// Pins a relink's layout to the last link's (`pins`): each output
    /// section where it was, each pinned chunk where it was; the sections
    /// the last link added for what overflowed, again; `.pdata` packed in
    /// its section again (it is sorted whole); and what isn't pinned (a
    /// contribution new, or grown past its room) moved to overflow sections
    /// appended after them, by kind. Lays the image out again. An error
    /// (and nothing changed) if a chunk that can't move isn't pinned.
    pub fn pin(&mut self, pins: Pins) -> Result<(), String> {
        // The last link's sections, in order, matched by name (base, then
        // overflow): each section's chunks that stay, and what moves.
        let in_section = |rva: u32| {
            pins.sections
                .iter()
                .position(|s| rva >= s.2 && rva < s.2.saturating_add(s.3.max(1)))
        };
        let mut kept: Vec<Vec<u32>> = vec![Vec::new(); pins.sections.len()];
        let mut moved: Vec<(u32, u32)> = Vec::new();
        for s in &self.sections {
            let pdata = s.name == b".pdata";
            let Some(home) = pins.sections.iter().position(|p| p.0 == s.name) else {
                return Err(format!("{} is new", String::from_utf8_lossy(&s.name)));
            };
            for &c in &s.chunks {
                match pins.at.get(&c) {
                    _ if pdata => kept[home].push(c),
                    Some(&rva) => match in_section(rva) {
                        Some(i) => kept[i].push(c),
                        None => return Err(format!("chunk {c} pinned outside every section")),
                    },
                    None if self.slack.has(c) => moved.push((c, s.characteristics)),
                    None => {
                        return Err(format!(
                            "a chunk of {} can't move",
                            String::from_utf8_lossy(&s.name)
                        ));
                    }
                }
            }
        }
        // The sections: the last link's (base and overflow), then new
        // overflow sections, one per kind, in the order first needed.
        let old = std::mem::take(&mut self.sections);
        let mut sections: Vec<OutputSection> = pins
            .sections
            .iter()
            .zip(kept)
            .map(|((name, chars, ..), chunks)| {
                let base = old.iter().find(|s| &s.name == name);
                OutputSection {
                    name: name.clone(),
                    characteristics: base.map_or(*chars, |b| b.characteristics),
                    chunks,
                    rva: 0,
                    virtual_size: 0,
                    raw_size: 0,
                    file_offset: 0,
                    groups: base.map_or_else(Vec::new, |b| b.groups.clone()),
                }
            })
            .collect();
        // (Within a section, the chunks by address: the pinned ones'.)
        for s in &mut sections {
            if s.name != b".pdata" {
                s.chunks
                    .sort_by_key(|c| pins.at.get(c).copied().unwrap_or(u32::MAX));
            }
        }
        let first_new = sections.len();
        for (c, chars) in moved {
            let name = overflow_name(chars);
            match sections[first_new..].iter_mut().find(|s| s.name == name) {
                Some(s) => s.chunks.push(c),
                None => sections.push(OutputSection {
                    name: name.to_vec(),
                    characteristics: chars,
                    chunks: vec![c],
                    rva: 0,
                    virtual_size: 0,
                    raw_size: 0,
                    file_offset: 0,
                    groups: Vec::new(),
                }),
            }
        }
        self.sections = sections;
        self.pins = Some(pins);
        self.assign_addresses();
        Ok(())
    }

    /// [`Layout::assign_addresses`], pinned (see [`Layout::pin`]): the
    /// last link's sections where they were, their pinned chunks where they
    /// were, `.pdata` packed; the rest after them, as a full link places
    /// them. File offsets follow one another.
    fn assign_pinned(&mut self) {
        let Some(pins) = self.pins.take() else {
            return;
        };
        let mut rva = align_up(self.headers_size, self.section_align);
        let mut file = self.headers_size;
        for (i, s) in self.sections.iter_mut().enumerate() {
            let last = pins.sections.get(i).filter(|p| p.0 == s.name);
            s.rva = last.map_or(rva, |p| p.2);
            // (Where it was in the file, unless what precedes it now needs
            // more: then after it, as a full link places it. One that had
            // nothing in the file, none.)
            s.file_offset = last.filter(|p| p.4 != 0).map_or(file, |p| p.4.max(file));
            file = s.file_offset;
            let mut at = 0u32;
            // (A pinned section keeps its size, but `.pdata`, packed, whose
            // size its data directory gives: no zero entries.)
            let mut end = last.filter(|_| s.name != b".pdata").map_or(0, |p| p.3);
            let mut init_end = 0u32;
            for &c in &s.chunks {
                let chunk = &mut self.chunks[c as usize];
                let room = self.slack.of(c);
                match pins.at.get(&c) {
                    Some(&pinned) if s.name != b".pdata" => chunk.rva = pinned,
                    _ => {
                        at = align_up(at, chunk.align);
                        if let Some(places) = self.page_crossers.get(&c) {
                            at = uncrossed(s.rva, at, chunk.align, places);
                        }
                        chunk.rva = s.rva.saturating_add(at);
                        at = at.saturating_add(chunk.size).saturating_add(room);
                    }
                }
                let to = (chunk.rva - s.rva)
                    .saturating_add(chunk.size)
                    .saturating_add(room);
                end = end.max(to);
                if !chunk.uninitialized {
                    init_end = init_end.max(to);
                }
            }
            s.virtual_size = end.max(at);
            // (The room at its end again, as the full link's: as far as the
            // next section, where it's pinned, allows.)
            let room = tail_of(true, self.tail_room, &s.name, s.virtual_size);
            let in_file = if init_end >= s.virtual_size && init_end > 0 {
                room
            } else {
                0
            };
            let mut raw = align_up(init_end.saturating_add(in_file), self.section_align);
            if let Some(next) = pins
                .sections
                .get(i + 1)
                .filter(|p| p.4 != 0 && s.file_offset != 0)
            {
                raw = raw
                    .min(next.4.saturating_sub(s.file_offset))
                    .max(align_up(init_end, self.section_align));
            }
            s.raw_size = raw;
            if s.raw_size == 0 {
                s.file_offset = 0;
            }
            file = file.saturating_add(s.raw_size);
            rva = align_up(
                s.rva
                    .saturating_add(s.virtual_size.saturating_add(room).max(1)),
                self.section_align,
            );
        }
        self.image_size = rva;
        self.file_size = file;
        self.pins = Some(pins);
    }

    /// What sections' addresses are multiples of: the larger of their two
    /// alignments, so `/FILEALIGN:8192` puts them 8192 bytes apart in
    /// memory too.
    fn address_align(&self) -> u32 {
        self.section_align.max(self.file_align)
    }

    /// Whether the image is larger than one can be (link.exe's limit, on
    /// every machine).
    pub fn is_too_large(&self) -> bool {
        self.image_size > LARGEST_IMAGE
    }

    /// Gives every section and chunk its address and file offset. (What
    /// has no room in 32 bits is at the last address there is: the image is
    /// then too large.)
    pub fn assign_addresses(&mut self) {
        if self.pins.is_some() {
            self.assign_pinned();
            return;
        }
        let address_align = self.address_align();
        let mut rva = align_up(self.headers_size, address_align);
        let mut file = self.headers_size;
        let (incremental, percent) = (self.header_room > 0, self.tail_room);
        for s in &mut self.sections {
            // (The last given counts.)
            let mut own = self.aligned_sections.iter().rev();
            if let Some((_, align)) = own.find(|(name, _)| *name == s.name) {
                rva = align_up(rva, *align);
            }
            s.rva = rva;
            s.file_offset = file;
            let mut at = 0u32;
            let mut init_end = 0u32;
            // Each group starts at the largest alignment of its chunks (as
            // link.exe places them: utility.obj's 8-byte .bss starts .bss on
            // 16 bytes when another .bss in the group wants 16).
            let mut group_start: Map<u32, u32> = Map::default();
            // (The thread-local template, .tls and .tls$*, starts at its
            // largest alignment, as link.exe places it: /Z7 clang's 8-byte
            // .tls (_tls_start) on 16 bytes when merged into .rdata after an
            // 8-byte .rtc$TZZ; its other groups as any, .tls$ZZZ on 8.)
            let template = |name: &[u8]| name == b".tls" || name.starts_with(b".tls$");
            let largest = |chunks: &[u32]| {
                chunks
                    .iter()
                    .map(|&c| self.chunks[c as usize].align)
                    .max()
                    .unwrap_or(1)
            };
            let tls_align = s
                .groups
                .iter()
                .filter(|(name, _)| template(name))
                .map(|(_, chunks)| largest(chunks))
                .max()
                .unwrap_or(1);
            let mut template_started = false;
            for (name, chunks) in &s.groups {
                if let Some(&first) = chunks.first() {
                    let mut align = largest(chunks);
                    if template(name) && !template_started {
                        template_started = true;
                        align = align.max(tls_align);
                    }
                    group_start.insert(first, align);
                }
            }
            // With /FUNCTIONPADMIN, padding before each piece of code (a
            // function, a funclet, an import thunk), then its alignment.
            for &c in &s.chunks {
                let group_align = group_start.get(&c).copied().unwrap_or(1);
                let pad = if self.padded.contains(&c) {
                    self.function_pad
                } else {
                    0
                }
                .max(self.export_pads.get(&c).copied().unwrap_or(0));
                let chunk = &mut self.chunks[c as usize];
                let mut align = chunk.align.max(group_align);
                if pad > 0 {
                    // (A group starts as aligned as its chunks, the padding
                    // counted from before that; the chunk after both,
                    // aligned only as it asks.)
                    let start = align_up(at, group_align);
                    if group_start.contains_key(&c) {
                        self.group_starts.insert(c, rva.saturating_add(start));
                    }
                    at = start.max(at.saturating_add(pad));
                    align = chunk.align;
                }
                at = align_up(at, align);
                if let Some(&past) = self.target_offsets.get(&c) {
                    // (A group starts before that.)
                    if group_start.contains_key(&c) {
                        self.group_starts.entry(c).or_insert(rva.saturating_add(at));
                    }
                    at = align_up(at.saturating_add(past), GUARD_TARGET_ALIGN).saturating_sub(past);
                }
                if let Some(places) = self.page_crossers.get(&c) {
                    at = uncrossed(rva, at, align, places);
                }
                chunk.rva = rva.saturating_add(at);
                at = at.saturating_add(chunk.size);
                // (The incremental layout's room after it; ARM64's room for
                // thunks.)
                at = at.saturating_add(self.slack.of(c));
                if let Some(&room) = self.islands.get(&c) {
                    at = at.saturating_add(room);
                }
                if !chunk.uninitialized {
                    init_end = at;
                }
            }
            // (Uninitialized data takes none of the file, but where sections
            // aren't mapped one by one: there, in a section that has any
            // other contents, or had.)
            if self.mapped_whole && s.characteristics & scn::CNT_UNINITIALIZED_DATA == 0 {
                init_end = at;
            }
            s.virtual_size = at;
            // (In the incremental layout, to the page: a relink's section can
            // grow in its page without moving the next in the file. And the
            // room at its end: in the file for a section all of whose bytes
            // are, else only in its addresses, for uninitialized data.)
            let raw_align = if self.header_room > 0 {
                self.section_align
            } else {
                self.file_align
            };
            let room = tail_of(incremental, percent, &s.name, at);
            let in_file = if init_end == at && init_end > 0 {
                room
            } else {
                0
            };
            s.raw_size = align_up(init_end.saturating_add(in_file), raw_align);
            if s.raw_size == 0 {
                s.file_offset = 0;
            }
            file = file.saturating_add(s.raw_size);
            rva = align_up(
                rva.saturating_add(at.saturating_add(room).max(1)),
                address_align,
            );
        }
        self.image_size = rva;
        self.file_size = file;
    }

    /// Whether `section` has base relocations (type 0, padding, too: a
    /// block is of a page of one section).
    pub fn has_base_relocations(&self, section: &OutputSection) -> bool {
        let pages = section.rva..section.rva + section.virtual_size;
        let mut rest = &self.base_relocations[..];
        while let Some((&[a, b, c, d, e, f, g, h], _)) = rest.split_first_chunk() {
            if pages.contains(&u32::from_le_bytes([a, b, c, d])) {
                return true;
            }
            let size = u32::from_le_bytes([e, f, g, h]).max(8) as usize;
            rest = rest.get(size..).unwrap_or_default();
        }
        false
    }

    /// Adds the `.reloc` section (after every other section).
    pub fn add_base_relocations(&mut self, data: Vec<u8>) {
        if data.is_empty() {
            // No .reloc: the headers have no room kept for it (as link.exe
            // sizes them: a hello world without relocations has 0x200).
            self.size_headers(self.sections.len());
            self.assign_addresses();
            return;
        }
        let c = u32::try_from(self.chunks.len()).unwrap_or(u32::MAX);
        self.chunks.push(Chunk {
            kind: ChunkKind::BaseRelocations,
            align: 4,
            size: u32::try_from(data.len()).unwrap_or(u32::MAX),
            uninitialized: false,
            rva: 0,
        });
        self.sections.push(OutputSection {
            name: b".reloc".to_vec(),
            characteristics: scn::CNT_INITIALIZED_DATA | scn::MEM_DISCARDABLE | scn::MEM_READ,
            chunks: vec![c],
            rva: 0,
            virtual_size: 0,
            raw_size: 0,
            file_offset: 0,
            groups: Vec::new(),
        });
        self.base_relocations = data;
        self.assign_addresses();
    }

    /// Sets the CodeView record's PDB name (`/DEBUG`), and lays the image
    /// out again.
    pub fn set_codeview_name(&mut self, name: Vec<u8>) {
        if let Some(c) = self
            .chunks
            .iter_mut()
            .find(|c| c.kind == ChunkKind::CodeView)
        {
            c.size = crate::n32(24 + name.len() + 1);
        }
        self.codeview_name = name;
        self.assign_addresses();
    }

    /// Where a COFF group of `chunks` starts: at its first chunk, the padding
    /// before that included. `None` if it has none.
    pub(crate) fn group_start(&self, chunks: &[u32]) -> Option<u32> {
        let first = chunks.first().and_then(|c| self.group_starts.get(c));
        let lowest = || chunks.iter().map(|&c| self.chunks[c as usize].rva).min();
        first.copied().or_else(lowest)
    }

    /// The file offset of `rva` (in a section's initialized data).
    pub fn file_offset_of(&self, rva: u32) -> Option<u32> {
        let s = self
            .sections
            .iter()
            .find(|s| rva >= s.rva && rva < s.rva + s.raw_size)?;
        Some(s.file_offset + (rva - s.rva))
    }
}

/// Whether an object is SafeSEH-compatible, as link.exe judges it: its
/// `@feat.00` has bit 0, or it has no code (a data-only object without
/// `@feat.00` is).
pub fn safe_seh_compatible(object: &crate::object::Object) -> bool {
    object.has_feature(turbonop_coff::object_features::SAFE_SEH)
        || !object
            .sections
            .iter()
            .any(|s| s.characteristics & scn::CNT_CODE != 0)
}

/// x86's SafeSEH handlers, if the image is a SafeSEH image: x86, not
/// `/SAFESEH:NO`, and every object (an import library's pieces aside)
/// compatible ([`safe_seh_compatible`]). The handlers are what the
/// objects' `.sxdata` sections name (each entry a symbol's index in its
/// object), where they are in the image (a chunk and an offset), each
/// once: a handler not in the image (its section dropped) isn't listed.
fn safe_seh(r: &Resolved, section_chunks: &[Vec<u32>]) -> Option<Vec<(u32, u32)>> {
    if !r.config.target_machine().is_x86() || r.config.safe_seh == Some(false) {
        return None;
    }
    let objects = || {
        r.files
            .iter()
            .enumerate()
            .filter_map(|(f, file)| match &file.kind {
                FileKind::Object {
                    object, globals, ..
                } if file.idata.is_none() => Some((f, object, globals)),
                _ => None,
            })
    };
    if !objects().all(|(_, object, _)| safe_seh_compatible(object)) {
        return None;
    }
    let chunk_of = |f: usize, s: u32| {
        section_chunks
            .get(f)
            .and_then(|c| c.get(s as usize))
            .copied()
            .filter(|&c| c != u32::MAX)
    };
    let mut handlers: Vec<(u32, u32)> = Vec::new();
    let mut seen: turbonop_hash::Set<(u32, u32)> = turbonop_hash::Set::default();
    for (f, object, globals) in objects() {
        // (Information for the linker: one of ordinary data is only data.)
        for sec in object
            .sections
            .iter()
            .filter(|s| s.name(object) == b".sxdata" && s.characteristics & scn::LNK_INFO != 0)
        {
            for entry in sec.data(object).as_chunks::<4>().0 {
                let i = u32::from_le_bytes(*entry) as usize;
                let at = match object.symbols.get(i).map(|s| s.kind) {
                    Some(
                        SymbolKind::Local { section, value }
                        | SymbolKind::Defined { section, value },
                    ) => chunk_of(f, section).map(|c| (c, value)),
                    Some(SymbolKind::Undefined | SymbolKind::Weak { .. }) => {
                        let g = globals
                            .get(i)
                            .copied()
                            .filter(|&g| g != crate::resolve::NONE);
                        match g.map(|g| r.globals[r.definition(g) as usize].def) {
                            Some(Def::Section {
                                file,
                                section,
                                value,
                            }) => chunk_of(file as usize, section).map(|c| (c, value)),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                if let Some(h) = at
                    && seen.insert(h)
                {
                    handlers.push(h);
                }
            }
        }
    }
    Some(handlers)
}

/// The order of the delay-loaded DLLs' name, address, and unload tables
/// (`.didat$4`, `$5`, `$8`), as link.exe sorts them: the DLLs' order (their
/// indices in `delay_dlls`), each one's imports in its tables, and the
/// room link.exe leaves after the bound tables (`.didat$7`): 0x100 bytes
/// and a tenth of the bound tables' size as they were before /OPT:REF
/// (8 bytes for each import loaded and each DLL's end; measured over 1 to
/// 7 DLLs of 0 to 20 imports). It goes with the last delay-loaded import
/// to load: none if /OPT:REF drops that one.
///
/// link.exe sorts each of those sections' pieces with the CRT's `qsort`,
/// by the file name (`_wsplitpath`'s, without directory or extension) of
/// the module each came from: an import's archive member's name, which
/// for an import library is its DLL's name. A DLL's table end (its null
/// entry) sorts after its imports. Every delay-loaded import that loaded
/// is in the sort (one `/OPT:REF` drops too, its place then dropped), in
/// the order they loaded, each DLL's end right after its first import:
/// link.exe makes it with the DLL's other pieces. `qsort` isn't stable,
/// so equal names come out as it leaves them: loads A, B, C give C, B, A;
/// A to H give A, G, B, C, D, E, F, H (more than 8 pieces, it partitions).
fn delay_tables(
    r: &Resolved,
    live: &[bool],
    delay_dlls: &[Dll],
) -> (Vec<u32>, Vec<Vec<u32>>, Option<u32>) {
    let index: Map<&[u8], u32> = delay_dlls
        .iter()
        .enumerate()
        .map(|(d, dll)| (dll.name, crate::n32(d)))
        .collect();
    // (the module's file name, the import (None: a DLL's end), its DLL's
    // index (u32::MAX: one with nothing live)).
    let mut pieces: Vec<(Vec<u16>, Option<u32>, u32)> = Vec::new();
    let mut seen: Map<&[u8], ()> = Map::default();
    for (f, file) in r.files.iter().enumerate() {
        let FileKind::Import { import, delay, .. } = &file.kind else {
            continue;
        };
        if !delay {
            continue;
        }
        let key = module_file_name(file);
        let d = index.get(import.dll).copied().unwrap_or(u32::MAX);
        let first = seen.insert(import.dll, ()).is_none();
        pieces.push((key.clone(), Some(crate::n32(f)), d));
        if first {
            pieces.push((key, None, d));
        }
    }
    let last_live = pieces
        .iter()
        .rev()
        .find_map(|p| p.1)
        .is_some_and(|f| live[f as usize]);
    // (ARM64's to 4 bytes: link.exe's 0x104 where x64's is 0x101 or 0x102.
    // x86's pointers are 4 bytes.)
    let arm64 = r.config.target_machine().is_arm64();
    let pointer = if r.config.target_machine().is_64() {
        8
    } else {
        4
    };
    let room = last_live.then(|| {
        let room = 0x100 + pointer * crate::n32(pieces.len()) / 10;
        if arm64 { align_up(room, 4) } else { room }
    });
    crate::fixed_tie_sort::sort_with_fixed_ties(&mut pieces, |a, b| {
        a.0.cmp(&b.0).then(a.1.is_none().cmp(&b.1.is_none()))
    });
    let mut order = Vec::with_capacity(delay_dlls.len());
    let mut placed = vec![false; delay_dlls.len()];
    let mut tables = vec![Vec::new(); delay_dlls.len()];
    for (_, f, d) in pieces {
        let Some(slot) = placed.get_mut(d as usize) else {
            continue;
        };
        if !*slot {
            *slot = true;
            order.push(d);
        }
        if let Some(f) = f
            && live[f as usize]
        {
            tables[d as usize].push(f);
        }
    }
    (order, tables, room)
}

/// A delay-loaded DLL's tail merge's name: `__tailMerge_kernel32_dll`.
pub fn tail_merge_name(dll: &[u8]) -> Vec<u8> {
    let mut name = b"__tailMerge_".to_vec();
    name.extend(dll.iter().map(|&b| match b {
        b'.' => b'_',
        b => b.to_ascii_lowercase(),
    }));
    name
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

/// The section (file, section) that .pdata section `s` of file `f` is the
/// unwind entry of: what its first relocation (the function's start) refers to.
fn pdata_function(r: &Resolved, f: usize, s: usize) -> Option<(u32, u32)> {
    let FileKind::Object {
        object, globals, ..
    } = &r.files[f].kind
    else {
        return None;
    };
    let rel = object.sections[s]
        .relocations(object)
        .iter()
        .find(|rel| rel.virtual_address.get() == 0)?;
    let k = rel.symbol_table_index.get() as usize;
    match globals.get(k) {
        Some(&g) if g != crate::resolve::NONE => match r.globals[g as usize].def {
            Def::Section { file, section, .. } => Some((file, section)),
            _ => None,
        },
        _ => match object.symbols.get(k)?.kind {
            SymbolKind::Local { section, .. } => Some((crate::n32(f), section)),
            _ => None,
        },
    }
}

/// Whether file `f`'s section `s` stayed (a COMDAT copy that lost didn't; what is
/// associated with it may still say it did).
fn kept_section(r: &Resolved, f: usize, s: usize) -> bool {
    match &r.files[f].kind {
        FileKind::Object { kept, .. } => kept[s],
        FileKind::Import { .. } => false,
    }
}

/// The debug directory's entries, each its type, in link.exe's order, which
/// is their data's too: the CodeView and VC feature entries with `/DEBUG`,
/// the POGO entry (the COFF groups), `/Brepro`'s, and the extended DLL
/// characteristics. Options leave some out; with none, there is no debug
/// directory.
pub fn debug_entries(c: &Config) -> Vec<u32> {
    let mut v = Vec::new();
    if c.debug != crate::config::Debug::None {
        v.push(debug_type::CODEVIEW);
        if c.vc_feature && !c.profile {
            v.push(debug_type::VC_FEATURE);
        }
    }
    if c.coff_group_info {
        v.push(debug_type::POGO);
    }
    if c.repro {
        v.push(debug_type::REPRO);
    }
    if c.ex_dll_characteristics() != 0 {
        v.push(debug_type::EX_DLLCHARACTERISTICS);
    }
    v
}

/// The data of a debug directory entry ([`debug_entries`]) of the type `ty`.
pub fn debug_data(ty: u32) -> ChunkKind {
    match ty {
        debug_type::CODEVIEW => ChunkKind::CodeView,
        debug_type::VC_FEATURE => ChunkKind::VcFeature,
        debug_type::POGO => ChunkKind::CoffGroups,
        debug_type::EX_DLLCHARACTERISTICS => ChunkKind::ExDllCharacteristics,
        _ => ChunkKind::Repro,
    }
}

/// Where a symbol is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// At this address (relative to the image base).
    Rva(u32),
    /// An absolute value.
    Absolute(u64),
    /// Nowhere (an undefined symbol under `/FORCE:UNRESOLVED`, a section
    /// not in the image).
    None,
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
