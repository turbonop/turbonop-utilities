//! Delay-loaded imports' tables and code.

use super::addresses::align_up;
use super::chunk::{Chunk, ChunkKind};
use super::groups::Groups;
use super::import_tables::hint_name_size;
use super::inputs::{CODE, Inputs};
use super::linker_data::READ_ONLY_DATA;
use super::live::Live;
use super::{Dll, module_file_name};
use crate::image_headers::DELAY_LOAD_DESCRIPTOR;
use crate::object::scn;
use crate::own_code::{OwnCode, Unwind};
use crate::resolve::{FileKind, Resolved};
use turbonop_hash::Map;

/// The delay-loaded DLLs: their imports and code.
#[derive(Default)]
pub(super) struct DelayLoaded {
    /// The DLLs, in the order their first imports loaded.
    pub dlls: Vec<Dll>,
    /// The chunks of their code (the [`ChunkKind::DelayThunk`]s and
    /// [`ChunkKind::TailMerge`]s).
    pub code: Map<ChunkKind, u32>,
    /// Each DLL's index in `dlls`.
    index: Map<&'static [u8], u32>,
    /// Each DLL's first import loaded, live or not (with DLLs that have
    /// none live).
    first_loaded: Map<&'static [u8], u32>,
}

impl DelayLoaded {
    /// Each DLL's first import loaded.
    pub fn first_loaded(&self) -> Vec<u32> {
        self.dlls
            .iter()
            .map(|d| self.first_loaded[d.name])
            .collect()
    }

    /// The thunks' chunks, sorted.
    pub fn thunks(&self) -> Vec<u32> {
        let mut thunks: Vec<u32> = self
            .code
            .iter()
            .filter(|(kind, _)| matches!(kind, ChunkKind::DelayThunk(_)))
            .map(|(_, &c)| c)
            .collect();
        thunks.sort_unstable();
        thunks
    }

    /// Adds import file `f`'s `__imp_load_x`.
    fn add_thunk(&mut self, r: &Resolved, f: u32, groups: &mut Groups<'_>) {
        let code = &OwnCode::of(r.config.target_machine()).delay_thunk;
        let kind = ChunkKind::DelayThunk(f);
        let c = groups.add(b".text$mn", CODE, Chunk::of_code(kind, code));
        self.code.insert(kind, c);
    }

    /// Adds the DLL `name`'s pieces, where its first import loads (as
    /// link.exe places them): the tail merge (code), the DLL's name, its
    /// module handle, the tail merge's unwind data and .pdata entry. The
    /// DLL's index.
    fn add_dll(&mut self, r: &Resolved, name: &'static [u8], groups: &mut Groups<'_>) -> u32 {
        /// What link.exe aligns the DLL's name to.
        const NAME_ALIGN: u32 = 16;
        let machine = r.config.target_machine();
        let d = crate::n32(self.dlls.len());
        self.index.insert(name, d);
        self.dlls.push(Dll {
            name,
            imports: Vec::new(),
        });
        let own = OwnCode::of(machine);
        let kind = ChunkKind::TailMerge(d);
        let c = groups.add(b".text$mn", CODE, Chunk::of_code(kind, &own.tail_merge));
        self.code.insert(kind, c);
        let size = crate::n32(name.len() + 1);
        let name = Chunk::new(ChunkKind::DelayDllName(d), NAME_ALIGN, size);
        groups.add(b".rdata", READ_ONLY_DATA, name);
        let pointer = machine.pointer_size();
        let handle = Chunk {
            uninitialized: true,
            ..Chunk::new(ChunkKind::DelayHandle(d), pointer, pointer)
        };
        let data = scn::CNT_UNINITIALIZED_DATA | scn::MEM_READ | scn::MEM_WRITE;
        groups.add(b".bss", data, handle);
        let unwind_size = match own.unwind {
            Unwind::None => None,
            Unwind::Data { data, .. } => Some(crate::n32(data.len())),
            // (link.exe still has its .xdata group, empty.)
            Unwind::Packed(_) => Some(0),
        };
        if let Some(size) = unwind_size {
            let unwind = Chunk::new(ChunkKind::TailMergeUnwind(d), 4, size);
            groups.add(b".xdata", READ_ONLY_DATA, unwind);
            let entry = machine.function_entry_size();
            let function = Chunk::new(ChunkKind::TailMergeFunction(d), 4, entry);
            groups.add(b".pdata", READ_ONLY_DATA, function);
        }
        // (With /GUARD's the address tables are a section of their own,
        // .didat, which link.exe places as the first delay-loaded import
        // loads, before sections later files bring (the CRT's .fptable): its
        // group begun here, empty, the tables added to it later.)
        if d == 0 && r.config.guard_tables() {
            let empty = Chunk::new(ChunkKind::Empty, 1, 0);
            groups.add(b".didat$5", READ_ONLY_DATA | scn::MEM_WRITE, empty);
        }
        d
    }
}

impl Inputs {
    /// Adds import file `f`, from the delay-loaded DLL `dll`, if it is live:
    /// its thunks, and its DLL's pieces with the first.
    ///
    /// A call to the import itself (not through `__imp_`) goes through an
    /// ordinary thunk to its delay-load slot: before its `__imp_load_`
    /// (x86's after it). The DLL's tail merge is with the first import kept:
    /// between those two, or after x86's; or before both when the DLL's
    /// first import loaded isn't kept (LLVM's clang, whose shell32 thunk
    /// follows `__tailMerge_shell32_dll`).
    pub(super) fn add_delay_loaded(
        &mut self,
        r: &Resolved,
        live: &Live,
        f: usize,
        dll: &'static [u8],
        groups: &mut Groups<'_>,
    ) {
        let file = crate::n32(f);
        let first = *self.delay_loaded.first_loaded.entry(dll).or_insert(file);
        if !live.imports[f] {
            return;
        }
        let x86 = r.config.target_machine().is_x86();
        let known = self.delay_loaded.index.get(dll).copied();
        let own_first = known.is_some() || live.imports[first as usize];
        if own_first {
            if x86 {
                self.delay_loaded.add_thunk(r, file, groups);
            }
            self.add_thunk(r, live, f, groups);
        }
        let d = known.unwrap_or_else(|| self.delay_loaded.add_dll(r, dll, groups));
        if !own_first {
            if x86 {
                self.delay_loaded.add_thunk(r, file, groups);
            }
            self.add_thunk(r, live, f, groups);
        }
        self.delay_loaded.dlls[d as usize].imports.push(file);
        if !x86 {
            self.delay_loaded.add_thunk(r, file, groups);
        }
    }
}

/// The delay-load tables ([`add_delay_tables`]).
pub(super) struct DelayTables {
    /// Each DLL's imports in its name, address, and unload tables' order.
    pub imports: Vec<Vec<u32>>,
    /// For each import file: its DLL's index, and its place in the tables.
    pub slots: Map<u32, (u32, u32)>,
    /// Each import's hint/name entry's offset in `DelayHintNames`.
    pub name_offsets: Map<u32, u32>,
}

/// Adds the delay-load tables (`.didat$`, as link.exe's groups): the
/// descriptors and their null one, each DLL's name table, the hint/name
/// entries, each DLL's bound table (zeros, and room after them all; not with
/// `/DELAY:NOBIND`), each one's unload table (with `/DELAY:UNLOAD`), and each
/// one's address table (in .data). The hint/names and bound tables are in
/// the order the imports (and DLLs) loaded; the name, unload and address
/// tables in link.exe's sort of them ([`delay_tables`]).
pub(super) fn add_delay_tables(
    r: &Resolved,
    live: &Live,
    dlls: &[Dll],
    groups: &mut Groups<'_>,
) -> DelayTables {
    let config = &r.config;
    let (order, imports, room) = delay_tables(r, &live.imports, dlls);
    let mut tables = DelayTables {
        imports,
        slots: Map::default(),
        name_offsets: Map::default(),
    };
    for (d, table) in tables.imports.iter().enumerate() {
        for (k, &f) in table.iter().enumerate() {
            tables.slots.insert(f, (crate::n32(d), crate::n32(k)));
        }
    }
    if dlls.is_empty() {
        return tables;
    }
    let pointer = config.target_machine().pointer_size();
    // (A table's entries and its null one.)
    let table = |kind: ChunkKind, dll: &Dll| {
        Chunk::new(kind, pointer, (crate::n32(dll.imports.len()) + 1) * pointer)
    };
    let mut add = |name, chunk| groups.add(name, READ_ONLY_DATA, chunk);
    let size = crate::n32(dlls.len()) * DELAY_LOAD_DESCRIPTOR;
    add(b".didat$2", Chunk::new(ChunkKind::DelayDirectory, 4, size));
    let null = Chunk::new(ChunkKind::DelayNullDescriptor, 4, DELAY_LOAD_DESCRIPTOR);
    add(b".didat$3", null);
    for &d in &order {
        add(
            b".didat$4",
            table(ChunkKind::DelayNames(d), &dlls[d as usize]),
        );
    }
    let mut size = 0;
    for &f in dlls.iter().flat_map(|dll| &dll.imports) {
        if let FileKind::Import { import, .. } = &r.files[f as usize].kind
            && let Some(n) = import.import_name()
        {
            tables.name_offsets.insert(f, size);
            size += hint_name_size(n);
        }
    }
    add(b".didat$6", Chunk::new(ChunkKind::DelayHintNames, 2, size));
    if !config.delay_nobind {
        for (d, dll) in (0..).zip(dlls) {
            add(b".didat$7", table(ChunkKind::DelayBound(d), dll));
        }
        if let Some(room) = room {
            add(b".didat$7", Chunk::new(ChunkKind::DelayBoundRoom, 1, room));
        }
    }
    if config.delay_unload {
        for &d in &order {
            add(
                b".didat$8",
                table(ChunkKind::DelayUnload(d), &dlls[d as usize]),
            );
        }
    }
    for &d in &order {
        let addresses = table(ChunkKind::DelayAddresses(d), &dlls[d as usize]);
        groups.add(b".didat$5", READ_ONLY_DATA | scn::MEM_WRITE, addresses);
    }
    tables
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
pub(super) fn delay_tables(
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
    let pointer = r.config.target_machine().pointer_size();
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
