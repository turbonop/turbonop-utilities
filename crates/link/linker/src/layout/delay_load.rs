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
        let machine = r.config.target_machine();
        let align = if machine.is_arm64() { 4 } else { 1 };
        // (x86's `mov eax, slot; jmp tail merge`: 10.)
        let size = if machine.is_x86() { 10 } else { 12 };
        let kind = ChunkKind::DelayThunk(f);
        let c = groups.add(b".text$mn", CODE, Chunk::new(kind, align, size));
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
        // (ARM64's: 4-aligned code, and its unwind data packed in its .pdata
        // entry.)
        let (code_size, code_align, entry) = if machine.is_arm64() {
            (4 * ARM64_TAIL_MERGE.len(), 4, 8)
        } else if machine.is_x86() {
            (X86_TAIL_MERGE.len(), 1, 0)
        } else {
            (TAIL_MERGE.len(), 1, 12)
        };
        let kind = ChunkKind::TailMerge(d);
        let code = Chunk::new(kind, code_align, crate::n32(code_size));
        let c = groups.add(b".text$mn", CODE, code);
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
        // (x86 has no function table: no unwind data.)
        if !machine.is_x86() {
            // (ARM64's tail merge has no unwind data, but link.exe still has
            // its .xdata group, empty.)
            let size = if machine.is_arm64() {
                0
            } else {
                crate::n32(TAIL_MERGE_UNWIND.len())
            };
            let unwind = Chunk::new(ChunkKind::TailMergeUnwind(d), 4, size);
            groups.add(b".xdata", READ_ONLY_DATA, unwind);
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
