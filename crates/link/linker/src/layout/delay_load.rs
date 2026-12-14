//! Delay-loaded imports' tables and code.

use super::addresses::align_up;
use super::{Dll, module_file_name};
use crate::resolve::{FileKind, Resolved};
use turbonop_hash::Map;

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
