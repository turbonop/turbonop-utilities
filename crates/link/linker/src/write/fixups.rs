//! `/DEBUGTYPE:FIXUP`'s list of every fixup in the image.

use super::Image;
use super::relocator::FixupTypes;
use crate::image_headers::{DEBUG_ENTRY, DELAY_LOAD_DESCRIPTOR, IMPORT_DESCRIPTOR};
use crate::layout::{ChunkKind, Target};
use crate::resolve::{Def, FileKind, NONE, Walked};
use std::mem::offset_of;
use turbonop_coff::relocation::{amd64, arm64, i386};
use turbonop_hash::Map;
use turbonop_pdb::fixup::flags;
use turbonop_pe_image::debug_type;
use turbonop_pe_image::raw::DebugDirectory;

impl<'a> Image<'a> {
    /// A pointer's base relocation type: `DIR64` (10), x86's `HIGHLOW` (3).
    pub fn pointer_fixup(&self) -> u16 {
        if self.l.pointer == 4 { 3 } else { 10 }
    }

    /// `/DEBUGTYPE:FIXUP`'s stream: each relocation of the image's input
    /// sections (discardable ones too) to a place in it, 12 bytes: its type
    /// (u16), flags (u16: 0x8000 if the symbol is a function, 0x4000 if a
    /// label), the address it is at and the address it refers to (u32
    /// each); in the image's order, as link.exe lists them.
    pub fn fixups(&self) -> Vec<u8> {
        // (Which globals are functions: as their definitions' symbols say.)
        let files: Vec<u32> = (0..crate::n32(self.r.files.len())).collect();
        let defined_functions = turbonop_par::map(&files, 16, |&f| {
            let FileKind::Object {
                object, globals, ..
            } = &self.r.files[f as usize].kind
            else {
                return Vec::new();
            };
            globals
                .iter()
                .zip(object.symbols.iter())
                .filter(|&(&g, sym)| {
                    g != NONE
                        && turbonop_coff::symbol_type::is_function(sym.ty)
                        && matches!(self.r.globals[g as usize].def, Def::Section { file, .. } if file == f)
                })
                .map(|(&g, _)| g)
                .collect::<Vec<u32>>()
        });
        let mut functions = vec![false; self.r.globals.len()];
        for g in defined_functions.into_iter().flatten() {
            functions[g as usize] = true;
        }
        // (An import's thunk is a function too.)
        for (g, global) in self.r.globals.iter().enumerate() {
            if matches!(global.def, Def::ImportThunk(_)) {
                functions[g] = true;
            }
        }
        let types = self.fixup_types();
        let table = self.l.function_table();
        let site = self.function_table_moves();
        // (Each file's, in link.exe's order (see `Resolved::walk`): an
        // object's by its sections' order; an import's for its address
        // table entry, thunk and lookup table entry; a DLL's import
        // descriptor's for its lookup table, name and address table.)
        let walk: Vec<u32> = (self.r.walk().into_iter())
            .filter_map(|walked| match walked {
                Walked::File(f) => Some(f),
                Walked::Generated => None,
            })
            .collect();
        let names = self.names_rva();
        let directory = self.own_chunk(ChunkKind::ImportDirectory).map(|c| c.rva);
        let lookup_rva = |d: u32| self.own_chunk(ChunkKind::ImportLookup(d)).map(|c| c.rva);
        let lookups: Vec<Option<u32>> =
            (0..crate::n32(self.l.dlls.len())).map(lookup_rva).collect();
        let thunks: Map<u32, u32> = self
            .l
            .chunks
            .iter()
            .filter_map(|c| match c.kind {
                ChunkKind::Thunk(f) => Some((f, c.rva)),
                _ => None,
            })
            .collect();
        // (Each delay-loaded DLL's first import, as loaded: with it, the
        // DLL's descriptor's and tail merge's.)
        let first_delayed: Vec<u32> = self
            .l
            .delay_dlls
            .iter()
            .map(|dll| dll.imports.iter().copied().min().unwrap_or(u32::MAX))
            .collect();
        let put = |out: &mut Vec<[u8; 12]>, kind: u16, flags: u16, at: u32, to: u32| {
            let mut e = [0u8; 12];
            e[0..2].copy_from_slice(&kind.to_le_bytes());
            e[2..4].copy_from_slice(&flags.to_le_bytes());
            e[4..8].copy_from_slice(&at.to_le_bytes());
            e[8..12].copy_from_slice(&to.to_le_bytes());
            out.push(e);
        };
        let list = turbonop_par::map_chunks(&walk, 64, |run| {
            let mut out = Vec::new();
            for &f in run {
                let file = &self.r.files[f as usize];
                match &file.kind {
                    FileKind::Import { .. } if self.l.delay_slots.contains_key(&f) => {
                        self.delay_fixups(
                            f,
                            &first_delayed,
                            &thunks,
                            &mut |kind, flags, at, to| {
                                put(&mut out, kind, flags, site(at), to);
                            },
                        );
                    }
                    FileKind::Import { .. } => {
                        let Some(&(d, k)) = self.l.import_slots.get(&f) else {
                            continue;
                        };
                        let slot = self.import_slot(f);
                        let name = self.l.name_offsets.get(&f).map(|&o| names + o);
                        if let (Some(at), Some(to)) = (slot, name) {
                            put(&mut out, types.rva, 0, at, to);
                        }
                        if let (Some(&t), Some(to)) = (thunks.get(&f), slot) {
                            self.thunk_fixups(t, to, &mut |kind, flags, at, to| {
                                put(&mut out, kind, flags, at, to);
                            });
                        }
                        if let (Some(at), Some(to)) = (lookups[d as usize], name) {
                            put(&mut out, types.rva, 0, at + self.l.pointer * k, to);
                        }
                    }
                    FileKind::Object {
                        object, globals, ..
                    } => {
                        if let Some(crate::resolve::IdataPiece::Descriptor(stem)) = &file.idata {
                            let d = self
                                .l
                                .dlls
                                .iter()
                                .position(|x| crate::resolve::dll_stem(x.name) == &stem[..]);
                            let slot = d.and_then(|d| {
                                self.l.directory_order.iter().position(|&x| x as usize == d)
                            });
                            if let (Some(d), Some(slot), Some(dir)) = (d, slot, directory) {
                                let at = dir + IMPORT_DESCRIPTOR * crate::n32(slot);
                                let iat = self.l.chunks[self.iat[d] as usize].rva;
                                put(
                                    &mut out,
                                    types.rva,
                                    0,
                                    at + 12,
                                    names + self.l.dll_name_offsets[d],
                                );
                                if let Some(lookup) = lookups[d] {
                                    put(&mut out, types.rva, 0, at, lookup);
                                }
                                put(&mut out, types.rva, 0, at + 16, iat);
                            }
                            continue;
                        }
                        for (s, sec) in object.sections.iter().enumerate() {
                            let Some(&c) = self
                                .l
                                .section_chunks
                                .get(f as usize)
                                .and_then(|v| v.get(s))
                                .filter(|&&c| c != u32::MAX)
                            else {
                                continue;
                            };
                            let chunk = &self.l.chunks[c as usize];
                            if chunk.kind != ChunkKind::Input(f, crate::n32(s)) {
                                continue;
                            }
                            for rel in sec.relocations(object) {
                                let kind = rel.kind.get();
                                let i = rel.symbol_table_index.get();
                                let Target::Rva(target) = self.symbol(f, i) else {
                                    continue;
                                };
                                if kind == 0 {
                                    continue;
                                }
                                let function = match globals.get(i as usize) {
                                    Some(&g) if g != NONE => {
                                        functions[self.r.definition(g) as usize]
                                    }
                                    _ => object.symbols.get(i as usize).is_some_and(|sym| {
                                        turbonop_coff::symbol_type::is_function(sym.ty)
                                    }),
                                };
                                let label = object.symbols.get(i as usize).is_some_and(|sym| {
                                    sym.class == turbonop_coff::StorageClass::LABEL
                                });
                                let kind_of_target: u16 = if function {
                                    flags::FUNCTION
                                } else if label {
                                    flags::LABEL
                                } else {
                                    0
                                };
                                put(
                                    &mut out,
                                    kind,
                                    kind_of_target,
                                    site(chunk.rva + rel.virtual_address.get()),
                                    target,
                                );
                            }
                        }
                    }
                }
            }
            out
        });
        // (The function table's last, by address; then the debug
        // directory's CodeView entry's.)
        let in_table = |e: &[u8; 12]| {
            let at = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
            table.is_some_and(|(_, rva, size)| (rva..rva + size).contains(&at))
        };
        let (mut list, mut entries): (Vec<[u8; 12]>, Vec<[u8; 12]>) =
            list.into_iter().partition(|e| !in_table(e));
        entries.sort_by_key(|e| u32::from_le_bytes([e[4], e[5], e[6], e[7]]));
        list.extend(entries);
        // (The locally imported symbols' pointers: `__imp_x`, to `x`.)
        let mut local: Vec<(u32, u32, bool)> = self
            .l
            .local_imports
            .iter()
            .filter_map(|(&g, &c)| {
                let Def::LocalImport(t) = self.r.globals[g as usize].def else {
                    return None;
                };
                let Target::Rva(to) = self.global(t) else {
                    return None;
                };
                Some((
                    self.l.chunks[c as usize].rva,
                    to,
                    functions[self.r.definition(t) as usize],
                ))
            })
            .collect();
        local.sort_unstable();
        for (at, to, function) in local {
            put(
                &mut list,
                types.pointer,
                if function { flags::FUNCTION } else { 0 },
                at,
                to,
            );
        }
        // (The tables the linker makes of functions' and other code's
        // addresses: their entries, each an RVA, as a function's.)
        for (at, to) in self.table_fixups() {
            put(&mut list, types.rva, flags::FUNCTION, at, to);
        }
        let chunk = |k: ChunkKind| self.own_chunk(k);
        if let (Some(dir), Some(cv)) =
            (chunk(ChunkKind::DebugDirectory), chunk(ChunkKind::CodeView))
            && let Some(i) = crate::layout::debug_entries(&self.r.config)
                .iter()
                .position(|&ty| ty == debug_type::CODEVIEW)
        {
            put(
                &mut list,
                types.rva,
                0,
                dir.rva
                    + DEBUG_ENTRY * crate::n32(i)
                    + crate::n32(offset_of!(DebugDirectory, address_of_raw_data)),
                cv.rva,
            );
        }
        list.concat()
    }

    /// [`Image::fixups`]' of the tables the linker makes of addresses (each
    /// entry's address and its target), in link.exe's order: x86's SafeSEH
    /// table's, then the guard tables' (the functions', the address-taken
    /// imports', the long jumps', the EH continuations'), each table's by
    /// address. A long-jump table's room after its targets has none.
    fn table_fixups(&self) -> Vec<(u32, u32)> {
        let chunk = |k: ChunkKind| self.own_chunk(k);
        let mut out = Vec::new();
        if let Some(table) = chunk(ChunkKind::SafeSehTable) {
            let mut handlers: Vec<u32> = self
                .l
                .safe_seh
                .iter()
                .flatten()
                .map(|&(c, off)| self.l.chunks[c as usize].rva + off)
                .collect();
            handlers.sort_unstable();
            handlers.dedup();
            out.extend((table.rva..).step_by(4).zip(handlers));
        }
        let g = &self.l.guard;
        let size = crate::guard::entry_size(g) as usize;
        for i in 0..4 {
            let Some(table) = chunk(ChunkKind::GuardTable(i)) else {
                continue;
            };
            let mut targets: Vec<u32> = g
                .table(i)
                .iter()
                .filter_map(|p| match *p {
                    crate::guard::Place::Chunk(c, off) => Some(self.l.chunks[c as usize].rva + off),
                    crate::guard::Place::Slot(f) => self.import_slot(f),
                })
                .collect();
            targets.sort_unstable();
            out.extend((table.rva..).step_by(size).zip(targets));
        }
        out
    }

    /// The relocation types of [`Image::fixups`]' entries for what the
    /// linker makes, as link.exe gives them for the image's machine.
    fn fixup_types(&self) -> FixupTypes {
        if self.x86() {
            FixupTypes {
                pointer: i386::DIR32,
                rva: i386::DIR32NB,
            }
        } else if self.arm64() {
            FixupTypes {
                pointer: arm64::ADDR64,
                rva: arm64::ADDR32NB,
            }
        } else {
            FixupTypes {
                pointer: amd64::ADDR64,
                rva: amd64::ADDR32NB,
            }
        }
    }

    /// [`Image::fixups`]' of the import thunk at `thunk` (each given to
    /// `put`: type, flags, where, to what), which jumps through `slot`:
    /// x64's `jmp [rip + slot]` and x86's `jmp [slot]`, at their
    /// displacement or address; ARM64's `adrp x16, slot` and `ldr x16,
    /// [x16, slot's offset]`.
    fn thunk_fixups(&self, thunk: u32, slot: u32, put: &mut dyn FnMut(u16, u16, u32, u32)) {
        if self.x86() {
            put(i386::DIR32, 0, thunk + 2, slot);
        } else if self.arm64() {
            put(arm64::PAGEBASE_REL21, 0, thunk, slot);
            put(arm64::PAGEOFFSET_12L, 0, thunk + 4, slot);
        } else {
            put(amd64::REL32, 0, thunk + 2, slot);
        }
    }

    /// [`Image::fixups`]' of delay-loaded import `f` (each given to `put`:
    /// type, flags, where, to what), as link.exe lists them for the image's
    /// machine. On x64 and ARM64: its address table entry, its thunk's (if
    /// it has one), and its name table entry; then its `__imp_load_`
    /// thunk's. With its DLL's first import (`first`), the DLL's tail
    /// merge's (after the thunk's) and its descriptor's and the tail
    /// merge's function table entry's (after the name table entry's). On
    /// x86, another order (see below).
    fn delay_fixups(
        &self,
        f: u32,
        first: &[u32],
        thunks: &Map<u32, u32>,
        put: &mut dyn FnMut(u16, u16, u32, u32),
    ) {
        let Some(&(d, k)) = self.l.delay_slots.get(&f) else {
            return;
        };
        let types = self.fixup_types();
        let rva = |kind| self.delay_rva(kind);
        let slot = self.import_slot(f);
        let load = rva(ChunkKind::DelayThunk(f));
        let tail = rva(ChunkKind::TailMerge(d));
        let leads = first.get(d as usize) == Some(&f);
        let helper = || {
            let helper = self
                .r
                .names
                .get(self.r.config.target_machine().delay_load_helper())
                .map(|g| self.global(g));
            match helper {
                Some(Target::Rva(h)) => Some(h),
                _ => None,
            }
        };
        let name = match (
            rva(ChunkKind::DelayNames(d)),
            rva(ChunkKind::DelayHintNames),
            self.l.delay_name_offsets.get(&f),
        ) {
            (Some(table), Some(names), Some(&o)) => Some((table + self.l.pointer * k, names + o)),
            _ => None,
        };
        let descriptor = |put: &mut dyn FnMut(u16, u16, u32, u32)| {
            let Some(dir) = rva(ChunkKind::DelayDirectory) else {
                return;
            };
            let c = &self.r.config;
            let at = dir + DELAY_LOAD_DESCRIPTOR * d;
            let fields = [
                (4, rva(ChunkKind::DelayDllName(d))),
                (8, rva(ChunkKind::DelayHandle(d))),
                (12, rva(ChunkKind::DelayAddresses(d))),
                (16, rva(ChunkKind::DelayNames(d))),
                (
                    20,
                    rva(ChunkKind::DelayBound(d)).filter(|_| !c.delay_nobind),
                ),
                (
                    24,
                    rva(ChunkKind::DelayUnload(d)).filter(|_| c.delay_unload),
                ),
            ];
            for (o, to) in fields {
                if let Some(to) = to {
                    put(types.rva, 0, at + o, to);
                }
            }
        };
        if self.x86() {
            use crate::layout::{X86_TAIL_MERGE_DESCRIPTOR, X86_TAIL_MERGE_HELPER};
            // The DLL's descriptor's (with its first import); the address
            // table entry's and the name table entry's; the `__imp_load_`
            // thunk's (`mov eax, slot`, `jmp` to the tail merge); the
            // thunk's; then the tail merge's (`push` of the descriptor,
            // `call` of the helper).
            if leads {
                descriptor(put);
            }
            if let (Some(at), Some(to)) = (slot, load) {
                put(types.pointer, flags::FUNCTION, at, to);
            }
            if let Some((at, to)) = name {
                put(types.rva, 0, at, to);
            }
            if let (Some(load), Some(slot)) = (load, slot) {
                put(i386::DIR32, 0, load + 1, slot);
                if let Some(tail) = tail {
                    put(i386::REL32, 0, load + 6, tail);
                }
            }
            if let (Some(&t), Some(to)) = (thunks.get(&f), slot) {
                self.thunk_fixups(t, to, put);
            }
            if leads && let Some(tail) = tail {
                if let Some(dir) = rva(ChunkKind::DelayDirectory) {
                    put(
                        i386::DIR32,
                        0,
                        tail + crate::n32(X86_TAIL_MERGE_DESCRIPTOR),
                        dir + DELAY_LOAD_DESCRIPTOR * d,
                    );
                }
                if let Some(h) = helper() {
                    put(
                        i386::REL32,
                        flags::FUNCTION,
                        tail + crate::n32(X86_TAIL_MERGE_HELPER),
                        h,
                    );
                }
            }
            return;
        }
        if let (Some(at), Some(to)) = (slot, load) {
            put(types.pointer, flags::FUNCTION, at, to);
        }
        if let (Some(&t), Some(to)) = (thunks.get(&f), slot) {
            self.thunk_fixups(t, to, put);
        }
        if leads && let Some(tail) = tail {
            let dir = rva(ChunkKind::DelayDirectory).map(|dir| dir + DELAY_LOAD_DESCRIPTOR * d);
            if self.arm64() {
                // (`adrp x0, descriptor`, `add x0, x0, its offset`, `bl`
                // the helper.)
                let at = tail + crate::n32(crate::layout::ARM64_TAIL_MERGE_DESCRIPTOR);
                if let Some(dir) = dir {
                    put(arm64::PAGEBASE_REL21, 0, at, dir);
                    put(arm64::PAGEOFFSET_12A, 0, at + 4, dir);
                }
                if let Some(h) = helper() {
                    put(arm64::BRANCH26, flags::FUNCTION, at + 8, h);
                }
            } else {
                use crate::layout::{TAIL_MERGE_DESCRIPTOR, TAIL_MERGE_HELPER};
                if let Some(dir) = dir {
                    put(
                        amd64::REL32,
                        0,
                        tail + crate::n32(TAIL_MERGE_DESCRIPTOR),
                        dir,
                    );
                }
                if let Some(h) = helper() {
                    put(
                        amd64::REL32,
                        flags::FUNCTION,
                        tail + crate::n32(TAIL_MERGE_HELPER),
                        h,
                    );
                }
            }
        }
        if let Some((at, to)) = name {
            put(types.rva, 0, at, to);
        }
        if leads {
            descriptor(put);
            // (The tail merge's function table entry: its start, and on x64
            // its end (the symbol's address, as the others) and its unwind
            // data; ARM64's packed unwind data has no address.)
            if let (Some(e), Some(tail)) = (rva(ChunkKind::TailMergeFunction(d)), tail) {
                put(types.rva, 0, e, tail);
                if !self.arm64() {
                    put(types.rva, 0, e + 4, tail);
                    if let Some(u) = rva(ChunkKind::TailMergeUnwind(d)) {
                        put(types.rva, 0, e + 8, u);
                    }
                }
            }
        }
        if let (Some(load), Some(slot)) = (load, slot) {
            if self.arm64() {
                // (`adrp x17, slot`, `add x17, x17, its offset`, `b` the
                // tail merge.)
                put(arm64::PAGEBASE_REL21, 0, load, slot);
                put(arm64::PAGEOFFSET_12A, 0, load + 4, slot);
                if let Some(tail) = tail {
                    put(arm64::BRANCH26, 0, load + 8, tail);
                }
            } else {
                put(amd64::REL32, 0, load + 3, slot);
                if let Some(tail) = tail {
                    put(amd64::REL32, 0, load + 8, tail);
                }
            }
        }
    }
}
