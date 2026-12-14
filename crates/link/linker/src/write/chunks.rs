//! Each chunk's bytes.

use super::Image;
use super::branches::ARM64_THUNK;
use super::relocator::{Problem, refusal};
use crate::bad_fixup::{BadFixup, Fixup};
use crate::diagnostic::{Code, Diagnostic};
use crate::image_headers::DELAY_LOAD_DESCRIPTOR;
use crate::layout::{ChunkKind, Target};
use crate::object::scn;
use crate::resolve::{Def, FileKind};
use std::mem::size_of;
use turbonop_coff::relocation::{amd64, arm64};
use turbonop_core::{Pod, as_bytes};
use turbonop_pe_image::debug_type;
use turbonop_pe_image::imports::{DelayLoadDescriptor, ImportDescriptor};
use turbonop_pe_image::raw::DebugDirectory;

/// Writes `entry` as entry `index` of the table `table`.
fn put_entry<T: Pod>(table: &mut [u8], index: usize, entry: &T) {
    let at = index * size_of::<T>();
    table[at..at + size_of::<T>()].copy_from_slice(as_bytes(entry));
}

impl<'a> Image<'a> {
    /// Puts `v` in entry `k` of a table of pointers (8 bytes; x86's 4).
    fn put_pointer(&self, out: &mut [u8], k: usize, v: u64) {
        let size = self.l.pointer as usize;
        out[k * size..k * size + size].copy_from_slice(&v.to_le_bytes()[..size]);
    }

    /// An import lookup entry's flag for an import by ordinal (its top
    /// bit: bit 63, x86's 31).
    fn by_ordinal(&self) -> u64 {
        if self.l.pointer == 4 {
            1 << 31
        } else {
            1 << 63
        }
    }

    /// The bytes of the image's section `sec` from `from` to `to` (RVAs),
    /// as its chunks fill them (made apart from the image, on every core);
    /// the gaps between them zeros.
    pub fn section_bytes(&self, sec: &crate::layout::OutputSection, from: u32, to: u32) -> Vec<u8> {
        let mut out = vec![0u8; (to - from) as usize];
        let mut parts: Vec<(u32, &mut [u8])> = Vec::new();
        let mut rest = &mut out[..];
        let mut at = from;
        for &c in &sec.chunks {
            let chunk = &self.l.chunks[c as usize];
            if chunk.uninitialized
                || chunk.size == 0
                || chunk.rva < at
                || chunk.rva + chunk.size > to
            {
                continue;
            }
            let (_, tail) = rest.split_at_mut((chunk.rva - at) as usize);
            let (part, tail) = tail.split_at_mut(chunk.size as usize);
            parts.push((c, part));
            rest = tail;
            at = chunk.rva + chunk.size;
        }
        turbonop_par::for_each_chunk_mut(&mut parts, 64, |part| {
            for (c, bytes) in part.iter_mut() {
                let _ = self.chunk(*c, bytes);
            }
        });
        drop(parts);
        out
    }

    /// A copy of the image's bytes `bytes` at `rva`, with the header
    /// `/DEBUGTYPE:PDATA`'s streams give it: its version (1), the header's
    /// size (32), the bytes' size and address, the image's base.
    pub fn debug_copy(&self, rva: u32, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + bytes.len());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&32u32.to_le_bytes());
        out.extend_from_slice(&crate::n32(bytes.len()).to_le_bytes());
        out.extend_from_slice(&rva.to_le_bytes());
        out.extend_from_slice(&self.base.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(bytes);
        out
    }

    /// Writes chunk `c` into `out` (its bytes in the output); returns
    /// what went wrong, if anything.
    pub(super) fn chunk(&self, c: u32, out: &mut [u8]) -> Vec<Problem> {
        let chunk = &self.l.chunks[c as usize];
        let mut problems: Vec<Problem> = Vec::new();
        match chunk.kind {
            ChunkKind::Input(f, s) => {
                let FileKind::Object { object, .. } = &self.r.files[f as usize].kind else {
                    return problems;
                };
                let sec = &object.sections[s as usize];
                let data = sec.data(object);
                out[..data.len()].copy_from_slice(data);
                // (A discardable section's reference to what isn't in the
                // image, DWARF's to a discarded COMDAT's: left as it is,
                // as link.exe leaves it.)
                let discardable = sec.characteristics & scn::MEM_DISCARDABLE != 0;
                let through_stubs = !self.l.stubs.is_empty()
                    && crate::layout::refers_through_stubs(sec.name(object));
                for rel in sec.relocations(object) {
                    let at = rel.virtual_address.get() as usize;
                    let kind = rel.kind.get();
                    let target = if through_stubs && !matches!(kind, amd64::SECREL | amd64::SECTION)
                    {
                        self.symbol_through_stub(f, rel.symbol_table_index.get())
                    } else {
                        self.symbol(f, rel.symbol_table_index.get())
                    };
                    if discardable && target == Target::None {
                        continue;
                    }
                    // (ARM64: a branch out of reach, to its thunk.)
                    let target = match target {
                        Target::Rva(t) if !self.l.thunks_of.is_empty() => {
                            Target::Rva(self.through_thunk(c, kind, chunk.rva + crate::n32(at), t))
                        }
                        t => t,
                    };
                    // (Which symbol, for a message.)
                    let symbol = || {
                        object
                            .symbols
                            .get(rel.symbol_table_index.get() as usize)
                            .map_or_else(String::new, |s| {
                                String::from_utf8_lossy(s.name(object)).into_owned()
                            })
                    };
                    // (`/FORCE` lets through those link.exe has numbers for.)
                    let mut problem = |code: Option<Code>, message: String| {
                        let forced = code.is_some() && self.r.config.force_unresolved;
                        problems.push(Problem {
                            place: Some((std::cmp::Reverse(f), s)),
                            error: Diagnostic::error(code, message)
                                .forced_if(forced)
                                .about_as_given(&self.r.files[f as usize].name),
                        });
                    };
                    let refused = self.relocator.refused(kind, target);
                    if let Some(why) = refused {
                        let (code, message) =
                            refusal(why, self.relocator.types, kind, &symbol(), s + 1);
                        problem(Some(code), message);
                    }
                    // (A branch refused is out of reach too: said once.)
                    if let Err(bad) = self.relocate(out, at, kind, target, chunk.rva)
                        && !(refused.is_some() && self.arm64())
                    {
                        let offset = rel.virtual_address.get();
                        // (Its symbol isn't one of the object's.)
                        let symbols = object.symbols.len();
                        let (code, message) = if rel.symbol_table_index.get() as usize >= symbols {
                            (
                                Some(Code::BAD_SYMBOL_TABLE),
                                "the object's symbol table is damaged".to_owned(),
                            )
                        } else {
                            bad.message(&Fixup {
                                types: self.relocator.types,
                                kind,
                                symbol: &symbol(),
                                target,
                                section: s + 1,
                                offset,
                                rva: chunk.rva + offset,
                            })
                        };
                        problem(code, message);
                    }
                }
            }
            ChunkKind::Common(_) | ChunkKind::NullImportDescriptor => {}
            ChunkKind::Stubs => {
                // jmp rel32, to each function; the room after them int3.
                out.fill(0xCC);
                for (&g, &n) in &self.l.stubs {
                    let at = 5 * n as usize;
                    let Target::Rva(to) = self.global(g) else {
                        continue;
                    };
                    let disp = i64::from(to) - i64::from(chunk.rva) - at as i64 - 5;
                    out[at] = 0xE9;
                    out[at + 1..at + 5]
                        .copy_from_slice(&i32::try_from(disp).unwrap_or(0).to_le_bytes());
                }
            }
            ChunkKind::Thunk(f) if self.arm64() => {
                // adrp x16, slot; ldr x16, [x16, slot's offset]; br x16
                let slot = self.import_slot(f).unwrap_or(0);
                out[..12].copy_from_slice(&ARM64_THUNK);
                let target = Target::Rva(slot);
                for (at, kind) in [(0, arm64::PAGEBASE_REL21), (4, arm64::PAGEOFFSET_12L)] {
                    let _ = self.relocate(out, at, kind, target, chunk.rva);
                }
            }
            ChunkKind::Thunk(f) if self.x86() => {
                // jmp dword ptr [slot]
                out[..2].copy_from_slice(&[0xFF, 0x25]);
                let slot = self.base + u64::from(self.import_slot(f).unwrap_or(0));
                out[2..6].copy_from_slice(&crate::low32(slot).to_le_bytes());
            }
            ChunkKind::Thunk(f) => {
                // jmp qword ptr [rip + disp32]
                out[..2].copy_from_slice(&[0xFF, 0x25]);
                let slot = self.import_slot(f).unwrap_or(0);
                let disp = i64::from(slot) - i64::from(chunk.rva + 6);
                // (An image is under 4 GB and its IAT and code under 2 GB apart.)
                let disp = i32::try_from(disp).unwrap_or(0);
                out[2..6].copy_from_slice(&disp.to_le_bytes());
            }
            ChunkKind::ImportDirectory => {
                for (slot, &d) in self.l.directory_order.iter().enumerate() {
                    let d = d as usize;
                    let lookup = self
                        .own_chunk(ChunkKind::ImportLookup(crate::n32(d)))
                        .map_or(0, |c| c.rva);
                    let iat = self.l.chunks[self.iat[d] as usize].rva;
                    let names = self.names_rva();
                    put_entry(
                        out,
                        slot,
                        &ImportDescriptor {
                            import_name_table: lookup.into(),
                            time_date_stamp: 0.into(),
                            forwarder_chain: 0.into(),
                            name: (names + self.l.dll_name_offsets[d]).into(),
                            import_address_table: iat.into(),
                        },
                    );
                }
            }
            ChunkKind::ImportLookup(d) | ChunkKind::ImportAddresses(d) => {
                let names = self.names_rva();
                for (k, &f) in self.l.dlls[d as usize].imports.iter().enumerate() {
                    let FileKind::Import { import, .. } = &self.r.files[f as usize].kind else {
                        continue;
                    };
                    let v: u64 = match self.l.name_offsets.get(&f) {
                        Some(&o) => u64::from(names + o),
                        // By ordinal.
                        None => self.by_ordinal() | u64::from(import.ordinal_or_hint),
                    };
                    self.put_pointer(out, k, v);
                }
            }
            ChunkKind::ImportNames => {
                for dll in &self.l.dlls {
                    for &f in &dll.imports {
                        let FileKind::Import { import, .. } = &self.r.files[f as usize].kind else {
                            continue;
                        };
                        if let (Some(&o), Some(n)) =
                            (self.l.name_offsets.get(&f), import.import_name())
                        {
                            let o = o as usize;
                            out[o..o + 2].copy_from_slice(&import.ordinal_or_hint.to_le_bytes());
                            out[o + 2..o + 2 + n.len()].copy_from_slice(n);
                        }
                    }
                }
                for (d, dll) in self.l.dlls.iter().enumerate() {
                    let o = self.l.dll_name_offsets[d] as usize;
                    out[o..o + dll.name.len()].copy_from_slice(dll.name);
                }
            }
            ChunkKind::Exports => {
                if let Some(t) = &self.l.exports {
                    t.directory.write(
                        out,
                        chunk.rva,
                        &t.dll_name,
                        // link.exe's export directory's time stamp.
                        u32::MAX,
                        |i| match t.targets[i] {
                            u32::MAX => 0,
                            g => self.rva_of(g).unwrap_or(0),
                        },
                    );
                }
            }
            ChunkKind::GuardTable(i) => {
                // The targets' RVAs, ascending, each once (each with a
                // metadata byte, if a function has one; the long-jump
                // table's room after them zeros).
                let g = &self.l.guard;
                let mut rvas: Vec<(u32, u8)> = g
                    .table(i)
                    .iter()
                    .filter_map(|p| {
                        let rva = match *p {
                            crate::guard::Place::Chunk(c, off) => {
                                Some(self.l.chunks[c as usize].rva + off)
                            }
                            crate::guard::Place::Slot(f) => self.import_slot(f),
                        }?;
                        Some((rva, g.function_flags.get(p).copied().unwrap_or(0)))
                    })
                    .collect();
                rvas.sort_unstable();
                let size = crate::guard::entry_size(g) as usize;
                for (k, (v, flags)) in rvas.into_iter().enumerate() {
                    out[size * k..size * k + 4].copy_from_slice(&v.to_le_bytes());
                    if size == 5 {
                        out[size * k + 4] = flags;
                    }
                }
            }
            ChunkKind::Empty
            | ChunkKind::DelayNullDescriptor
            | ChunkKind::DelayBound(_)
            | ChunkKind::DelayBoundRoom
            | ChunkKind::DelayHandle(_) => {}
            ChunkKind::DelayDirectory => {
                let c = &self.r.config;
                for d in 0..crate::n32(self.l.delay_dlls.len()) {
                    let rva = |k| self.delay_rva(k).unwrap_or(0);
                    let bound = if c.delay_nobind {
                        0
                    } else {
                        rva(ChunkKind::DelayBound(d))
                    };
                    let unload = if c.delay_unload {
                        rva(ChunkKind::DelayUnload(d))
                    } else {
                        0
                    };
                    put_entry(
                        out,
                        d as usize,
                        &DelayLoadDescriptor {
                            attributes: 1.into(), // its addresses are RVAs
                            dll_name: rva(ChunkKind::DelayDllName(d)).into(),
                            module_handle: rva(ChunkKind::DelayHandle(d)).into(),
                            import_address_table: rva(ChunkKind::DelayAddresses(d)).into(),
                            import_name_table: rva(ChunkKind::DelayNames(d)).into(),
                            bound_import_address_table: bound.into(),
                            unload_information_table: unload.into(),
                            time_date_stamp: 0.into(), // not bound
                        },
                    );
                }
            }
            ChunkKind::DelayNames(d) => {
                let names = self.delay_rva(ChunkKind::DelayHintNames).unwrap_or(0);
                for (k, &f) in self.l.delay_tables[d as usize].iter().enumerate() {
                    let FileKind::Import { import, .. } = &self.r.files[f as usize].kind else {
                        continue;
                    };
                    let v: u64 = match self.l.delay_name_offsets.get(&f) {
                        Some(&o) => u64::from(names + o),
                        None => self.by_ordinal() | u64::from(import.ordinal_or_hint),
                    };
                    self.put_pointer(out, k, v);
                }
            }
            ChunkKind::DelayHintNames => {
                for dll in &self.l.delay_dlls {
                    for &f in &dll.imports {
                        let FileKind::Import { import, .. } = &self.r.files[f as usize].kind else {
                            continue;
                        };
                        if let (Some(&o), Some(n)) =
                            (self.l.delay_name_offsets.get(&f), import.import_name())
                        {
                            let o = o as usize;
                            out[o..o + 2].copy_from_slice(&import.ordinal_or_hint.to_le_bytes());
                            out[o + 2..o + 2 + n.len()].copy_from_slice(n);
                        }
                    }
                }
            }
            ChunkKind::DelayAddresses(d) | ChunkKind::DelayUnload(d) => {
                // Each slot starts at its import's __imp_load_ thunk.
                for (k, &f) in self.l.delay_tables[d as usize].iter().enumerate() {
                    let thunk = self.delay_rva(ChunkKind::DelayThunk(f)).unwrap_or(0);
                    let v = self.base + u64::from(thunk);
                    self.put_pointer(out, k, v);
                }
            }
            ChunkKind::DelayDllName(d) => {
                let name = self.l.delay_dlls[d as usize].name;
                out[..name.len()].copy_from_slice(name);
            }
            ChunkKind::TailMerge(d) if self.x86() => {
                use crate::layout::{
                    X86_TAIL_MERGE, X86_TAIL_MERGE_DESCRIPTOR, X86_TAIL_MERGE_HELPER,
                };
                let descriptor = self.delay_rva(ChunkKind::DelayDirectory).unwrap_or(0)
                    + DELAY_LOAD_DESCRIPTOR * d;
                out[..X86_TAIL_MERGE.len()].copy_from_slice(&X86_TAIL_MERGE);
                let at = X86_TAIL_MERGE_DESCRIPTOR;
                let va = crate::low32(self.base + u64::from(descriptor));
                out[at..at + 4].copy_from_slice(&va.to_le_bytes());
                let helper = self
                    .r
                    .names
                    .get(self.r.config.target_machine().delay_load_helper())
                    .map_or(Target::None, |g| self.global(g));
                match helper {
                    Target::Rva(h) => {
                        let at = X86_TAIL_MERGE_HELPER;
                        let rel = i64::from(h) - i64::from(chunk.rva + crate::n32(at) + 4);
                        out[at..at + 4]
                            .copy_from_slice(&i32::try_from(rel).unwrap_or(0).to_le_bytes());
                    }
                    _ => {
                        problems.push(Problem::of_link(
                            "___delayLoadHelper2@8 is not defined (delayimp.lib)".into(),
                        ));
                    }
                }
            }
            ChunkKind::TailMerge(d) => {
                use crate::layout::{TAIL_MERGE, TAIL_MERGE_DESCRIPTOR, TAIL_MERGE_HELPER};
                let descriptor = self.delay_rva(ChunkKind::DelayDirectory).unwrap_or(0)
                    + DELAY_LOAD_DESCRIPTOR * d;
                if self.arm64() {
                    use crate::layout::{ARM64_TAIL_MERGE, ARM64_TAIL_MERGE_DESCRIPTOR as AT};
                    for (k, w) in ARM64_TAIL_MERGE.iter().enumerate() {
                        out[4 * k..4 * k + 4].copy_from_slice(&w.to_le_bytes());
                    }
                    let helper = self
                        .r
                        .names
                        .get(self.r.config.target_machine().delay_load_helper())
                        .map_or(Target::None, |g| self.global(g));
                    if helper == Target::None {
                        problems.push(Problem::of_link(
                            "__delayLoadHelper2 is not defined (delayimp.lib)".into(),
                        ));
                    }
                    let to = Target::Rva(descriptor);
                    for (at, kind, to) in [
                        (AT, arm64::PAGEBASE_REL21, to),
                        (AT + 4, arm64::PAGEOFFSET_12A, to),
                        (AT + 8, arm64::BRANCH26, helper),
                    ] {
                        if let Err(bad) = self.relocate(out, at, kind, to, chunk.rva) {
                            problems.push(self.own_problem(bad, at, kind, to, chunk.rva));
                        }
                    }
                    return problems;
                }
                out[..TAIL_MERGE.len()].copy_from_slice(&TAIL_MERGE);
                let helper = self
                    .r
                    .names
                    .get(self.r.config.target_machine().delay_load_helper())
                    .map(|g| self.global(g));
                let helper = match helper {
                    Some(Target::Rva(h)) => h,
                    _ => {
                        problems.push(Problem::of_link(
                            "__delayLoadHelper2 is not defined (delayimp.lib)".into(),
                        ));
                        0
                    }
                };
                for (at, to) in [
                    (TAIL_MERGE_DESCRIPTOR, descriptor),
                    (TAIL_MERGE_HELPER, helper),
                ] {
                    let from = i64::from(chunk.rva) + i64::from(crate::n32(at)) + 4;
                    let disp = i32::try_from(i64::from(to) - from).unwrap_or(0);
                    out[at..at + 4].copy_from_slice(&disp.to_le_bytes());
                }
            }
            ChunkKind::TailMergeUnwind(_) if self.arm64() => {}
            ChunkKind::TailMergeUnwind(_) => {
                out[..8].copy_from_slice(&crate::layout::TAIL_MERGE_UNWIND);
            }
            ChunkKind::TailMergeFunction(d) if self.arm64() => {
                let start = self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or(0);
                out[0..4].copy_from_slice(&start.to_le_bytes());
                out[4..8].copy_from_slice(&crate::layout::ARM64_TAIL_MERGE_UNWIND.to_le_bytes());
            }
            ChunkKind::TailMergeFunction(d) => {
                let start = self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or(0);
                let unwind = self.delay_rva(ChunkKind::TailMergeUnwind(d)).unwrap_or(0);
                out[0..4].copy_from_slice(&start.to_le_bytes());
                out[4..8]
                    .copy_from_slice(&(start + crate::layout::TAIL_MERGE_FUNCTION).to_le_bytes());
                out[8..12].copy_from_slice(&unwind.to_le_bytes());
            }
            ChunkKind::DelayThunk(f) if self.arm64() => {
                // adrp x17, slot; add x17, x17, slot's offset; b tail merge
                let (d, _) = self.l.delay_slots.get(&f).copied().unwrap_or((0, 0));
                let slot = Target::Rva(self.import_slot(f).unwrap_or(0));
                let tail = Target::Rva(self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or(0));
                for (k, w) in [0x9000_0011u32, 0x9100_0231, 0x1400_0000]
                    .iter()
                    .enumerate()
                {
                    out[4 * k..4 * k + 4].copy_from_slice(&w.to_le_bytes());
                }
                for (at, kind, to) in [
                    (0, arm64::PAGEBASE_REL21, slot),
                    (4, arm64::PAGEOFFSET_12A, slot),
                    (8, arm64::BRANCH26, tail),
                ] {
                    if let Err(bad) = self.relocate(out, at, kind, to, chunk.rva) {
                        problems.push(self.own_problem(bad, at, kind, to, chunk.rva));
                    }
                }
            }
            ChunkKind::DelayThunk(f) if self.x86() => {
                // mov eax, slot; jmp tail merge
                let (d, _) = self.l.delay_slots.get(&f).copied().unwrap_or((0, 0));
                let slot = self.base + u64::from(self.import_slot(f).unwrap_or(0));
                let tail = self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or(0);
                out[0] = 0xB8;
                out[1..5].copy_from_slice(&crate::low32(slot).to_le_bytes());
                out[5] = 0xE9;
                let rel = i64::from(tail) - i64::from(chunk.rva + 10);
                out[6..10].copy_from_slice(&i32::try_from(rel).unwrap_or(0).to_le_bytes());
            }
            ChunkKind::DelayThunk(f) => {
                // lea rax, [rip + slot]; jmp tail merge
                let (d, _) = self.l.delay_slots.get(&f).copied().unwrap_or((0, 0));
                let slot = self.import_slot(f).unwrap_or(0);
                let tail = self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or(0);
                let rel = |to: u32, end: u32| {
                    i32::try_from(i64::from(to) - i64::from(chunk.rva + end)).unwrap_or(0)
                };
                out[..3].copy_from_slice(&[0x48, 0x8D, 0x05]);
                out[3..7].copy_from_slice(&rel(slot, 7).to_le_bytes());
                out[7] = 0xE9;
                out[8..12].copy_from_slice(&rel(tail, 12).to_le_bytes());
            }
            ChunkKind::LocalImport(g) => {
                if let Def::LocalImport(t) = self.r.globals[g as usize].def {
                    let va = match self.global(t) {
                        Target::Rva(r) => self.base + u64::from(r),
                        Target::Absolute(v) => v,
                        Target::None => 0,
                    };
                    self.put_pointer(out, 0, va);
                }
            }
            ChunkKind::SafeSehTable => {
                // The handlers' RVAs, ascending.
                let mut rvas: Vec<u32> = self
                    .l
                    .safe_seh
                    .iter()
                    .flatten()
                    .map(|&(c, off)| self.l.chunks[c as usize].rva + off)
                    .collect();
                rvas.sort_unstable();
                rvas.dedup();
                for (k, v) in rvas.into_iter().enumerate() {
                    out[4 * k..4 * k + 4].copy_from_slice(&v.to_le_bytes());
                }
            }
            ChunkKind::VolatileMetadata => {
                // Size 0x18, version 0x80008000, no tables.
                out[..8].copy_from_slice(&[0x18, 0, 0, 0, 0, 0x80, 0, 0x80]);
            }
            ChunkKind::DebugDirectory => {
                for (i, ty) in crate::layout::debug_entries(&self.r.config)
                    .into_iter()
                    .enumerate()
                {
                    let Some(d) = self.own_chunk(crate::layout::debug_data(ty)) else {
                        continue;
                    };
                    // (The COFF groups' list is shorter than its room.)
                    let size = if ty == debug_type::POGO {
                        self.coff_groups()
                            .iter()
                            .map(|(_, _, name)| 8 + ((crate::n32(name.len()) + 1 + 3) & !3))
                            .sum::<u32>()
                            + 4
                    } else {
                        d.size
                    };
                    put_entry(
                        out,
                        i,
                        &DebugDirectory {
                            characteristics: 0.into(),
                            time_date_stamp: self.stamp.into(),
                            major_version: 0.into(),
                            minor_version: 0.into(),
                            kind: ty.into(),
                            size_of_data: size.into(),
                            address_of_raw_data: d.rva.into(),
                            pointer_to_raw_data: self.file_offset(d.rva).into(),
                        },
                    );
                }
            }
            ChunkKind::ExDllCharacteristics => {
                out[..4].copy_from_slice(&self.r.config.ex_dll_characteristics().to_le_bytes());
            }
            ChunkKind::CoffGroups => {
                // Its signature: `LTCG` in an LTCG link (with /LTCG, or /GL
                // objects without it), as link.exe signs it; 0 otherwise.
                if self.r.config.ltcg || self.r.ltcg {
                    out[..4].copy_from_slice(b"GCTL");
                }
                let mut at = 4usize;
                for (start, size, name) in self.coff_groups() {
                    out[at..at + 4].copy_from_slice(&start.to_le_bytes());
                    out[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
                    out[at + 8..at + 8 + name.len()].copy_from_slice(name);
                    at += 8 + ((name.len() + 1 + 3) & !3);
                }
            }
            ChunkKind::Repro => {
                // The hash's length; the hash is filled in once the image is.
                out[..4].copy_from_slice(&32u32.to_le_bytes());
            }
            ChunkKind::CodeView => {
                // RSDS, the GUID (filled in once the PDB, or /Brepro's
                // hash, gives it), the age, the PDB's name.
                out[..4].copy_from_slice(b"RSDS");
                out[20..24].copy_from_slice(&1u32.to_le_bytes());
                let n = &self.l.codeview_name;
                out[24..24 + n.len()].copy_from_slice(n);
            }
            ChunkKind::VcFeature => {
                for (i, v) in self.vc_features().iter().enumerate() {
                    out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
                }
            }
            ChunkKind::Resources | ChunkKind::ResourceData => {
                // The section's bytes, of which this chunk is the directory
                // or the data (the data right after the directory).
                if let Some(r) = &self.l.resources {
                    let data = chunk.kind == ChunkKind::ResourceData;
                    let start = if data {
                        chunk.rva - r.directory_size
                    } else {
                        chunk.rva
                    };
                    let mut all = vec![0u8; r.size as usize];
                    r.write(&mut all, start);
                    let part = if data {
                        &all[r.directory_size as usize..]
                    } else {
                        &all[..r.directory_size as usize]
                    };
                    out[..part.len()].copy_from_slice(part);
                }
            }
            ChunkKind::BaseRelocations => {
                out[..self.l.base_relocations.len()].copy_from_slice(&self.l.base_relocations);
            }
        }
        problems
    }

    pub fn names_rva(&self) -> u32 {
        self.own_chunk(ChunkKind::ImportNames).map_or(0, |c| c.rva)
    }

    pub fn relocate(
        &self,
        out: &mut [u8],
        at: usize,
        kind: u16,
        target: Target,
        rva: u32,
    ) -> Result<(), BadFixup> {
        self.relocator.relocate(out, at, kind, target, rva)
    }

    /// A relocation of the linker's own code that can't be applied.
    fn own_problem(
        &self,
        bad: BadFixup,
        at: usize,
        kind: u16,
        target: Target,
        rva: u32,
    ) -> Problem {
        let (_, message) = bad.message(&Fixup {
            types: self.relocator.types,
            kind,
            symbol: "",
            target,
            section: 0,
            offset: crate::n32(at),
            rva: rva + crate::n32(at),
        });
        Problem::of_link(message)
    }
}
