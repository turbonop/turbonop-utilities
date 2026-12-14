//! The publics: the image's external symbols.

use super::entry::{Entry, LINKER_DEFINED};
use super::places::Map;
use crate::image_headers::DELAY_LOAD_DESCRIPTOR;
use crate::layout::{ChunkKind, Target};
use crate::resolve::{Def, FileKind, NONE, Synthetic};

/// The absolute symbols link.exe defines in every x64 image (listed whether
/// or not anything refers to them), each 0 unless the link gives it a
/// value.
const ABSOLUTES: &[&[u8]] = &[
    b"__AbsoluteZero",
    b"___safe_se_handler_count",
    b"___safe_se_handler_table",
    b"__arm64x_extra_rfe_table",
    b"__arm64x_extra_rfe_table_size",
    b"__arm64x_native_entrypoint",
    b"__arm64x_redirection_metadata",
    b"__arm64x_redirection_metadata_count",
    b"__dynamic_value_reloc_table",
    b"__enclave_config",
    b"__guard_check_icall_a64n_fptr",
    b"__guard_eh_cont_count",
    b"__guard_eh_cont_table",
    b"__guard_fids_count",
    b"__guard_fids_table",
    b"__guard_flags",
    b"__guard_iat_count",
    b"__guard_iat_table",
    b"__guard_longjmp_count",
    b"__guard_longjmp_table",
    b"__hybrid_auxiliary_delayload_iat",
    b"__hybrid_auxiliary_delayload_iat_copy",
    b"__hybrid_auxiliary_iat",
    b"__hybrid_auxiliary_iat_copy",
    b"__hybrid_code_map",
    b"__hybrid_code_map_count",
    b"__hybrid_image_info_bitfield",
    b"__x64_code_ranges_to_entry_points",
    b"__x64_code_ranges_to_entry_points_count",
];

impl Map<'_> {
    /// The publics, in no order.
    pub fn publics(&self) -> Vec<Entry> {
        let (r, machine) = (self.r, self.r.config.target_machine());
        // (x86's decorated, but for the SafeSEH table's names, which are the
        // same on every machine.)
        let absolutes: Vec<Vec<u8>> = ABSOLUTES
            .iter()
            .map(|&name| {
                if name.starts_with(b"___safe_se") {
                    name.to_vec()
                } else {
                    machine.symbol(name)
                }
            })
            .collect();
        let mut publics: Vec<Entry> = absolutes.iter().map(|name| self.linkers(name)).collect();
        // With /GUARD and no load configuration (LNK4266), link.exe lists
        // `_load_config_used` at the image base, its own.
        let load_config = machine.symbol(b"_load_config_used");
        if r.config.guarded()
            && let Some(g) = r.names.get(&load_config[..])
            && r.globals[g as usize].def == Def::Undefined
        {
            publics.push(Entry::at_base(self.image.base, &load_config));
        }
        // (Each global's place, on every core: its symbol in its defining
        // object found by an index made once, not by a search of the
        // object's symbols for each one.)
        let symbol_of = symbols_of_globals(r);
        let all: Vec<u32> = (0..crate::n32(r.globals.len())).collect();
        publics.extend(turbonop_par::map_chunks(&all, 4096, |run| {
            let mut publics = Vec::new();
            for &g in run {
                let name = r.globals[g as usize].name;
                if !absolutes.iter().any(|a| a == name) {
                    self.add_global(g, &symbol_of, &mut publics);
                }
            }
            publics
        }));
        self.add_delay_loaded(&mut publics);
        // (link.exe lists __volatile_metadata whenever it writes it.)
        let volatile = machine.symbol(b"__volatile_metadata");
        if !r.names.contains_key(&volatile[..])
            && let Some(c) = self.image.own_chunk(ChunkKind::VolatileMetadata)
        {
            publics.push(self.at(c.rva, volatile, LINKER_DEFINED.into()));
        }
        publics
    }

    /// The line of `name`, one of [`ABSOLUTES`]: where it is (a `/GUARD`
    /// table's), or its value.
    fn linkers(&self, name: &[u8]) -> Entry {
        match self.r.names.get(name).map(|g| self.image.global(g)) {
            Some(Target::Rva(rva)) => self.at(rva, name.to_vec(), LINKER_DEFINED.into()),
            Some(Target::Absolute(v)) => Entry::absolute(v, name),
            _ => Entry::absolute(0, name),
        }
    }

    /// Adds global `g`'s lines: where its definition is. (`symbol_of`:
    /// [`symbols_of_globals`].)
    fn add_global(&self, g: u32, symbol_of: &[u32], publics: &mut Vec<Entry>) {
        let (r, image) = (self.r, self.image);
        let name = r.globals[g as usize].name;
        let linker_defined = |rva: u32| self.at(rva, name.to_vec(), LINKER_DEFINED.into());
        match r.globals[g as usize].def {
            Def::Section { file, .. } => {
                // An import library's own pieces: where turbonop-link's tables
                // put them.
                if let Some(piece) = &r.files[file as usize].idata {
                    if let Some(rva) = self.piece_rva(piece, name) {
                        publics.push(self.at(rva, name.to_vec(), self.file_origin(file)));
                    }
                } else {
                    let origin = |k| self.symbol_origin(file, k);
                    publics.extend(self.in_section(g, name, symbol_of, origin));
                }
            }
            // An alternate name: listed at what it names, as that.
            Def::Alias(_) => {
                let t = r.definition(g);
                match r.globals[t as usize].def {
                    Def::Section { file, .. } if r.files[file as usize].idata.is_none() => {
                        let origin = |_| self.file_origin(file);
                        publics.extend(self.in_section(t, name, symbol_of, origin));
                    }
                    Def::ImportThunk(f) => publics.extend(self.thunk(f, name)),
                    Def::ImportAddress(f) => publics.extend(self.import_address(f, name)),
                    _ => {}
                }
            }
            Def::Common { .. } => {
                let rva = image.rva_of(g);
                publics.extend(rva.map(|rva| self.at(rva, name.to_vec(), "<common>".into())));
            }
            Def::ImportAddress(f) => {
                publics.extend(self.import_address(f, name));
                // A delay-loaded import's thunk, `__imp_load_x`.
                if self.l.delay_slots.contains_key(&f)
                    && let Some(rest) = name.strip_prefix(b"__imp_")
                    && let Some(rva) = image.delay_rva(ChunkKind::DelayThunk(f))
                {
                    let name = [b"__imp_load_", rest].concat();
                    publics.push(self.at(rva, name, self.file_origin(f)).of_function(false));
                }
            }
            Def::ImportThunk(f) => publics.extend(self.thunk(f, name)),
            // An object's absolute symbol.
            Def::Absolute(v) => publics.push(Entry::absolute(v, name)),
            Def::Synthetic(Synthetic::ImageBase) => {
                // (Only __ImageBase itself: not a function override's name,
                // `f_$fo$`, which link.exe doesn't list.)
                let own = r.config.target_machine().symbol(b"__ImageBase");
                if r.globals[g as usize].referenced_by != NONE && name == own {
                    publics.push(Entry::at_base(image.base, name));
                }
            }
            Def::LocalImport(_) => publics.extend(image.rva_of(g).map(linker_defined)),
            Def::Synthetic(Synthetic::VolatileMetadata) => match image.rva_of(g) {
                Some(rva) => publics.push(linker_defined(rva)),
                // (ARM64's has none: link.exe lists it absolute, 0.)
                None if r.config.target_machine().is_arm64() => {
                    publics.push(Entry::absolute(0, name));
                }
                None => {}
            },
            _ => {}
        }
    }

    /// The line of `name`, which is global `g`, in an object's section;
    /// `origin` says what the object is called by `g`'s symbol there (its
    /// index), if it has one.
    fn in_section(
        &self,
        g: u32,
        name: &[u8],
        symbol_of: &[u32],
        origin: impl FnOnce(Option<usize>) -> String,
    ) -> Option<Entry> {
        let Def::Section {
            file,
            section,
            value,
        } = self.r.globals[g as usize].def
        else {
            return None;
        };
        let c = self.chunk_of(file, section)?;
        let FileKind::Object {
            object, globals, ..
        } = &self.r.files[file as usize].kind
        else {
            return None;
        };
        let k = symbol_of[g as usize];
        let k = (k != u32::MAX && globals.get(k as usize) == Some(&g)).then_some(k as usize);
        let rva = self.l.chunks[c as usize].rva.wrapping_add(value);
        let entry = self.at(rva, name.to_vec(), origin(k));
        let function = k
            .and_then(|k| object.symbols.get(k))
            .is_some_and(|s| turbonop_coff::symbol_type::is_function(s.ty));
        Some(if function {
            entry.of_function(self.is_inline(c))
        } else {
            entry
        })
    }

    /// The line of `name`, import file `f`'s thunk.
    fn thunk(&self, f: u32, name: &[u8]) -> Option<Entry> {
        let &c = self.l.thunk_chunks.get(&f)?;
        let rva = self.l.chunks[c as usize].rva;
        let entry = self.at(rva, name.to_vec(), self.file_origin(f));
        Some(entry.of_function(false))
    }

    /// The line of `name`, import file `f`'s slot in the address table.
    fn import_address(&self, f: u32, name: &[u8]) -> Option<Entry> {
        let rva = self.image.import_slot(f)?;
        Some(self.at(rva, name.to_vec(), self.file_origin(f)))
    }

    /// Adds the delay-load tables' symbols, as link.exe names what it builds
    /// for each delay-loaded DLL (from its first import's library).
    fn add_delay_loaded(&self, publics: &mut Vec<Entry>) {
        let l = self.l;
        for (d, dll) in l.delay_dlls.iter().enumerate() {
            let d = crate::n32(d);
            let Some(&first) = dll.imports.first() else {
                continue;
            };
            let from = self.file_origin(first);
            let underscored: Vec<u8> = dll
                .name
                .iter()
                .map(|&b| if b == b'.' { b'_' } else { b })
                .collect();
            let lower = underscored.to_ascii_lowercase();
            let stem = crate::resolve::dll_stem(dll.name);
            let named = |prefix: &[u8], rest: &[u8]| [prefix, rest].concat();
            let n = l.pointer * crate::n32(dll.imports.len());
            let mut put = |kind: ChunkKind, plus: u32, name: Vec<u8>| {
                if let Some(rva) = self.image.delay_rva(kind) {
                    publics.push(self.at(rva + plus, name, from.clone()));
                }
            };
            put(
                ChunkKind::TailMerge(d),
                0,
                crate::layout::tail_merge_name(dll.name),
            );
            put(ChunkKind::DelayDllName(d), 0, named(b"__sz_", &underscored));
            put(
                ChunkKind::DelayHandle(d),
                0,
                named(b"__hmod__", &underscored),
            );
            put(
                ChunkKind::DelayDirectory,
                DELAY_LOAD_DESCRIPTOR * d,
                named(b"__DELAY_IMPORT_DESCRIPTOR_", &lower),
            );
            if d == 0 {
                put(
                    ChunkKind::DelayNullDescriptor,
                    0,
                    b"__NULL_DELAY_IMPORT_DESCRIPTOR".to_vec(),
                );
            }
            let thunk = |suffix: &[u8]| [b"\x7f", stem, b"_NULL_THUNK_DATA_", suffix].concat();
            put(ChunkKind::DelayNames(d), n, thunk(b"DLN"));
            let mark = l.delay_bound_mark.get(d as usize).copied().unwrap_or(1);
            put(ChunkKind::DelayBound(d), l.pointer * mark, thunk(b"DLB"));
            put(ChunkKind::DelayAddresses(d), n, thunk(b"DLA"));
            put(ChunkKind::DelayUnload(d), n, thunk(b"DLU"));
        }
    }
}

/// Each global's symbol (its index) in the object that defines it, the
/// first of its name there; `u32::MAX` for one no object's section
/// defines. Made on every core.
fn symbols_of_globals(r: &crate::resolve::Resolved) -> Vec<u32> {
    let files: Vec<u32> = (0..crate::n32(r.files.len())).collect();
    let found = turbonop_par::map(&files, 16, |&f| {
        let FileKind::Object { globals, .. } = &r.files[f as usize].kind else {
            return Vec::new();
        };
        globals
            .iter()
            .enumerate()
            .filter(|&(_, &g)| {
                g != NONE
                    && matches!(r.globals[g as usize].def, Def::Section { file, .. } if file == f)
            })
            .map(|(k, &g)| (g, crate::n32(k)))
            .collect::<Vec<_>>()
    });
    let mut out = vec![u32::MAX; r.globals.len()];
    for (g, k) in found.into_iter().flatten() {
        let slot = &mut out[g as usize];
        if *slot == u32::MAX {
            *slot = k;
        }
    }
    out
}
