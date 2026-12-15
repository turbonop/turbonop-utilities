//! The section contributions: which module each piece of the image is from,
//! by section and offset. The import tables' pieces as link.exe lists them,
//! each its module's: an import's lookup and address entries, hint/name and
//! thunk (`Import:`'s); a DLL's directory entry, name, and tables'
//! terminators (its descriptor and null thunk objects'); the null directory
//! entry (the null import descriptor's).

use super::import_modules::{FirstThunk, ImportModules};
use super::linker_modules::{
    DELAY_NAME_CHARACTERISTICS, IMPORT_NAME_CHARACTERISTICS, THUNK_CHARACTERISTICS, aligned,
};
use super::modules::data_crcs;
use super::numbering::ObjectModules;
use crate::image_headers::{DELAY_LOAD_DESCRIPTOR, IMPORT_DESCRIPTOR};
use crate::index::{ChunkId, DelayDllId, DllId, FileId, SectionId};
use crate::layout::{Chunk, ChunkKind, Dll, Layout, OutputSection};
use crate::object::{Section, scn};
use crate::resolve::{FileKind, Resolved};
use turbonop_hash::Map;
use turbonop_pdb_write::StreamBytes;
use turbonop_pdb_write::dbi::{Contrib, ModuleId, ModuleInfo};

/// Uninitialized data's characteristics in its contribution, but for its
/// alignment: a COMDAT.
const UNINITIALIZED: u32 =
    scn::CNT_UNINITIALIZED_DATA | scn::LNK_COMDAT | scn::MEM_READ | scn::MEM_WRITE;

/// A piece of a chunk, a module's.
struct Piece {
    /// Its offset in the chunk.
    at: u32,
    size: u32,
    module: ModuleId,
    characteristics: u32,
}

/// What the contributions are made of.
pub struct Contributors<'a> {
    pub r: &'a Resolved,
    pub l: &'a Layout,
    pub objects: &'a ObjectModules,
    pub imports: &'a ImportModules<'a>,
}

impl Contributors<'_> {
    /// The image's contributions. (Made on every core, by stretches of the
    /// chunks in order.)
    pub fn list(&self) -> Vec<Contrib> {
        const STRETCH: usize = 1 << 15;
        /// A stretch's contributions, and the input section of each (for its
        /// contents' CRC).
        type Made = (Vec<Contrib>, Vec<Option<(FileId, SectionId)>>);
        // (Each chunk, with its section.)
        let l = self.l;
        let order: Vec<(u16, ChunkId)> = l
            .sections
            .iter()
            .enumerate()
            .flat_map(|(i, sec)| {
                let section = u16::try_from(i + 1).unwrap_or(u16::MAX);
                sec.chunks.iter().map(move |&c| (section, c))
            })
            .collect();
        let made: Vec<Made> = turbonop_par::map_range(order.len().div_ceil(STRETCH), 1, |k| {
            let mut contribs = Vec::new();
            let mut inputs = Vec::new();
            let mut pieces = Vec::new();
            for &(section, c) in &order[k * STRETCH..((k + 1) * STRETCH).min(order.len())] {
                let sec = &self.l.sections[usize::from(section) - 1];
                let chunk = &self.l.chunks[c];
                if chunk.size == 0 || !self.is_listed(chunk) {
                    continue;
                }
                pieces.clear();
                self.pieces(chunk, sec, &mut pieces);
                let input = match chunk.kind {
                    ChunkKind::Input(f, s) => Some((f, s)),
                    _ => None,
                };
                for piece in &pieces {
                    inputs.push(input);
                    contribs.push(Contrib {
                        section,
                        offset: chunk.rva - sec.rva + piece.at,
                        size: piece.size,
                        characteristics: piece.characteristics,
                        module: piece.module,
                        data_crc: 0,
                        reloc_crc: 0,
                    });
                }
            }
            (contribs, inputs)
        });
        let mut contribs = Vec::with_capacity(made.iter().map(|m| m.0.len()).sum());
        let mut inputs: Vec<Option<(FileId, SectionId)>> = Vec::with_capacity(contribs.capacity());
        for (c, i) in made {
            contribs.extend(c);
            inputs.extend(i);
        }
        for (c, crc) in contribs.iter_mut().zip(data_crcs(self.r, &inputs)) {
            c.data_crc = crc;
        }
        contribs
    }

    /// Whether `chunk` is listed: not the base relocations, nor the function
    /// table, which the linker sorts, nor the room after the delay-loaded
    /// DLLs' bound tables. (link.exe lists none of them.)
    fn is_listed(&self, chunk: &Chunk) -> bool {
        let incremental = self.r.config.incremental_layout();
        match chunk.kind {
            ChunkKind::BaseRelocations | ChunkKind::DelayBoundRoom => false,
            ChunkKind::TailMergeFunction(_) => incremental,
            ChunkKind::Input(f, s) => match &self.r.files[f].kind {
                FileKind::Object { object, .. } => {
                    self.l.pointer == 4
                        || incremental
                        || !object.sections[s].name(object).starts_with(b".pdata")
                }
                FileKind::Import { .. } => false,
            },
            _ => true,
        }
    }

    /// Adds the pieces of `chunk`, in section `sec`, to `out`.
    fn pieces(&self, chunk: &Chunk, sec: &OutputSection, out: &mut Vec<Piece>) {
        let (l, imports) = (self.l, self.imports);
        // (All of it one module's.)
        let (module, characteristics) = match chunk.kind {
            ChunkKind::Input(f, s) => {
                let FileKind::Object { object, .. } = &self.r.files[f].kind else {
                    return;
                };
                let module = self.objects.of_section(self.r, f, s);
                let characteristics = object.sections[s].characteristics;
                (
                    module.unwrap_or(ModuleId::NONE),
                    aligned(characteristics, chunk.align),
                )
            }
            // (The export directory, as link.exe has it: no alignment.)
            ChunkKind::Exports => {
                let module = self.objects.export.unwrap_or(imports.linker());
                (module, sec.characteristics)
            }
            ChunkKind::Common(_) => (imports.linker(), aligned(UNINITIALIZED, chunk.align)),
            ChunkKind::Thunk(f) | ChunkKind::DelayThunk(f) => (
                imports.of_import(f),
                aligned(THUNK_CHARACTERISTICS, chunk.align),
            ),
            ChunkKind::TailMerge(d) => (
                self.delay_module(d),
                aligned(THUNK_CHARACTERISTICS, chunk.align),
            ),
            ChunkKind::DelayDllName(d) => (self.delay_module(d), DELAY_NAME_CHARACTERISTICS),
            ChunkKind::TailMergeUnwind(d) => {
                (self.delay_module(d), aligned(DELAY_NAME_CHARACTERISTICS, 4))
            }
            ChunkKind::DelayHandle(d) => {
                (self.delay_module(d), aligned(UNINITIALIZED, chunk.align))
            }
            ChunkKind::DelayNullDescriptor => (
                self.delay_module(DelayDllId::from_raw(0)),
                aligned(self.pointers(), 4),
            ),
            ChunkKind::ImportLookup(d) => return self.import_table(d, b".idata$4", out),
            ChunkKind::ImportAddresses(d) => return self.import_table(d, b".idata$5", out),
            ChunkKind::ImportDirectory => return self.import_directory(out),
            ChunkKind::NullImportDescriptor => return self.null_import_descriptor(out),
            ChunkKind::ImportNames => return self.import_names(out),
            ChunkKind::DelayDirectory => {
                let characteristics = aligned(self.pointers(), 4) | scn::LNK_COMDAT;
                out.extend(l.delay_dlls.places().map(|d| Piece {
                    at: DELAY_LOAD_DESCRIPTOR * d.raw(),
                    size: DELAY_LOAD_DESCRIPTOR,
                    module: self.delay_module(d),
                    characteristics,
                }));
                return;
            }
            ChunkKind::DelayNames(d) | ChunkKind::DelayUnload(d) | ChunkKind::DelayAddresses(d) => {
                let table = l.delay_tables.get(d).map_or(&[][..], |t| t);
                return self.delay_table(d, table, table.len(), out);
            }
            // (The bound table's entries stay as they loaded, its null entry
            // right after the first of them.)
            ChunkKind::DelayBound(d) => {
                let dll = l.delay_dlls.get(d);
                let table = dll.map_or(&[][..], |dll| &dll.imports);
                let mark = l.delay_bound_mark.get(d).copied().unwrap_or(1);
                return self.delay_table(d, table, table.len().min(mark as usize), out);
            }
            ChunkKind::DelayHintNames => {
                self.hint_names(&l.delay_dlls, &l.delay_name_offsets, out);
                out.sort_unstable_by_key(|p| p.at);
                return;
            }
            _ => (imports.linker(), aligned(sec.characteristics, chunk.align)),
        };
        out.push(Piece {
            at: 0,
            size: chunk.size,
            module,
            characteristics,
        });
    }

    /// A table of pointers' characteristics: initialized data, read and
    /// written, aligned to one.
    fn pointers(&self) -> u32 {
        scn::DATA | scn::aligned(self.l.pointer)
    }

    /// Delay-loaded DLL `d`'s module: its first import loaded's.
    fn delay_module(&self, d: DelayDllId) -> ModuleId {
        let first = self.l.delay_first_loaded.get(d);
        first.map_or_else(|| self.imports.linker(), |&f| self.imports.of_import(f))
    }

    /// The section `name` of object `f`, one of an import library's.
    fn object_section(&self, f: Option<FileId>, name: &[u8]) -> Option<&Section> {
        match &self.r.files[f?].kind {
            FileKind::Object { object, .. } => {
                object.sections.iter().find(|s| s.name(object) == name)
            }
            FileKind::Import { .. } => None,
        }
    }

    /// [`Self::object_section`]'s characteristics; `or`, if there is none.
    fn characteristics(&self, f: Option<FileId>, name: &[u8], or: u32) -> u32 {
        self.object_section(f, name)
            .map_or(or, |s| s.characteristics)
    }

    /// DLL `d`'s lookup or address table, its terminator from its object's
    /// section `name`. (Its entries and their terminator, not the null slots
    /// the incremental layout leaves after them for the imports a patch
    /// adds.)
    fn import_table(&self, d: DllId, name: &[u8], out: &mut Vec<Piece>) {
        let size = self.l.pointer;
        let table = self.l.dlls.get(d).map_or(&[][..], |dll| &dll.imports);
        let entry = |(k, &f): (usize, &FileId)| Piece {
            at: size * crate::n32(k),
            size,
            module: self.imports.of_import(f),
            characteristics: self.pointers() | scn::LNK_COMDAT,
        };
        out.extend(table.iter().enumerate().map(entry));
        let terminator = self.imports.pieces_of(d).null_thunk;
        let its_object = terminator.and_then(|f| self.objects.of_file[f]);
        let dll_module = self.imports.of_dll.get(d).copied();
        out.push(Piece {
            at: size * crate::n32(table.len()),
            size,
            module: its_object.or(dll_module).unwrap_or(ModuleId::NONE),
            characteristics: self.characteristics(terminator, name, self.pointers()),
        });
    }

    /// A table of delay-loaded DLL `d`: the entries of `table`, the null
    /// entry before its `null`th.
    fn delay_table(&self, d: DelayDllId, table: &[FileId], null: usize, out: &mut Vec<Piece>) {
        let (before, after) = table.split_at(null);
        let entry = |&f: &FileId| (self.imports.of_import(f), scn::LNK_COMDAT);
        let entries = before.iter().map(entry);
        let entries = entries.chain([(self.delay_module(d), 0)]);
        let entries = entries.chain(after.iter().map(entry));
        let size = self.l.pointer;
        out.extend(entries.enumerate().map(|(k, (module, comdat))| Piece {
            at: size * crate::n32(k),
            size,
            module,
            characteristics: self.pointers() | comdat,
        }));
    }

    /// The import directory: each DLL's entry.
    fn import_directory(&self, out: &mut Vec<Piece>) {
        for (slot, &d) in self.l.directory_order.iter().enumerate() {
            let object = self.imports.pieces_of(d).descriptor;
            out.push(Piece {
                at: IMPORT_DESCRIPTOR * crate::n32(slot),
                size: IMPORT_DESCRIPTOR,
                module: self.imports.of_dll[d],
                characteristics: self.characteristics(
                    object,
                    b".idata$2",
                    scn::DATA | scn::aligned(4),
                ),
            });
        }
    }

    /// The import directory's null entry.
    fn null_import_descriptor(&self, out: &mut Vec<Piece>) {
        let object = self.imports.null_descriptor;
        let module = object.and_then(|f| self.objects.of_file[f]);
        out.push(Piece {
            at: 0,
            size: IMPORT_DESCRIPTOR,
            module: module.unwrap_or_else(|| self.imports.linker()),
            characteristics: self.characteristics(object, b".idata$3", scn::DATA | scn::aligned(4)),
        });
    }

    /// The hint/name entries of the imports of `dlls`, each at its offset in
    /// `offsets`.
    fn hint_names<'d>(
        &self,
        dlls: impl IntoIterator<Item = &'d Dll>,
        offsets: &Map<FileId, u32>,
        out: &mut Vec<Piece>,
    ) {
        for &f in dlls.into_iter().flat_map(|dll| &dll.imports) {
            if let FileKind::Import { import, .. } = &self.r.files[f].kind
                && let (Some(&at), Some(name)) = (offsets.get(&f), import.import_name())
            {
                out.push(Piece {
                    at,
                    size: crate::n32((2 + name.len() + 1).next_multiple_of(2)),
                    module: self.imports.of_import(f),
                    characteristics: IMPORT_NAME_CHARACTERISTICS,
                });
            }
        }
    }

    /// The imports' hint/name entries and the DLLs' names.
    fn import_names(&self, out: &mut Vec<Piece>) {
        let l = self.l;
        self.hint_names(&l.dlls, &l.name_offsets, out);
        for ((d, dll), &at) in l.dlls.enumerate().zip(&l.dll_name_offsets) {
            // (As its object has it: lib.exe's is padded to an even size,
            // rustc's isn't.)
            let padded = crate::n32((dll.name.len() + 1).next_multiple_of(2));
            let name = self.object_section(self.imports.pieces_of(d).descriptor, b".idata$6");
            out.push(Piece {
                at,
                size: name.map_or(padded, |s| s.size.min(padded)),
                module: self.imports.of_dll[d],
                characteristics: name.map_or(scn::DATA | scn::aligned(2), |s| s.characteristics),
            });
        }
        out.sort_unstable_by_key(|p| p.at);
    }
}

/// Gives each of `modules` its first contribution of `contribs`: an `Import:`
/// module's is its first thunk's (`first_thunks`); another's, the first of its
/// code's (see [`first_contribution`](super::modules::first_contribution)).
pub fn set_first(
    modules: &mut [(ModuleInfo, Option<StreamBytes>)],
    contribs: &[Contrib],
    first_thunks: &[FirstThunk],
) {
    for &(module, place) in first_thunks {
        let at = contribs.partition_point(|c| (c.section, c.offset) < place);
        if let Some((info, _)) = modules.get_mut(module.place())
            && let Some(c) = contribs.get(at)
            && c.module == module
        {
            info.first = *c;
        }
    }
    for c in contribs {
        if c.characteristics & scn::CNT_CODE != 0
            && let Some((info, _)) = modules.get_mut(c.module.place())
            && info.first.section == Contrib::NONE.section
        {
            info.first = *c;
        }
    }
}
