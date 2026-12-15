//! `/DEBUGTYPE:FIXUP`'s list of every fixup in the image.

mod delay_load;

use super::Image;
use crate::address::Rva;
use crate::image_headers::{DEBUG_ENTRY, IMPORT_DESCRIPTOR};
use crate::index::{DelayDllId, DllId, FileId, GlobalId, List, SymbolId};
use crate::layout::{ChunkKind, Target};
use crate::object::{Object, Section};
use crate::own_code::OwnCode;
use crate::resolve::{Def, FileKind, IdataPiece, Walked, dll_stem};
use std::mem::offset_of;
use turbonop_coff::StorageClass;
use turbonop_coff::relocation::Types;
use turbonop_coff::symbol_type::is_function;
use turbonop_hash::Map;
use turbonop_pdb::fixup::{Fixup, flags};
use turbonop_pe_image::debug_type;
use turbonop_pe_image::imports::ImportDescriptor;
use turbonop_pe_image::raw::DebugDirectory;
use turbonop_pe_image::relocation::base_relocation_type::{DIR64, HIGHLOW};

impl<'a> Image<'a> {
    /// A pointer's base relocation type: `DIR64` (10), x86's `HIGHLOW` (3).
    pub fn pointer_fixup(&self) -> u16 {
        u16::from(if self.l.pointer == 4 { HIGHLOW } else { DIR64 })
    }

    /// `/DEBUGTYPE:FIXUP`'s stream ([`Fixup`]s): each relocation of the
    /// image's input sections (discardable ones too) to a place in it, and
    /// those of what the linker makes; in the image's order, as link.exe
    /// lists them.
    pub fn fixups(&self) -> Vec<u8> {
        let files: Vec<FileId> = (self.r.walk().into_iter())
            .filter_map(|walked| match walked {
                Walked::File(f) => Some(f),
                Walked::Generated => None,
            })
            .collect();
        let lister = Lister::new(self);
        let moved = self.function_table_moves();
        let of_files = turbonop_par::map_chunks(&files, 64, |run| {
            let mut list = Vec::new();
            for &f in run {
                lister.file(f, &mut list);
            }
            for fixup in &mut list {
                fixup.site = moved(Rva::new(fixup.site)).raw();
            }
            list
        });
        // (The function table's after the others, by address.)
        let table = self.l.function_table();
        let (mut list, mut of_table): (Vec<Fixup>, Vec<Fixup>) =
            of_files.into_iter().partition(|fixup| {
                table
                    .is_none_or(|(_, rva, size)| !(rva..rva + size).contains(&Rva::new(fixup.site)))
            });
        of_table.sort_by_key(|fixup| fixup.site);
        list.extend(of_table);
        lister.local_imports(&mut list);
        lister.tables(&mut list);
        lister.codeview(&mut list);
        list.iter().flat_map(Fixup::to_bytes).collect()
    }
}

/// A fixup of type `kind` at `site`, to `target`.
fn fixup(kind: u16, site: Rva, target: Rva) -> Fixup {
    Fixup {
        kind,
        flags: 0,
        site: site.raw(),
        target: target.raw(),
    }
}

/// The same, to a function.
fn to_function(kind: u16, site: Rva, target: Rva) -> Fixup {
    Fixup {
        flags: flags::FUNCTION,
        ..fixup(kind, site, target)
    }
}

/// What the fixups of each thing in the image are worked out from.
struct Lister<'i, 'a> {
    image: &'i Image<'a>,
    /// The machine's relocation types, which the fixups of what the linker
    /// makes have too.
    types: Types,
    /// The linker's own code for the machine.
    own: &'static OwnCode,
    /// Whether each global symbol is a function.
    functions: List<GlobalId, bool>,
    /// The address of each import's thunk, by its file.
    thunks: Map<FileId, Rva>,
    /// The address of the imports' names.
    names: Rva,
    /// The address of each DLL's import lookup table.
    lookups: List<DllId, Option<Rva>>,
    /// Each delay-loaded DLL's first import, as loaded: with it go the
    /// DLL's descriptor's and tail merge's fixups.
    first_delayed: List<DelayDllId, Option<FileId>>,
}

impl<'i, 'a> Lister<'i, 'a> {
    fn new(image: &'i Image<'a>) -> Lister<'i, 'a> {
        let thunks = image.l.chunks.iter().filter_map(|c| match c.kind {
            ChunkKind::Thunk(f) => Some((f, c.rva)),
            _ => None,
        });
        let lookup = |d| image.own_chunk(ChunkKind::ImportLookup(d)).map(|c| c.rva);
        Lister {
            image,
            types: image.relocator.types,
            own: OwnCode::of(image.r.config.target_machine()),
            functions: functions(image),
            thunks: thunks.collect(),
            names: image.names_rva(),
            lookups: image.l.dlls.places().map(lookup).collect(),
            first_delayed: (image.l.delay_dlls).map(|dll| dll.imports.iter().copied().min()),
        }
    }

    /// Those of file `f`.
    fn file(&self, f: FileId, list: &mut Vec<Fixup>) {
        let file = &self.image.r.files[f];
        match &file.kind {
            FileKind::Import { .. } if self.image.l.delay_slots.contains_key(&f) => {
                self.delayed_import(f, list);
            }
            FileKind::Import { .. } => self.import(f, list),
            FileKind::Object {
                object, globals, ..
            } => match &file.idata {
                Some(IdataPiece::Descriptor(stem)) => self.descriptor(stem, list),
                _ => self.object(f, object, globals, list),
            },
        }
    }

    /// An import's: its address table entry's, its thunk's, and its lookup
    /// table entry's.
    fn import(&self, f: FileId, list: &mut Vec<Fixup>) {
        let l = self.image.l;
        let Some(&(d, k)) = l.import_slots.get(&f) else {
            return;
        };
        let slot = self.image.import_slot(f);
        let name = l.name_offsets.get(&f).map(|&o| self.names + o);
        if let (Some(slot), Some(name)) = (slot, name) {
            list.push(fixup(self.types.addr32nb(), slot, name));
        }
        self.thunk(f, slot, list);
        if let (Some(lookup), Some(name)) = (self.lookups[d], name) {
            list.push(fixup(self.types.addr32nb(), lookup + l.pointer * k, name));
        }
    }

    /// The thunk of import `f`, if it has one, which jumps through `slot`.
    fn thunk(&self, f: FileId, slot: Option<Rva>, list: &mut Vec<Fixup>) {
        let (Some(&thunk), Some(slot)) = (self.thunks.get(&f), slot) else {
            return;
        };
        for r in self.own.thunk.references {
            list.push(fixup(r.kind, thunk + r.at, slot));
        }
    }

    /// The import descriptor of the DLL whose name without its extension is
    /// `stem`: its name's, its lookup table's, and its address table's.
    fn descriptor(&self, stem: &[u8], list: &mut Vec<Fixup>) {
        let (l, types) = (self.image.l, self.types);
        let dll = l.dlls.position(|dll| dll_stem(dll.name) == stem);
        let Some(d) = dll else { return };
        let place = l.directory_order.iter().position(|&x| x == d);
        let directory = self.image.own_chunk(ChunkKind::ImportDirectory);
        let (Some(place), Some(directory)) = (place, directory) else {
            return;
        };
        let at = directory.rva + IMPORT_DESCRIPTOR * crate::n32(place);
        let field = |offset: usize| at + crate::n32(offset);
        list.push(fixup(
            types.addr32nb(),
            field(offset_of!(ImportDescriptor, name)),
            self.names + l.dll_name_offsets[d],
        ));
        if let Some(lookup) = self.lookups[d] {
            let at = field(offset_of!(ImportDescriptor, import_name_table));
            list.push(fixup(types.addr32nb(), at, lookup));
        }
        if let Some(addresses) = self.image.iat[d] {
            let at = field(offset_of!(ImportDescriptor, import_address_table));
            list.push(fixup(types.addr32nb(), at, l.chunks[addresses].rva));
        }
    }

    /// An object's: its sections' in the image, in order.
    fn object(
        &self,
        f: FileId,
        object: &Object,
        globals: &List<SymbolId, Option<GlobalId>>,
        list: &mut Vec<Fixup>,
    ) {
        let l = self.image.l;
        let Some(chunks) = l.section_chunks.get(f) else {
            return;
        };
        for ((s, section), &c) in object.sections.enumerate().zip(chunks) {
            // (Not one left out, nor one folded into another.)
            let Some(chunk) = c.map(|c| &l.chunks[c]) else {
                continue;
            };
            if chunk.kind == ChunkKind::Input(f, s) {
                self.section(f, object, globals, section, chunk.rva, list);
            }
        }
    }

    /// Those of `section` of object `f`, at `rva`.
    fn section(
        &self,
        f: FileId,
        object: &Object,
        globals: &List<SymbolId, Option<GlobalId>>,
        section: &Section,
        rva: Rva,
        list: &mut Vec<Fixup>,
    ) {
        for relocation in section.relocations(object) {
            let kind = relocation.kind.get();
            let i = SymbolId::of(relocation);
            let Target::Rva(target) = self.image.symbol(f, i) else {
                continue;
            };
            // (`ABSOLUTE`, every machine's 0: nothing to do.)
            if kind == 0 {
                continue;
            }
            let symbol = object.symbols.get(i);
            let function = match globals.get(i) {
                Some(&Some(g)) => self.is_function(g),
                _ => symbol.is_some_and(|symbol| is_function(symbol.ty)),
            };
            let label = symbol.is_some_and(|symbol| symbol.class == StorageClass::LABEL);
            list.push(Fixup {
                kind,
                flags: if function {
                    flags::FUNCTION
                } else if label {
                    flags::LABEL
                } else {
                    0
                },
                site: (rva + relocation.virtual_address.get()).raw(),
                target: target.raw(),
            });
        }
    }

    /// Whether global symbol `g`'s definition is a function.
    fn is_function(&self, g: GlobalId) -> bool {
        self.functions[self.image.r.definition(g)]
    }

    /// The pointers of the locally imported symbols (`__imp_x`, to `x`), by
    /// address.
    fn local_imports(&self, list: &mut Vec<Fixup>) {
        let image = self.image;
        let pointers = image.l.local_imports.iter().filter_map(|(&g, &c)| {
            let Def::LocalImport(symbol) = image.r.globals[g].def else {
                return None;
            };
            let Target::Rva(target) = image.global(symbol) else {
                return None;
            };
            let site = image.l.chunks[c].rva;
            Some(if self.is_function(symbol) {
                to_function(self.types.pointer(), site, target)
            } else {
                fixup(self.types.pointer(), site, target)
            })
        });
        let mut pointers: Vec<Fixup> = pointers.collect();
        pointers.sort_unstable_by_key(|fixup| fixup.site);
        list.extend(pointers);
    }

    /// The tables the linker makes of functions' and other code's
    /// addresses: their entries, each an RVA, as a function's.
    fn tables(&self, list: &mut Vec<Fixup>) {
        let entries = self.image.table_fixups().into_iter();
        list.extend(entries.map(|(site, target)| to_function(self.types.addr32nb(), site, target)));
    }

    /// The debug directory's CodeView entry's address.
    fn codeview(&self, list: &mut Vec<Fixup>) {
        let image = self.image;
        let entries = crate::layout::debug_entries(&image.r.config);
        let entry = entries.iter().position(|&ty| ty == debug_type::CODEVIEW);
        if let Some(directory) = image.own_chunk(ChunkKind::DebugDirectory)
            && let Some(codeview) = image.own_chunk(ChunkKind::CodeView)
            && let Some(entry) = entry
        {
            let at = directory.rva + DEBUG_ENTRY * crate::n32(entry);
            let field = crate::n32(offset_of!(DebugDirectory, address_of_raw_data));
            list.push(fixup(self.types.addr32nb(), at + field, codeview.rva));
        }
    }
}

/// Whether each global symbol is a function: one that its definition's
/// symbol says is one, or an import's thunk.
fn functions(image: &Image<'_>) -> List<GlobalId, bool> {
    let globals = &image.r.globals;
    let files: Vec<FileId> = image.r.files.places().collect();
    let defined = turbonop_par::map(&files, 16, |&f| {
        let FileKind::Object {
            object,
            globals: its,
            ..
        } = &image.r.files[f].kind
        else {
            return Vec::new();
        };
        let of_its = its.iter().zip(&object.symbols);
        let of_its = of_its.filter_map(|(&g, symbol)| g.filter(|_| is_function(symbol.ty)));
        of_its
            .filter(|&g| matches!(globals[g].def, Def::Section { file, .. } if file == f))
            .collect::<Vec<GlobalId>>()
    });
    let mut functions: List<GlobalId, bool> = (globals.iter())
        .map(|global| matches!(global.def, Def::ImportThunk(_)))
        .collect();
    for g in defined.into_iter().flatten() {
        functions[g] = true;
    }
    functions
}

impl Image<'_> {
    /// [`Image::fixups`]' of the tables the linker makes of addresses (each
    /// entry's address and its target), in link.exe's order: x86's SafeSEH
    /// table's, then the guard tables' (the functions', the address-taken
    /// imports', the long jumps', the EH continuations'), each table's by
    /// address. A long-jump table's room after its targets has none.
    fn table_fixups(&self) -> Vec<(Rva, Rva)> {
        let chunk = |k: ChunkKind| self.own_chunk(k);
        let mut out = Vec::new();
        if let Some(table) = chunk(ChunkKind::SafeSehTable) {
            let mut handlers: Vec<Rva> = self
                .l
                .safe_seh
                .iter()
                .flatten()
                .map(|&(c, off)| self.l.chunks[c].rva + off)
                .collect();
            handlers.sort_unstable();
            handlers.dedup();
            out.extend((0..).map(|k| table.rva + 4 * k).zip(handlers));
        }
        let g = &self.l.guard;
        let size = crate::guard::entry_size(g);
        for i in 0..4 {
            let Some(table) = chunk(ChunkKind::GuardTable(i)) else {
                continue;
            };
            let mut targets: Vec<Rva> = g
                .table(i)
                .iter()
                .filter_map(|p| match *p {
                    crate::guard::Place::Chunk(c, off) => Some(self.l.chunks[c].rva + off),
                    crate::guard::Place::Slot(f) => self.import_slot(f),
                })
                .collect();
            targets.sort_unstable();
            out.extend((0..).map(|k| table.rva + size * k).zip(targets));
        }
        out
    }
}
