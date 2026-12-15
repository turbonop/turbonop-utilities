//! The objects' modules: built a batch at a time, on every core, then
//! finished in order (their file names into `/names`), placed in the PDB's
//! file, and written on a thread of its own while the next batch is built;
//! their records then given back, for the next batch's. (Only a few batches'
//! streams are held at once, not all of a link's: chrome.dll's 3.4 GB.)

use super::linker_modules::export_object_module;
use super::modules::{
    Built, MODULE_BATCH, ModuleKeys, ModuleStreamDone, ModuleWriter, ObjectDebug, PATCHES,
    damaged_debug_info, finish_module, globals_key, module_built, set_module,
};
use super::numbering::{ModuleKey, ObjectModules};
use super::publics::GsiModule;
use super::types::{TypeLookups, Types};
use crate::diagnostic::{Code, Diagnostic};
use crate::incremental::{GsiState, KeptGlobals, ModuleGlobals};
use crate::index::{FileId, List, SectionId, UnitId};
use crate::layout::Layout;
use crate::pdb_units::Unit;
use crate::resolve::Resolved;
use crate::write::Patch;
use turbonop_codeview::lines::subsection;
use turbonop_pdb_write::dbi::{Contrib, ModuleId, ModuleInfo};
use turbonop_pdb_write::merge::{IndexMap, MergedIndex};
use turbonop_pdb_write::module::ModuleStream;
use turbonop_pdb_write::{Ahead, StreamBytes, StringTable};

/// A module of the last PDB, and its stream there.
pub type LastModule<'a> = (
    &'a turbonop_pdb::dbi::Module<'a>,
    turbonop_pdb::module::ModuleStream<'a>,
);

/// What the objects' modules are built of, by unit.
pub struct Builder<'a> {
    pub units: &'a List<UnitId, Unit<'a>>,
    pub modules: &'a ObjectModules,
    pub types: &'a List<UnitId, Types>,
    /// The type sources' maps.
    pub maps: &'a [IndexMap],
    pub debug: &'a List<UnitId, Option<ObjectDebug>>,
    pub lookups: &'a TypeLookups<'a>,
    /// Adds the patches that relocate an object's section to a list.
    pub patches_into: &'a (dyn Fn(FileId, SectionId, &mut Vec<Patch>) + Sync),
    /// Each module the same as the last link's: the last PDB's.
    pub copy_from: &'a List<UnitId, Option<LastModule<'a>>>,
    /// The last link's modules' globals, and where they are in its PDB.
    pub last_globals: Option<&'a KeptGlobals>,
    pub last_gsi: Option<&'a GsiState>,
    /// The last PDB's `/names`.
    pub last_names: Option<&'a turbonop_pdb::names::StringTable<'a>>,
}

impl Builder<'_> {
    /// Unit `u`'s module. (None for an import, or an object merged into
    /// another's.)
    fn build(&self, u: UnitId) -> Option<Built> {
        let m = self.modules.of_unit[u]?;
        if let Some(last) = &self.copy_from[u] {
            return self.copied(u, m, last);
        }
        let d = self.debug[u].as_ref()?;
        let none = IndexMap::default();
        let map = self.types[u].map(self.maps, &none);
        Some(PATCHES.with_borrow_mut(|(list, runs)| {
            let d = d.patched(self.patches_into, list, runs);
            let func_type = |id: MergedIndex| self.lookups.func_type(id);
            module_built(&d, map, &func_type, m, &|g| self.lookups.wanted(g))
        }))
    }

    /// Unit `u`'s module, `m`, the same as the last link's: its stream kept,
    /// its globals the last link's, its module's number now; if they aren't
    /// kept, its symbols run through again for them.
    fn copied(&self, u: UnitId, m: ModuleId, (om, ms): &LastModule<'_>) -> Option<Built> {
        let h = om.header;
        let old = om
            .stream()
            .map(|s| (s, h.sym_byte_size.get(), h.c13_byte_size.get()));
        let (name, obj) = self.units[u].module_key()?;
        let key = globals_key(&name, &obj);
        // (Its globals where they are in the last PDB, with its number
        // as it was: not needed here.)
        let in_gsi = self
            .last_gsi
            .and_then(|g| g.modules.get(&key))
            .is_some_and(|g| g.index == m);
        let kept_globals = old
            .and(self.last_globals)
            .and_then(|l| l.get(&key))
            .map(|g| {
                if in_gsi {
                    return Vec::new();
                }
                let mut g = g.to_vec();
                set_module(&mut g, m);
                g
            });
        let in_gsi = in_gsi && kept_globals.is_some();
        let mut stream = ModuleStream::default();
        let mut checksums = Vec::new();
        for (kind, data) in ms.subsections() {
            match kind {
                subsection::DEBUG_S_FILECHKSMS if checksums.is_empty() => {
                    checksums = data.to_vec();
                }
                subsection::DEBUG_S_FILECHKSMS => {}
                _ if kept_globals.is_some() => {}
                _ => stream.add_subsection(kind, data),
            }
        }
        if kept_globals.is_none() {
            stream.add_symbols(ms.symbol_bytes(), &|ti, _| MergedIndex::same(ti), &|t| t, m);
            stream.globals = self.lookups.filtered(&stream.globals);
        }
        Some(Built {
            stream,
            strings: Vec::new(),
            checksums,
            frames: Vec::new(),
            cut_off: 0,
            copied: true,
            old: old.filter(|_| kept_globals.is_some()),
            kept_globals,
            in_gsi,
        })
    }

    /// The files of a copied module, whose `checksums` name offsets in the
    /// last PDB's `/names`, kept.
    fn copied_files(&self, checksums: &[u8], info: &mut ModuleInfo) {
        let mut at = 0usize;
        while let Some(entry) = checksums.get(at..at + 6) {
            let offset = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
            let name = self.last_names.and_then(|n| n.get(offset));
            info.files.push(name.unwrap_or_default());
            at = (at + 6 + usize::from(entry[4])).next_multiple_of(4);
        }
    }
}

/// The modules gathered, in order, and what they give the rest of the PDB.
#[derive(Default)]
pub struct Gathered {
    pub modules: Vec<(ModuleInfo, Option<ModuleStreamDone>)>,
    /// Each one's globals, for the next link (in the incremental layout).
    pub module_globals: Vec<ModuleGlobals>,
    /// The frame data records (x86's).
    pub new_fpo: Vec<u8>,
    /// By module with a stream: the last PDB's stream, if kept.
    pub kept: Vec<Option<u32>>,
    /// The globals, a module's in each buffer.
    pub globals: Vec<Vec<u8>>,
    pub gsi_modules: Vec<GsiModule>,
    /// The symbol kinds kept as they were.
    pub unknown: Vec<u16>,
}

/// What the modules are gathered into, with [`Gathered`].
pub struct Gatherer<'a> {
    pub r: &'a Resolved,
    pub l: &'a Layout,
    /// Each unit's module's name: taken, as they're wanted no more.
    pub keys: List<UnitId, Option<ModuleKey>>,
    pub names: &'a mut StringTable,
    /// The PDB's file, if its streams are written as they are made.
    pub ahead: Option<&'a mut Ahead>,
    pub warnings: &'a mut Vec<Diagnostic>,
}

impl Gatherer<'_> {
    /// Builds and gathers the modules, the export object's among them. `None`
    /// if one can't be made: the warnings then say what is wrong.
    pub fn gather(mut self, builder: &Builder<'_>) -> Option<Gathered> {
        let names = self.keys.iter().flatten();
        let mut module_keys = ModuleKeys::of(names.map(|(name, obj)| (&name[..], &obj[..])));
        let mut done = Gathered::default();
        let units: Vec<UnitId> = builder.units.places().collect();
        let writer = self.ahead.as_ref().map(|a| ModuleWriter::start(a.handle()));
        for batch in units.chunks(MODULE_BATCH) {
            let built = turbonop_par::map_balanced(batch, 1, |&u| builder.build(u));
            let first_new = done.modules.len();
            for (b, &u) in built.into_iter().zip(batch) {
                // (A merged module's other objects: in its lead's.)
                if let Some(m) = builder.modules.of_unit[u]
                    && builder.modules.lead[u] == u
                {
                    self.export_object(builder, &mut done);
                    self.add(builder, u, m, b, &mut module_keys, &mut done)?;
                }
            }
            if let Some(w) = &writer {
                w.send(&mut done.modules[first_new..]);
            }
        }
        if let Some(w) = writer {
            w.finish();
        }
        self.export_object(builder, &mut done);
        Some(done)
    }

    /// Adds the export object's module, if it's the next.
    fn export_object(&mut self, builder: &Builder<'_>, done: &mut Gathered) {
        let export = builder.modules.export;
        if export.is_some_and(|e| e.place() == done.modules.len()) {
            let module = export_object_module(self.r, self.l, self.names);
            done.modules.push(module);
            done.kept.push(None);
        }
    }

    /// Finishes unit `u`'s module, `m`, `built` (none, if it has no debug
    /// information), and adds it.
    fn add(
        &mut self,
        builder: &Builder<'_>,
        u: UnitId,
        m: ModuleId,
        built: Option<Built>,
        module_keys: &mut ModuleKeys,
        done: &mut Gathered,
    ) -> Option<()> {
        let (name, obj) = self.keys[u].take().unwrap_or_default();
        let mut info = ModuleInfo {
            name,
            obj,
            first: Contrib::NONE,
            ..ModuleInfo::default()
        };
        let Some(mut b) = built else {
            done.modules.push((info, None));
            return Some(());
        };
        // (A copied module's checksums and file statics name `/names`'
        // offsets already, the last PDB's, kept: its files, by them.)
        if b.copied && !b.checksums.is_empty() {
            builder.copied_files(&b.checksums, &mut info);
            b.stream
                .add_subsection(subsection::DEBUG_S_FILECHKSMS, &b.checksums);
        }
        let unit = builder.units[u].name();
        for _ in 0..b.cut_off {
            self.warnings.push(damaged_debug_info(unit));
        }
        if !b.copied && b.stream.is_malformed() {
            let message = "debug information makes no sense: a function's or block's symbols \
                           don't begin and end in turn, or one is too long";
            self.warnings.push(
                Diagnostic::error(Code::BAD_DEBUG_INFORMATION, message.to_owned()).about(unit),
            );
            return None;
        }
        finish_module(
            &mut b,
            self.names,
            &mut info.files,
            &mut done.new_fpo,
            &mut done.unknown,
        );
        // (A copied module's globals, as the last link kept them, its
        // module's number now; and each module's kept, for the next.)
        let kept_globals = b.kept_globals.take();
        let unchanged = kept_globals.is_some();
        let globals = kept_globals.unwrap_or_else(|| std::mem::take(&mut b.stream.globals));
        let key = module_keys.next(&info.name, &info.obj);
        if self.r.config.incremental_layout() {
            done.module_globals.push(ModuleGlobals {
                key: key.clone(),
                records: if unchanged {
                    Vec::new()
                } else {
                    globals.clone()
                },
                unchanged,
            });
        }
        // (Each module's globals for the GSI: where they are in the last
        // PDB, or the buffer of them, if any.)
        let buffer = (!globals.is_empty()).then_some(done.globals.len());
        done.gsi_modules
            .push((key, m, (!b.in_gsi).then_some(buffer)));
        if !globals.is_empty() {
            done.globals.push(globals);
        }
        // (A copied module's stream kept as the last PDB has it: its sizes,
        // its stream's number among those kept.)
        if let Some((old, sym, c13)) = b.old {
            info.sym_bytes = sym;
            info.c13_bytes = c13;
            done.kept.push(Some(old));
            let stream = ModuleStreamDone::Bytes(Vec::new());
            done.modules.push((info, Some(stream)));
            return Some(());
        }
        if b.stream.is_empty() {
            done.modules.push((info, None));
            return Some(());
        }
        info.sym_bytes = b.stream.sym_bytes();
        info.c13_bytes = b.stream.c13_bytes();
        done.kept.push(None);
        // (Placed in the file in order, so that it's the same each time.)
        let stream = match self.ahead.as_mut() {
            Some(a) => {
                let p = a.place(b.stream.stream_len());
                ModuleStreamDone::Ahead(b.stream, p)
            }
            None => ModuleStreamDone::Stream(b.stream),
        };
        done.modules.push((info, Some(stream)));
        Some(())
    }
}

/// `modules` with their streams' bytes, put together on every core.
#[allow(clippy::type_complexity)]
pub fn finished(
    mut modules: Vec<(ModuleInfo, Option<ModuleStreamDone>)>,
) -> Vec<(ModuleInfo, Option<StreamBytes>)> {
    turbonop_par::for_each_chunk_mut(&mut modules, 16, |chunk| {
        for (_, s) in chunk.iter_mut() {
            *s = match s.take() {
                Some(ModuleStreamDone::Stream(st)) => Some(ModuleStreamDone::Bytes(st.finish())),
                Some(ModuleStreamDone::Ahead(_, p)) => Some(ModuleStreamDone::Placed(p)),
                other => other,
            };
        }
    });
    modules
        .into_iter()
        .map(|(info, s)| {
            let bytes = s.map(|s| match s {
                ModuleStreamDone::Bytes(b) => StreamBytes::Bytes(b),
                ModuleStreamDone::Stream(st) => StreamBytes::Bytes(st.finish()),
                ModuleStreamDone::Ahead(st, _) => StreamBytes::Bytes(st.finish()),
                ModuleStreamDone::Placed(p) => StreamBytes::Placed(p),
            });
            (info, bytes)
        })
        .collect()
}
