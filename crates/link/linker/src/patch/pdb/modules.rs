//! The modules that a patch makes again: the changed objects', and the
//! `Import:` modules of the imports it adds.

use super::contributions::{Contributed, section_and_offset};
use super::{LastPdb, Making};
use crate::address::Rva;
use crate::link_exe;
use crate::object::Object;
use crate::patch::Declined;
use crate::patch::patcher::{AddedImport, Patcher};
use crate::paths::{full_path, module_key};
use crate::pdb::linker_modules::{
    IMPORT_NAME_CHARACTERISTICS, THUNK_CHARACTERISTICS, aligned, import_symbols, thunk_symbols,
};
use crate::pdb::modules::{
    MOST_MODULES, ObjectDebug, data_crc, finish_module, first_contribution, module_built,
    object_debug,
};
use crate::pdb::types::{TypeLookups, Types};
use crate::resolve::{File, FileKind};
use std::borrow::Cow;
use turbonop_hash::Map;
use turbonop_pdb_write::StringTable;
use turbonop_pdb_write::dbi::{Contrib, ModuleFiles, ModuleId, ModuleInfo};
use turbonop_pdb_write::merge::{IndexMap, MergedIndex};
use turbonop_pdb_write::module::ModuleStream;

/// The size of an x64 import's thunk: `jmp [rip + x]`.
const THUNK_SIZE: u16 = 6;

/// A module made again.
pub(super) struct FreshModule {
    pub info: ModuleInfo,
    /// Its stream; none if there's nothing for one.
    stream: Option<Vec<u8>>,
    globals: Vec<u8>,
}

/// What the modules made again are, and what they change of the rest.
pub(super) struct FreshModules {
    /// The modules, by their places among the last PDB's, then the added
    /// objects', after those.
    pub modules: Map<ModuleId, FreshModule>,
    added: usize,
    /// The changed sections' contributions now, by where each was.
    pub changed: Map<Rva, Contributed>,
    /// The added ones'.
    pub new: Vec<Contributed>,
    /// Each added import's module.
    pub import_modules: Vec<ModuleId>,
    /// `/names`: the last PDB's strings first, at their offsets.
    pub names: StringTable,
    /// Their x86 frames.
    pub frames: Vec<u8>,
    /// The kinds of symbol records kept as they were.
    pub unknown_kinds: Vec<u16>,
}

impl FreshModules {
    /// None so far.
    pub fn new(last: &LastPdb<'_>) -> FreshModules {
        FreshModules {
            modules: Map::default(),
            added: 0,
            changed: Map::default(),
            new: Vec::new(),
            import_modules: Vec::new(),
            names: (last.pdb.names())
                .map(super::carried_over)
                .unwrap_or_default(),
            frames: Vec::new(),
            unknown_kinds: Vec::new(),
        }
    }

    /// Makes the changed objects', whose types are `types` (each file's),
    /// merged as `maps` has it.
    pub fn build(
        &mut self,
        making: &Making<'_>,
        last: &LastPdb<'_>,
        types: &[Types],
        maps: &[IndexMap],
        lookups: &TypeLookups<'_>,
    ) -> Result<(), Declined> {
        let changed = &making.files[..making.changed];
        // (A changed object that shares its module with another, as a full
        // link merges them: the module isn't made of it alone.)
        // (By name: an import library's member's, `x.lib(X.dll)`.)
        let mut named: Map<&str, u32> = Map::default();
        for file in making.files {
            *named.entry(&file.name).or_default() += 1;
        }
        if changed.iter().any(|file| named[&file.name[..]] > 1) {
            return Err("a changed object shares its module with another".into());
        }
        let untyped = IndexMap::default();
        for (file, types) in changed.iter().zip(types) {
            let map = match *types {
                Types::Source(s) | Types::Server(s) => Some(&maps[s]),
                Types::None => Some(&untyped),
                Types::Lost => None,
            };
            self.build_object(making.patcher, last, file, (map, &untyped), lookups)?;
        }
        Ok(())
    }

    /// Makes one: `map` is its types', or none if they're lost, and its debug
    /// information with them (`untyped`: of no types).
    fn build_object(
        &mut self,
        patcher: &Patcher<'_>,
        last: &LastPdb<'_>,
        file: &File,
        (map, untyped): (Option<&IndexMap>, &IndexMap),
        lookups: &TypeLookups<'_>,
    ) -> Result<(), Declined> {
        let FileKind::Object { object, .. } = &file.kind else {
            return Ok(());
        };
        let key = module_key(&file.name);
        // (Which of them is this object's isn't known.)
        if last.keys.is_repeated(&key.0, &key.1) {
            return Err("a changed object's name is another's too".into());
        }
        let i = match last.by_name.get(&key) {
            Some(&i) => i,
            None => self.add_module(last)?,
        };
        let module = i;
        self.contribute(patcher, &file.name, object, module);
        let places = patcher.places(&file.name, object);
        let debug = match map {
            None => ObjectDebug::default(),
            Some(_) => object_debug(
                object,
                object.sections.places(),
                &|s| places.get(s).is_some_and(Option::is_some),
                &|s, _| Cow::Owned(patcher.relocated(object, &places, s)),
                None,
            ),
        };
        let (mut list, mut runs) = (Vec::new(), Vec::new());
        let mut built = module_built(
            &debug.patched(&|_, _, _| {}, &mut list, &mut runs),
            map.unwrap_or(untyped),
            &|id| lookups.func_type(id),
            module,
            &|global| lookups.wanted(global),
        );
        if built.cut_off != 0 || built.stream.is_malformed() {
            return Err("a changed object's debug information is damaged".into());
        }
        let mut info = ModuleInfo {
            name: key.0,
            obj: key.1,
            ..ModuleInfo::default()
        };
        finish_module(
            &mut built,
            &mut self.names,
            &mut info.files,
            &mut self.frames,
            &mut self.unknown_kinds,
        );
        let globals = std::mem::take(&mut built.stream.globals);
        // (Nothing for a stream: none, as in a full link.)
        let stream = (!built.stream.is_empty()).then(|| {
            info.sym_bytes = built.stream.sym_bytes();
            info.c13_bytes = built.stream.c13_bytes();
            built.stream.finish()
        });
        let module = FreshModule {
            info,
            stream,
            globals,
        };
        self.modules.insert(i, module);
        Ok(())
    }

    /// The number of a module for an object that the last PDB has none of.
    fn add_module(&mut self, last: &LastPdb<'_>) -> Result<ModuleId, Declined> {
        let i = last.dbi.modules().len() + self.added;
        if i >= MOST_MODULES {
            return Err("more modules than a PDB can have".into());
        }
        self.added += 1;
        Ok(ModuleId::new(i))
    }

    /// Notes the contributions of `object`, `path`'s, to the image.
    fn contribute(&mut self, patcher: &Patcher<'_>, path: &str, object: &Object, module: ModuleId) {
        let places = patcher.places(path, object);
        let ids = crate::incremental::section_identities(path, object);
        for ((section, place), id) in object.sections.iter().zip(&places).zip(&ids) {
            let Some(place) = place else { continue };
            let contributed = Contributed {
                rva: place.rva,
                size: section.size,
                characteristics: aligned(section.characteristics, section.alignment()),
                module,
                data_crc: data_crc(section),
            };
            // (By where it was: a moved one's contribution moves.)
            if let Some(was) = patcher.last.places.get(id) {
                self.changed.insert(was.rva, contributed);
            } else if section.size != 0 {
                self.new.push(contributed);
            }
        }
    }

    /// Makes the `Import:` modules of the imports that the patch adds: each
    /// one's records after the others of its DLL's and library's.
    pub fn add_imports(
        &mut self,
        patcher: &Patcher<'_>,
        last: &LastPdb<'_>,
    ) -> Result<(), Declined> {
        let module_of = |import: &AddedImport| {
            let name = [&b"Import:"[..], &import.dll].concat();
            let library = full_path(&import.library).into_bytes();
            let i = last.by_name.get(&(name, library)).copied();
            i.ok_or("an import added to a DLL and library the PDB has no module of")
        };
        let imports = &patcher.added_imports;
        self.import_modules = imports.iter().map(module_of).collect::<Result<_, _>>()?;
        let mut modules = self.import_modules.clone();
        modules.sort_unstable();
        modules.dedup();
        let cpu = link_exe::codeview_cpu(turbonop_coff::Machine(last.dbi.machine()));
        for i in modules {
            let module = i;
            let mut stream = symbols_of(last, i);
            let its = imports.iter().zip(&self.import_modules);
            for (import, _) in its.filter(|(_, of)| **of == i) {
                import_symbols(&mut stream, cpu, &import.dll);
                let (rva, size) = import.name;
                self.new.push(Contributed {
                    rva,
                    size,
                    characteristics: IMPORT_NAME_CHARACTERISTICS,
                    module,
                    data_crc: 0,
                });
                if let Some((thunk, rva)) = &import.thunk {
                    let at = section_and_offset(patcher, *rva);
                    let at = at.ok_or("an added thunk outside every section")?;
                    thunk_symbols(&mut stream, at, THUNK_SIZE, thunk, module);
                    self.new.push(Contributed {
                        rva: *rva,
                        size: u32::from(THUNK_SIZE),
                        characteristics: THUNK_CHARACTERISTICS,
                        module,
                        data_crc: 0,
                    });
                }
            }
            let was = &last.dbi.modules()[i.place()];
            let module = FreshModule {
                info: ModuleInfo {
                    name: was.name.to_vec(),
                    obj: was.object_name.to_vec(),
                    sym_bytes: stream.sym_bytes(),
                    ..ModuleInfo::default()
                },
                stream: Some(stream.finish()),
                globals: Vec::new(),
            };
            self.modules.insert(i, module);
        }
        Ok(())
    }
}

/// A stream with the last PDB's module `i`'s symbols, to add to.
fn symbols_of(last: &LastPdb<'_>, i: ModuleId) -> ModuleStream {
    /// A module's stream's signature, before its symbols.
    const SIGNATURE: usize = 4;
    let module = &last.dbi.modules()[i.place()];
    let old = module.stream();
    let old = old.and_then(|s| last.pdb.msf().stream(s).ok());
    let mut stream = ModuleStream::default();
    if let Some(old) = old {
        let end = (module.header.sym_byte_size.get() as usize).min(old.len());
        let symbols = old.get(SIGNATURE..end).unwrap_or(&[]);
        stream.add_symbols(symbols, &|ty, _| MergedIndex::same(ty), &|ty| ty, i);
    }
    stream
}

/// The PDB's modules: the last one's, those made again, and the added
/// objects'.
pub(super) struct ModuleList {
    /// Each one, and its stream (empty if it's kept).
    pub modules: Vec<(ModuleInfo, Option<Vec<u8>>)>,
    /// For each that has a stream: the last PDB's, if it's kept.
    pub kept: Vec<Option<u32>>,
    /// The fresh modules' globals, those that have some, and which are whose.
    pub globals: Vec<Vec<u8>>,
    pub globals_of: Map<ModuleId, usize>,
    /// Whether some have other numbers than in the last PDB.
    pub renumbered: bool,
}

impl ModuleList {
    /// With the modules `fresh` made again, taken from it, but without
    /// `removed`. `contribs` are the image's contributions now; `files_kept`:
    /// whether the modules' files are the last PDB's, whole.
    pub fn new(
        last: &LastPdb<'_>,
        fresh: &mut FreshModules,
        contribs: &[Contrib],
        removed: Option<ModuleId>,
        files_kept: bool,
    ) -> ModuleList {
        let mut list = ModuleList {
            modules: Vec::new(),
            kept: Vec::new(),
            globals: Vec::new(),
            globals_of: Map::default(),
            renumbered: false,
        };
        for (i, was) in last.dbi.modules().iter().enumerate() {
            let i = ModuleId::new(i);
            if Some(i) == removed {
                continue;
            }
            let header = was.header;
            let path = header.pdb_file_path_name_index.get();
            if let Some(mut module) = fresh.modules.remove(&i) {
                // (An `Import:` module's is its first thunk's, which a patch, which
                // adds thunks after the others, leaves.)
                module.info.first = if was.name.starts_with(b"Import:") {
                    Contrib::from(&header.section_contrib)
                } else {
                    first_contribution(contribs, i)
                };
                module.info.pdb_path_ni = path;
                list.push(i, module);
                continue;
            }
            let files = if files_kept {
                ModuleFiles::default()
            } else {
                let files = last.dbi.module_files(i.place());
                files
                    .map(|files| files.into_iter().collect())
                    .unwrap_or_default()
            };
            let info = ModuleInfo {
                name: was.name.to_vec(),
                obj: was.object_name.to_vec(),
                stream: None,
                sym_bytes: header.sym_byte_size.get(),
                c13_bytes: header.c13_byte_size.get(),
                files,
                // (As the last PDB has it: the link writes no first
                // contribution for some modules, the DLLs' and its own.)
                first: Contrib::from(&header.section_contrib),
                pdb_path_ni: path,
            };
            let stream = was.stream();
            list.kept.extend(stream.map(Some));
            list.modules.push((info, stream.map(|_| Vec::new())));
        }
        let added = last.dbi.modules().len()..;
        for i in added.take(fresh.added).map(ModuleId::new) {
            if let Some(mut module) = fresh.modules.remove(&i) {
                module.info.first = first_contribution(contribs, i);
                list.push(i, module);
            }
        }
        list
    }

    /// Adds `module`, the one numbered `i`.
    fn push(&mut self, i: ModuleId, module: FreshModule) {
        if !module.globals.is_empty() {
            self.globals_of.insert(i, self.globals.len());
            self.globals.push(module.globals);
        }
        if module.stream.is_some() {
            self.kept.push(None);
        }
        self.modules.push((module.info, module.stream));
    }

    /// Numbers the modules after `removed` one lower, here and in `contribs`,
    /// which lose its own.
    pub fn leave_out(&mut self, removed: ModuleId, contribs: &mut Vec<Contrib>) {
        self.renumbered = true;
        contribs.retain(|c| c.module != removed);
        let firsts = self.modules.iter_mut().map(|m| &mut m.0.first);
        for contrib in firsts.chain(contribs) {
            if contrib.module != ModuleId::NONE && contrib.module > removed {
                contrib.module = contrib.module.before();
            }
        }
        let globals = std::mem::take(&mut self.globals_of).into_iter();
        self.globals_of = globals
            .map(|(i, buffer)| (if i > removed { i.before() } else { i }, buffer))
            .collect();
    }
}
