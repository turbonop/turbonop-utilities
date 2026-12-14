//! The modules of the image's imports: each imported DLL's (the module of its
//! import library's descriptor objects, if they were loaded; else one made
//! here), and an `Import:` for each library its imports are from, with their
//! records.

use super::linker_modules::{compile3, import_symbols, objname, thunk_name, thunk_symbols};
use super::modules::NO_MODULE;
use crate::index::{FileId, List};
use crate::layout::{ChunkKind, Dll, Layout};
use crate::link_exe;
use crate::paths::full_path;
use crate::resolve::{FileKind, IdataPiece, Resolved};
use crate::write::Image;
use turbonop_codeview::symbols::cpu;
use turbonop_hash::Map;
use turbonop_pdb_write::StreamBytes;
use turbonop_pdb_write::dbi::{Contrib, ModuleInfo};
use turbonop_pdb_write::module::ModuleStream;

/// Which module each of the image's imports and DLLs is in. They come after
/// the objects', in this order: those made here for DLLs, the `Import:`
/// modules, and `* Linker *`.
pub struct ImportModules<'a> {
    r: &'a Resolved,
    l: &'a Layout,
    /// Each DLL's descriptor and null thunk objects (files), the first
    /// loaded.
    pieces: Vec<Pieces>,
    /// The null import descriptor's object.
    pub null_descriptor: Option<FileId>,
    /// Each DLL's module.
    pub of_dll: Vec<u16>,
    /// The DLLs whose modules are made here, in order.
    made: Vec<usize>,
    /// The first `Import:` module's number.
    first_group: usize,
    /// Each `Import:` module's imports (files), in order.
    groups: Vec<Vec<FileId>>,
    /// Each import's `Import:` module, by its place in `groups`.
    group_of: Map<FileId, usize>,
}

/// A DLL's objects (files) in its import library, if they were loaded.
#[derive(Clone, Copy, Default)]
pub struct Pieces {
    /// Its directory entry's and its name's.
    pub descriptor: Option<FileId>,
    /// Its tables' terminators'.
    pub null_thunk: Option<FileId>,
}

/// Where a module's first thunk is: the module, then the section and the
/// offset.
pub type FirstThunk = (usize, (u16, u32));

impl<'a> ImportModules<'a> {
    /// Those of a PDB whose first `objects` modules are the objects', each
    /// file's `module_of`.
    pub fn number(
        r: &'a Resolved,
        l: &'a Layout,
        module_of: &List<FileId, Option<u16>>,
        objects: usize,
    ) -> Self {
        let (pieces, null_descriptor) = pieces(r, l, module_of);
        // (The DLLs in the import directory's order: each one's first
        // import's; any it doesn't list after.)
        let dlls = l.dlls.len();
        let mut order: Vec<usize> = Vec::with_capacity(dlls);
        let mut listed = vec![false; dlls];
        for &d in &l.directory_order {
            if let Some(x) = listed.get_mut(d as usize)
                && !*x
            {
                *x = true;
                order.push(d as usize);
            }
        }
        order.extend((0..dlls).filter(|&d| !listed[d]));
        // (Those made here in that order too.)
        let mut of_dll = vec![NO_MODULE; dlls];
        let mut made = Vec::new();
        for d in order {
            let its_object = pieces[d].descriptor.and_then(|f| module_of[f]);
            of_dll[d] = its_object.unwrap_or_else(|| {
                made.push(d);
                crate::n16(objects + made.len() - 1)
            });
        }
        let (groups, group_of) = groups(r, dlls);
        Self {
            r,
            l,
            pieces,
            null_descriptor,
            of_dll,
            first_group: objects + made.len(),
            made,
            groups,
            group_of,
        }
    }

    /// `* Linker *`'s number: the last.
    pub fn linker(&self) -> u16 {
        crate::n16(self.first_group + self.groups.len())
    }

    /// Import `f`'s module. (A thunk that is no DLL's: `* Linker *`'s.)
    pub fn of_import(&self, f: FileId) -> u16 {
        let group = self.group_of.get(&f);
        group.map_or_else(|| self.linker(), |&g| crate::n16(self.first_group + g))
    }

    /// DLL `d`'s objects.
    pub fn pieces_of(&self, d: usize) -> Pieces {
        self.pieces.get(d).copied().unwrap_or_default()
    }

    /// The modules, in order, and the `Import:` ones' first thunks (where
    /// their first contributions are).
    #[allow(clippy::type_complexity)]
    pub fn make(
        &self,
        image: &Image<'_>,
    ) -> (Vec<(ModuleInfo, Option<StreamBytes>)>, Vec<FirstThunk>) {
        // The CodeView CPU (CV_CFL_*), not the image's machine.
        let cpu = link_exe::codeview_cpu(self.r.config.target_machine().coff());
        let mut modules = Vec::with_capacity(self.made.len() + self.groups.len());
        for &d in &self.made {
            modules.push(self.dll_module(&self.l.dlls[d], cpu));
        }
        let mut first_thunks = Vec::new();
        for (module, first_thunk) in
            turbonop_par::map_range(self.groups.len(), 1, |g| self.import_module(g, image, cpu))
        {
            modules.push(module);
            first_thunks.extend(first_thunk);
        }
        (modules, first_thunks)
    }

    /// The path of import `f`'s library.
    fn library_path(&self, f: FileId) -> Vec<u8> {
        let n = &self.r.files[f].name;
        let library = crate::diagnostic::library_and_member(n).map_or(n.as_str(), |(l, _)| l);
        full_path(library).into_bytes()
    }

    /// `dll`'s module, made here.
    fn dll_module(&self, dll: &Dll, cpu: u16) -> (ModuleInfo, Option<StreamBytes>) {
        let first = dll.imports.first();
        let mut s = ModuleStream::default();
        objname(&mut s, dll.name);
        compile3(&mut s, cpu);
        let info = ModuleInfo {
            name: dll.name.to_vec(),
            obj: first.map(|&f| self.library_path(f)).unwrap_or_default(),
            sym_bytes: s.sym_bytes(),
            first: Contrib::NONE,
            ..ModuleInfo::default()
        };
        (info, Some(s.finish().into()))
    }

    /// The `Import:` module of group `g`, and where its first thunk is.
    #[allow(clippy::type_complexity)]
    fn import_module(
        &self,
        g: usize,
        image: &Image<'_>,
        cpu: u16,
    ) -> ((ModuleInfo, Option<StreamBytes>), Option<FirstThunk>) {
        let l = self.l;
        let imports = &self.groups[g];
        let module = crate::n16(self.first_group + g);
        let mut s = ModuleStream::default();
        let mut first_thunk = None;
        for f in imports {
            let FileKind::Import { import, .. } = &self.r.files[*f].kind else {
                continue;
            };
            import_symbols(&mut s, cpu, import.dll);
            let mut thunk = |c: Option<&u32>, name: &[u8]| {
                let Some(&c) = c else { return };
                let chunk = &l.chunks[c as usize];
                let place = image.section_offset(chunk.rva);
                first_thunk.get_or_insert((usize::from(module), place));
                let size = u16::try_from(chunk.size).unwrap_or(0);
                thunk_symbols(&mut s, place, size, name, module);
            };
            let name = thunk_name(import.symbol, cpu == cpu::I80386);
            let own = l.thunk_chunks.get(f);
            // (A delay-loaded one's: its way to its DLL's tail merge too,
            // and that, if it's the DLL's first. x86's in another order.)
            let mut firsts = l.delay_first_loaded.iter();
            let tail_of = firsts.position(|first| first == f);
            let tail = tail_of.and_then(|d| l.delay_code.get(&ChunkKind::TailMerge(crate::n32(d))));
            let load = l.delay_code.get(&ChunkKind::DelayThunk(*f));
            if load.is_none() && tail.is_none() {
                thunk(own, &name);
                continue;
            }
            let load_name = [b"__imp_load_", &name[..]].concat();
            let tail_name = crate::layout::tail_merge_name(import.dll);
            if cpu == cpu::I80386 {
                thunk(load, &load_name);
                thunk(own, &name);
                thunk(tail, &tail_name);
            } else {
                thunk(own, &name);
                thunk(tail, &tail_name);
                thunk(load, &load_name);
            }
        }
        let first = imports.first();
        let mut name = b"Import:".to_vec();
        name.extend_from_slice(first.map_or(b"", |&f| dll_of(self.r, f)));
        let info = ModuleInfo {
            name,
            obj: first.map(|&f| self.library_path(f)).unwrap_or_default(),
            sym_bytes: if s.is_empty() { 0 } else { s.sym_bytes() },
            first: Contrib::NONE,
            ..ModuleInfo::default()
        };
        let stream = (!s.is_empty()).then(|| s.finish().into());
        ((info, stream), first_thunk)
    }
}

/// The DLL that import `f` is from.
fn dll_of(r: &Resolved, f: FileId) -> &[u8] {
    match &r.files[f].kind {
        FileKind::Import { import, .. } => import.dll,
        FileKind::Object { .. } => b"",
    }
}

/// Each DLL's objects in the link, the first loaded (by its name's stem); and
/// the null import descriptor's. (Those with a module.)
fn pieces(
    r: &Resolved,
    l: &Layout,
    module_of: &List<FileId, Option<u16>>,
) -> (Vec<Pieces>, Option<FileId>) {
    let mut of_stem: Map<Vec<u8>, Pieces> = Map::default();
    let mut null_descriptor = None;
    for (f, file) in r.files.enumerate() {
        if module_of[f].is_none() {
            continue;
        }
        match &file.idata {
            Some(IdataPiece::Descriptor(x)) => {
                let pieces = of_stem.entry(x.to_ascii_lowercase()).or_default();
                pieces.descriptor.get_or_insert(f);
            }
            Some(IdataPiece::NullThunk(x)) => {
                let pieces = of_stem.entry(x.to_ascii_lowercase()).or_default();
                pieces.null_thunk.get_or_insert(f);
            }
            Some(IdataPiece::NullDescriptor) => {
                null_descriptor.get_or_insert(f);
            }
            None => {}
        }
    }
    let of_dll = l.dlls.iter().map(|dll| {
        let stem = crate::resolve::dll_stem(dll.name).to_ascii_lowercase();
        of_stem.get(&stem).copied().unwrap_or_default()
    });
    (of_dll.collect(), null_descriptor)
}

/// The `Import:` modules' imports, and each import's among them: each
/// library's, in the libraries' order, its imports from its last member to
/// its first, a DLL's (its name in any case) together where its first is.
/// Each one's imports, delay-loaded or not, in the image or not.
fn groups(r: &Resolved, dlls: usize) -> (Vec<Vec<FileId>>, Map<FileId, usize>) {
    let library_places: Map<u32, usize> = r
        .library_order
        .iter()
        .enumerate()
        .map(|(place, &library)| (library, place))
        .collect();
    let place_of = |f: &FileId| {
        let file = &r.files[*f];
        let place = file.library.and_then(|x| library_places.get(&x).copied());
        (
            place.unwrap_or(usize::MAX),
            file.library,
            std::cmp::Reverse(file.member),
            *f,
        )
    };
    let mut imports: Vec<FileId> = (r.files.places())
        .filter(|&f| matches!(r.files[f].kind, FileKind::Import { .. }))
        .collect();
    imports.sort_unstable_by_key(place_of);
    let mut groups: Vec<Vec<FileId>> = Vec::with_capacity(dlls);
    let mut group_of: Map<FileId, usize> = Map::default();
    let mut of_library: Map<(Option<u32>, Vec<u8>), usize> = Map::default();
    for f in imports {
        let library = r.files[f].library;
        let g = *of_library
            .entry((library, dll_of(r, f).to_ascii_lowercase()))
            .or_insert_with(|| {
                groups.push(Vec::new());
                groups.len() - 1
            });
        groups[g].push(f);
        group_of.insert(f, g);
    }
    (groups, group_of)
}
