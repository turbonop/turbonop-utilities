//! The import tables: their order, and their chunks.

use super::Dll;
use super::chunk::{Chunk, ChunkKind};
use super::groups::{Discarded, Groups};
use super::live::Live;
use super::room::{IMPORT_NAMES_ROOM, IMPORT_ROOM, IMPORTS};
use crate::image_headers::IMPORT_DESCRIPTOR;
use crate::index::{ChunkId, DllId, FileId, List};
use crate::object::scn;
use crate::resolve::{FileKind, IdataPiece, Resolved, dll_stem};
use turbonop_hash::Map;

/// A piece of the import tables, as it loaded.
#[derive(Clone, Copy)]
enum Piece {
    /// An import (its file).
    Import(FileId),
    /// A DLL's import descriptor.
    Descriptor(u32),
    /// A DLL's null thunk.
    NullThunk(u32),
}

/// The DLLs by their names without their extensions, numbered: the image's
/// first, then those with nothing live.
#[derive(Default)]
struct Stems<'a> {
    names: Vec<&'a [u8]>,
    index: Map<&'a [u8], u32>,
}

impl<'a> Stems<'a> {
    /// `stem`'s number, a new one if it has none.
    fn number(&mut self, stem: &'a [u8]) -> u32 {
        *self.index.entry(stem).or_insert_with(|| {
            self.names.push(stem);
            crate::n32(self.names.len() - 1)
        })
    }
}

/// The import tables' order, as link.exe's (see docs/link-exe/imports.md):
/// the pieces in the order they loaded (each import; each DLL's import
/// descriptor and null thunk, from its import library). The directory and
/// the names keep that order; the lookup tables and the IAT are sorted with
/// qsort (not stable) by the DLL's name without its extension, a null thunk
/// after the imports. Every DLL's pieces are in the sort, even a DLL none
/// of whose imports `/OPT:REF` keeps (its pieces then dropped with it):
/// their places count.
pub(super) struct ImportOrder {
    /// The pieces as they loaded.
    pieces: Vec<Piece>,
    /// Each stem's DLL in `dlls` (none for one with nothing live, which has
    /// no tables).
    places: Vec<Option<DllId>>,
    /// The DLLs in the tables' order, each one's imports in it.
    pub dlls: List<DllId, Dll>,
    /// For each import file: its DLL and its position there.
    pub slots: Map<FileId, (DllId, u32)>,
    /// The directory's order: each DLL as its descriptor loaded (then any
    /// without one).
    pub directory: Vec<DllId>,
}

impl ImportOrder {
    /// The order of the imports from `names` (the DLLs, as their first live
    /// imports loaded).
    pub fn new(r: &Resolved, live: &Live, names: &[&'static [u8]]) -> ImportOrder {
        // (Two of one stem, foo.dll and foo.drv: the first has the imports
        // of both, as link.exe has it.)
        let mut stems = Stems::default();
        for (d, name) in names.iter().enumerate() {
            let stem = dll_stem(name);
            stems.names.push(stem);
            stems.index.entry(stem).or_insert(crate::n32(d));
        }
        let mut pieces = Vec::new();
        let mut dll_of: Map<FileId, u32> = Map::default();
        for (f, file) in r.files.enumerate() {
            match (&file.idata, &file.kind) {
                // Every import loaded, used or not: link.exe sorts before
                // /OPT:REF drops the unused ones (their places count).
                (_, FileKind::Import { import, delay, .. }) => {
                    if !delay {
                        dll_of.insert(f, stems.number(dll_stem(import.dll)));
                        pieces.push(Piece::Import(f));
                    }
                }
                (Some(IdataPiece::Descriptor(x)), _) => {
                    if let Some(&d) = stems.index.get(x.as_slice()) {
                        pieces.push(Piece::Descriptor(d));
                    }
                }
                (Some(IdataPiece::NullThunk(x)), _) => {
                    pieces.push(Piece::NullThunk(stems.number(x)));
                }
                _ => {}
            }
        }
        let mut addresses: Vec<(u32, Option<FileId>)> = pieces
            .iter()
            .filter_map(|p| match *p {
                Piece::Import(f) => Some((dll_of[&f], Some(f))),
                Piece::NullThunk(d) => Some((d, None)),
                Piece::Descriptor(_) => None,
            })
            .collect();
        crate::fixed_tie_sort::sort_with_fixed_ties(&mut addresses, |a, b| {
            let (sa, sb) = (stems.names[a.0 as usize], stems.names[b.0 as usize]);
            sa.cmp(sb).then(a.1.is_none().cmp(&b.1.is_none()))
        });
        let mut places = vec![None; stems.names.len()];
        let mut dlls: List<DllId, Dll> = List::with_capacity(names.len());
        let mut slots = Map::default();
        for &(d, f) in &addresses {
            let Some(&name) = names.get(d as usize) else {
                continue;
            };
            let place = *places[d as usize].get_or_insert_with(|| {
                let imports = Vec::new();
                dlls.push(Dll { name, imports })
            });
            if let Some(f) = f
                && live.imports[f]
            {
                let imports = &mut dlls[place].imports;
                slots.insert(f, (place, crate::n32(imports.len())));
                imports.push(f);
            }
        }
        let described = pieces.iter().filter_map(|p| match *p {
            Piece::Descriptor(d) => places[d as usize],
            _ => None,
        });
        let imported = pieces.iter().filter_map(|p| match p {
            Piece::Import(f) => slots.get(f).map(|s| s.0),
            _ => None,
        });
        let mut directory: Vec<DllId> = Vec::with_capacity(dlls.len());
        for n in described.chain(imported) {
            if !directory.contains(&n) {
                directory.push(n);
            }
        }
        ImportOrder {
            pieces,
            places,
            dlls,
            slots,
            directory,
        }
    }
}

/// The null import descriptor: its object (the first loaded) and its
/// section's characteristics. link.exe keeps its `.idata$3` where the object
/// loaded, among the other objects' `.idata$3` (rustc's raw-dylib import
/// libraries' null descriptors, `__NULL_IMPORT_DESCRIPTOR_x`).
#[derive(Clone, Copy)]
pub(super) struct NullDescriptor {
    /// Its object's file.
    pub file: FileId,
    characteristics: u32,
}

impl NullDescriptor {
    /// The link's, if an import library gave one.
    pub fn find(r: &Resolved) -> Option<NullDescriptor> {
        r.files.enumerate().find_map(|(f, file)| {
            let (Some(IdataPiece::NullDescriptor), FileKind::Object { object, .. }) =
                (&file.idata, &file.kind)
            else {
                return None;
            };
            let section = object
                .sections
                .iter()
                .find(|s| s.name(object) == b".idata$3");
            Some(NullDescriptor {
                file: f,
                characteristics: section.map_or(scn::CNT_INITIALIZED_DATA | scn::MEM_READ, |s| {
                    s.characteristics
                }),
            })
        })
    }

    /// Puts it where its object loaded among the other objects' `.idata$3`
    /// (rustc's raw-dylib null descriptors, from rlibs loaded before the
    /// SDK's import libraries, come first).
    pub fn place(self, groups: &mut Groups<'_>) {
        let chunks = &groups.chunks;
        for group in groups.list.iter_mut().filter(|g| g.name == b".idata$3") {
            let list = &mut group.chunks;
            let Some(at) = list
                .iter()
                .position(|&c| chunks[c].kind == ChunkKind::NullImportDescriptor)
            else {
                continue;
            };
            let c = list.remove(at);
            let later =
                |c: &ChunkId| matches!(chunks[*c].kind, ChunkKind::Input(f, _) if f > self.file);
            let to = list.iter().position(later).unwrap_or(list.len());
            list.insert(to, c);
        }
    }
}

/// Where the names are in the import names' chunk.
#[derive(Default)]
pub(super) struct NameOffsets {
    /// Each import file's hint/name entry.
    pub imports: Map<FileId, u32>,
    /// Each DLL's name.
    pub dlls: List<DllId, u32>,
    /// The names' size.
    size: u32,
}

impl NameOffsets {
    /// The names in load order: each import's hint/name entry, each DLL's
    /// name where its import descriptor loaded (a DLL without one: its name
    /// last).
    fn new(r: &Resolved, live: &Live, order: &ImportOrder) -> NameOffsets {
        let mut names = NameOffsets::default();
        let mut dlls = order.dlls.filled(None);
        for p in &order.pieces {
            match *p {
                Piece::Import(f) => {
                    if live.imports[f]
                        && let FileKind::Import { import, .. } = &r.files[f].kind
                        && let Some(n) = import.import_name()
                    {
                        let at = names.take(hint_name_size(n));
                        names.imports.insert(f, at);
                    }
                }
                Piece::Descriptor(d) => {
                    if let Some(d) = order.places[d as usize] {
                        let size = dll_name_size(&order.dlls[d]);
                        dlls[d].get_or_insert_with(|| names.take(size));
                    }
                }
                Piece::NullThunk(_) => {}
            }
        }
        names.dlls = (order.dlls.enumerate())
            .map(|(d, dll)| dlls[d].unwrap_or_else(|| names.take(dll_name_size(dll))))
            .collect();
        names
    }

    /// Room for `size` bytes after the rest: where it is.
    fn take(&mut self, size: u32) -> u32 {
        let at = self.size;
        self.size += size;
        at
    }
}

/// A DLL's name's size: with its NUL, to 2 bytes.
fn dll_name_size(dll: &Dll) -> u32 {
    (crate::n32(dll.name.len()) + 1 + 1) & !1
}

/// A hint/name entry's size: its hint, its name with its NUL, to 2 bytes.
pub(super) fn hint_name_size(name: &[u8]) -> u32 {
    (2 + crate::n32(name.len()) + 1 + 1) & !1
}

/// The largest alignment of the import libraries' own sections named `name`:
/// each table is aligned as they are (an import descriptor's `.idata$2` may
/// want 8).
fn library_alignment(r: &Resolved, name: &[u8]) -> u32 {
    r.files
        .iter()
        .filter(|f| f.idata.is_some())
        .filter_map(|f| match &f.kind {
            FileKind::Object { object, .. } => Some(object),
            FileKind::Import { .. } => None,
        })
        .flat_map(|o| o.sections.iter().filter(move |s| s.name(o) == name))
        .map(crate::object::Section::alignment)
        .fold(4, u32::max)
}

/// Adds the imports' tables, in `.idata$2` (directory), `$3` (its null
/// entry), `$4` (lookup), `$5` (addresses), `$6` (names): merged into
/// `.rdata`.
pub(super) fn add_import_tables(
    r: &Resolved,
    live: &Live,
    order: &ImportOrder,
    null_descriptor: Option<NullDescriptor>,
    pointer: u32,
    groups: &mut Groups<'_>,
) -> NameOffsets {
    if order.dlls.is_empty() {
        return NameOffsets::default();
    }
    let incremental = r.config.incremental_layout();
    // (Merged into `.rdata`, the tables take its characteristics. Kept
    // apart, as the incremental layout keeps them, they take the null
    // import descriptor's, as the import libraries' own tables have
    // them: with other characteristics its `.idata$3` would be a section
    // of its own, and the directory would have no null entry after it.
    // Otherwise they're writable while the link puts its sections
    // together, as link.exe has them, so that objects' writable
    // `.idata$` sections join them, as rustc's raw-dylib null
    // descriptors do.)
    let data = match null_descriptor {
        Some(null) if incremental => null.characteristics,
        _ => IMPORTS,
    };
    // The DLLs' entries (`.idata$2`, from each import descriptor), and the
    // null entry after them (`.idata$3`, the null import descriptor's):
    // link.exe's groups.
    let directory = Chunk::new(
        ChunkKind::ImportDirectory,
        library_alignment(r, b".idata$2"),
        crate::n32(order.dlls.len()) * IMPORT_DESCRIPTOR,
    );
    groups.add(b".idata$2", data, directory);
    // (In one group with the other objects' .idata$3, put in its object's
    // place by `NullDescriptor::place`.)
    let null = Chunk::new(
        ChunkKind::NullImportDescriptor,
        library_alignment(r, b".idata$3"),
        IMPORT_DESCRIPTOR,
    );
    groups.add(b".idata$3", data, null);
    // (In the incremental layout, null slots after each DLL's entries: room
    // for the imports a patch adds; the loader stops at the first null.)
    let room = if incremental { IMPORT_ROOM } else { 0 };
    for (d, dll) in order.dlls.enumerate() {
        let entries = dll.imports.len() + 1 + room;
        let size = u32::try_from(entries * pointer as usize).unwrap_or(u32::MAX);
        let lookup = Chunk::new(ChunkKind::ImportLookup(d), pointer, size);
        groups.add(b".idata$4", data, lookup);
        let addresses = Chunk::new(ChunkKind::ImportAddresses(d), pointer, size);
        groups.add(b".idata$5", data, addresses);
    }
    let names = NameOffsets::new(r, live, order);
    // (And room after the names, for added imports' hint/name entries.)
    let room = if incremental { IMPORT_NAMES_ROOM } else { 0 };
    let chunk = Chunk::new(ChunkKind::ImportNames, 2, names.size + room);
    groups.add(b".idata$6", data, chunk);
    names
}

/// The tables of imports, if `/OPT:REF` discarded them all. (A driver's go
/// to `INIT`, which the image then hasn't, but for the address table.)
pub(super) fn discard_import_tables(pointer: u32, apart: bool, discarded: &mut Discarded) {
    discarded.add(b".idata$5", IMPORTS, pointer);
    if !apart {
        for (name, align) in [
            (&b".idata$2"[..], 4),
            (b".idata$3", 4),
            (b".idata$4", pointer),
            (b".idata$6", 2),
        ] {
            discarded.add(name, IMPORTS, align);
        }
    }
}
