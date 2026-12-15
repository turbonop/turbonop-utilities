//! The files of a link: objects, import objects, and `/GL` objects.

use crate::index::{FileId, GlobalId, List, SectionId, SymbolId};
use crate::object::{Object, Selection};
use turbonop_coff_object::import_object::ImportObject;

/// A loaded file: an object (from the command line or a library) or an
/// import object.
#[derive(Debug)]
pub struct File {
    /// How it is named in messages: `a.obj`, or `x.lib(member.obj)`.
    pub name: String,
    /// What it is.
    pub kind: FileKind,
    /// For an import library's own pieces (its import descriptor, null
    /// import descriptor, and null thunks): which. turbonop-link builds the
    /// import tables itself; these are loaded as link.exe loads them, for
    /// their place in the order of the tables' contents.
    pub idata: Option<IdataPiece>,
    /// The library it was loaded from (its index among the libraries, in
    /// the order they were opened), if any.
    pub library: Option<u32>,
    /// Its offset in its library, as a member of one (link.exe keeps a
    /// library's modules in the order of their offsets).
    pub member: Option<u64>,
    /// Its place among its library's members of its name (0 unless the
    /// name is used twice): with its name, the member's identity from one
    /// link to the next, as its offset moves when an earlier member
    /// changes.
    pub member_ordinal: Option<u32>,
}

/// The link's files.
pub type Files = List<FileId, File>;

/// One of an import library's own objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdataPiece {
    /// `__IMPORT_DESCRIPTOR_x`: DLL `x`'s directory entry and name.
    Descriptor(Vec<u8>),
    /// `\x7fx_NULL_THUNK_DATA`: DLL `x`'s lookup and address tables' end.
    NullThunk(Vec<u8>),
    /// `__NULL_IMPORT_DESCRIPTOR`: the directory's end.
    NullDescriptor,
}

/// The name a DLL's import library pieces are named for: its name without
/// its extension (`KERNEL32.dll`: `KERNEL32`).
pub fn dll_stem(dll: &[u8]) -> &[u8] {
    match dll.iter().rposition(|&b| b == b'.') {
        Some(p) => &dll[..p],
        None => dll,
    }
}

/// What a loaded file is.
#[derive(Debug)]
pub enum FileKind {
    /// A COFF object.
    Object {
        /// The object.
        object: Object,
        /// For each symbol record, the global it is (none for local
        /// symbols and auxiliary records).
        globals: List<SymbolId, Option<GlobalId>>,
        /// For each section, whether it stays (a COMDAT that lost to
        /// another copy doesn't).
        kept: List<SectionId, bool>,
    },
    /// An import object: one function or variable of a DLL.
    Import {
        /// The import.
        import: ImportObject<'static>,
        /// The `__imp_` global (the import address table's entry).
        address: GlobalId,
        /// The thunk's global (functions only): the name itself.
        thunk: Option<GlobalId>,
        /// Whether it is delay-loaded (`/DELAYLOAD`).
        delay: bool,
    },
}

/// A `/GL` object, and where it was in the link before its code was generated
/// (its stand-in has left `files`).
#[derive(Clone, Debug)]
pub struct GlObject {
    /// Its name in the link, as a file's.
    pub name: String,
    /// The library it was a member of.
    pub library: Option<u32>,
    /// Its offset in that library.
    pub member: Option<u64>,
    /// How many of `files` came before it (the generated object aside).
    pub after: u32,
}

/// Whether section `section` of `object` is kept, and the sections it is
/// associated with, as `kept` has them so far.
pub(super) fn parents_kept(
    object: &Object,
    kept: &List<SectionId, bool>,
    section: SectionId,
) -> bool {
    let mut s = section;
    // (As many steps as there are sections: associations may go in circles.)
    for _ in 0..object.sections.len() {
        if !kept[s] {
            return false;
        }
        match object.sections[s].comdat {
            Some(Selection::Associative(parent)) => s = parent,
            _ => return true,
        }
    }
    true
}

/// Which of `object`'s sections are in the link, given `kept`, which of them
/// resolution kept: that says nothing of those associated with a COMDAT
/// another object's copy won over, which went with it.
pub fn sections_kept(object: &Object, kept: &List<SectionId, bool>) -> List<SectionId, bool> {
    (kept.places())
        .map(|s| parents_kept(object, kept, s))
        .collect()
}

impl File {
    /// Whether the file refers to global `g`, or defines it (an import is
    /// taken to).
    pub(super) fn refers_to(&self, g: GlobalId) -> bool {
        match &self.kind {
            FileKind::Object { globals, .. } => globals.as_slice().contains(&Some(g)),
            FileKind::Import { .. } => true,
        }
    }
}
