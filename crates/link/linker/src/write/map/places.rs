//! Where a map's symbols are, and where they came from.

use super::entry::Entry;
use crate::address::Rva;
use crate::image_headers::IMPORT_DESCRIPTOR;
use crate::index::{ChunkId, DllId, FileId, List, SectionId, SymbolId};
use crate::layout::{ChunkKind, Layout};
use crate::object::Selection;
use crate::resolve::{FileKind, IdataPiece, Resolved};
use crate::write::Image;
use std::borrow::Cow;
use std::sync::OnceLock;

/// An object's associative sections: each one's parent, and it; sorted.
type Children = OnceLock<Vec<(SectionId, SectionId)>>;

/// The image as its map shows it.
pub(super) struct Map<'a> {
    pub image: &'a Image<'a>,
    pub r: &'a Resolved,
    pub l: &'a Layout,
    /// Each listed section's RVA, and its end's.
    sections: Vec<(Rva, Rva)>,
    /// Each object's associative sections, for those asked about.
    children: List<FileId, Children>,
    /// What each file is called ([`Map::file_origin`]).
    origins: List<FileId, String>,
}

/// What a file is called in a map: `lib:member` for a library's member (the
/// library as the link named it, without its extension; the member without
/// its directories), else the object's name without its directories.
pub(super) fn origin(name: &str, library: bool) -> String {
    let base = |s: &str| s.rsplit(['\\', '/']).next().unwrap_or(s).to_owned();
    if library && let Some((lib, member)) = crate::diagnostic::library_and_member(name) {
        let lib = std::path::Path::new(lib)
            .file_stem()
            .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
        return format!("{lib}:{}", base(member));
    }
    base(name)
}

impl<'a> Map<'a> {
    /// The map of `image`.
    pub fn new(image: &'a Image<'a>) -> Map<'a> {
        let (r, l) = (image.r, image.l);
        Map {
            image,
            r,
            l,
            sections: l
                .sections
                .iter()
                .filter(|s| s.name != b".reloc")
                .map(|s| (s.rva, s.rva + s.virtual_size))
                .collect(),
            children: r.files.iter().map(|_| Children::new()).collect(),
            origins: r
                .files
                .iter()
                .map(|file| {
                    // (The code generated for /GL objects: as a library's
                    // member.)
                    let generated = file.name == crate::resolve::LTCG_FILE;
                    origin(&file.name, file.library.is_some() || generated)
                })
                .collect(),
        }
    }

    /// Where an RVA is: its section's number, and its offset there.
    pub fn place(&self, rva: Rva) -> (u16, u32) {
        self.sections
            .iter()
            .enumerate()
            .find(|&(_, &(lo, hi))| rva >= lo && rva < hi.max(lo + 1))
            .map_or((0, rva.raw()), |(i, &(lo, _))| {
                (u16::try_from(i + 1).unwrap_or(0), rva - lo)
            })
    }

    /// The line of the symbol `name`, from `origin`, at `rva`.
    pub fn at<'e>(
        &self,
        rva: Rva,
        name: impl Into<Cow<'e, [u8]>>,
        origin: Cow<'e, str>,
    ) -> Entry<'e> {
        let (section, offset) = self.place(rva);
        Entry {
            va: self.image.base + u64::from(rva),
            section,
            offset,
            name: name.into(),
            function: false,
            inline: false,
            origin,
        }
    }

    /// The line of a symbol whose section isn't in the image: at its `value`
    /// as an RVA, by the section that `group` is in, or section 0.
    pub fn at_value<'e>(
        &self,
        value: u32,
        group: &[u8],
        name: &'e [u8],
        origin: Cow<'e, str>,
    ) -> Entry<'e> {
        let (section, start) = self.section_of_group(group).unwrap_or_default();
        Entry {
            va: self.image.base + u64::from(value),
            section,
            offset: value.wrapping_sub(start.raw()),
            name: Cow::Borrowed(name),
            function: false,
            inline: false,
            origin,
        }
    }

    /// The section that the group `name` is in: its number and its RVA.
    pub fn section_of_group(&self, name: &[u8]) -> Option<(u16, Rva)> {
        let has = |s: &crate::layout::OutputSection| s.groups.iter().any(|(g, _)| g == name);
        let i = self.l.sections.iter().position(has)?;
        Some((u16::try_from(i + 1).unwrap_or(0), self.l.sections[i].rva))
    }

    /// What file `f` is called.
    pub fn file_origin(&self, f: FileId) -> Cow<'_, str> {
        Cow::Borrowed(&self.origins[f])
    }

    /// What the object of symbol `k` of file `f` is called: for a generated
    /// one, the `/GL` object its definition came from (as link.exe names
    /// it), else its file.
    pub fn symbol_origin(&self, f: FileId, k: Option<SymbolId>) -> Cow<'_, str> {
        if self.r.files[f].name == crate::resolve::LTCG_FILE
            && let Some(object) = k.and_then(|k| self.r.gl_object(k))
        {
            return Cow::Owned(origin(&object.name, object.library.is_some()));
        }
        self.file_origin(f)
    }

    /// Whether a function in chunk `c` is marked "inline": its section is an
    /// external "any" COMDAT.
    pub fn is_inline(&self, c: ChunkId) -> bool {
        let Some(chunk) = self.l.chunks.get(c) else {
            return false;
        };
        let ChunkKind::Input(f, s) = chunk.kind else {
            return false;
        };
        let FileKind::Object { object, .. } = &self.r.files[f].kind else {
            return false;
        };
        matches!(object.sections[s].comdat, Some(Selection::Any))
            && object
                .comdat_leaders
                .get(s)
                .and_then(|&k| object.symbols.get(k?))
                .is_some_and(crate::object::Symbol::is_external)
    }

    /// A section's chunk: its own, or (folded by `/OPT:ICF`) its leader's,
    /// or for the unwind data of a folded function its leader's.
    pub fn chunk_of(&self, f: FileId, s: SectionId) -> Option<ChunkId> {
        let own = |f: FileId, s: SectionId| *self.l.section_chunks.get(f)?.get(s)?;
        if let Some(c) = own(f, s) {
            return Some(c);
        }
        if let Some((lf, ls)) = self.l.folded.get(f, s) {
            return own(lf, ls);
        }
        // An associative section of a folded function: the leader's
        // associative section of the same name, in the same place.
        let FileKind::Object { object, .. } = &self.r.files[f].kind else {
            return None;
        };
        let sec = object.sections.get(s)?;
        let Some(Selection::Associative(parent)) = sec.comdat else {
            return None;
        };
        let (lf, lp) = self.l.folded.get(f, parent)?;
        let FileKind::Object { object: leader, .. } = &self.r.files[lf].kind else {
            return None;
        };
        let name = sec.name(object);
        let at = self
            .children(f, parent)
            .filter(|&k| object.sections[k].name(object) == name)
            .position(|k| k == s)?;
        let theirs = self
            .children(lf, lp)
            .filter(|&k| leader.sections[k].name(leader) == name)
            .nth(at)?;
        own(lf, theirs)
    }

    /// The sections of object `f` associated with its section `parent`.
    fn children(&self, f: FileId, parent: SectionId) -> impl Iterator<Item = SectionId> {
        let all = self.children[f].get_or_init(|| {
            let FileKind::Object { object, .. } = &self.r.files[f].kind else {
                return Vec::new();
            };
            let mut all: Vec<(SectionId, SectionId)> = object
                .sections
                .enumerate()
                .filter_map(|(k, x)| match x.comdat {
                    Some(Selection::Associative(p)) => Some((p, k)),
                    _ => None,
                })
                .collect();
            all.sort_unstable();
            all
        });
        let first = all.partition_point(|&(p, _)| p < parent);
        all[first..]
            .iter()
            .take_while(move |&&(p, _)| p == parent)
            .map(|&(_, k)| k)
    }

    /// The DLL whose name's stem
    /// is `stem`.
    fn dll_by_stem(&self, stem: &[u8]) -> Option<DllId> {
        self.l
            .dlls
            .position(|d| crate::resolve::dll_stem(d.name) == stem)
    }

    /// Where an import library's piece's symbol `name` is in the tables
    /// turbonop-link builds: a DLL's import descriptor (its directory entry),
    /// the null import descriptor, a DLL's null thunk (after its IAT).
    pub fn piece_rva(&self, piece: &IdataPiece, name: &[u8]) -> Option<Rva> {
        let chunk = |k: ChunkKind| self.image.own_chunk(k);
        match piece {
            IdataPiece::Descriptor(stem) if name.starts_with(b"__IMPORT_DESCRIPTOR_") => {
                let d = self.dll_by_stem(stem)?;
                let slot = self.l.directory_order.iter().position(|&x| x == d)?;
                Some(chunk(ChunkKind::ImportDirectory)?.rva + IMPORT_DESCRIPTOR * crate::n32(slot))
            }
            IdataPiece::NullDescriptor => Some(chunk(ChunkKind::NullImportDescriptor)?.rva),
            IdataPiece::NullThunk(stem) => {
                let d = self.dll_by_stem(stem)?;
                let iat = chunk(ChunkKind::ImportAddresses(d))?;
                Some(iat.rva + self.l.pointer * crate::n32(self.l.dlls[d].imports.len()))
            }
            IdataPiece::Descriptor(_) => None,
        }
    }

    /// Where a DLL's name is (its import descriptor's `.idata$6`).
    pub fn dll_name_rva(&self, piece: &IdataPiece) -> Option<Rva> {
        let IdataPiece::Descriptor(stem) = piece else {
            return None;
        };
        let d = self.dll_by_stem(stem)?;
        Some(self.image.names_rva() + *self.l.dll_name_offsets.get(d)?)
    }
}
