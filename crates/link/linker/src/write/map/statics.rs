//! The statics: the objects' static symbols, and what link.exe lists as
//! such of its own.

use super::entry::{Entry, Ordered, order_by};
use super::places::{Map, origin};
use crate::address::Rva;
use crate::config::Debug;
use crate::index::{FileId, SectionId, SymbolId};
use crate::layout::ChunkKind;
use crate::object::{Selection, SymbolKind};
use crate::resolve::{Def, FileKind, IdataPiece};
use std::borrow::Cow;
use std::path::Path;

/// What a static is from, which the statics' order goes by.
#[derive(Clone, Copy)]
enum Source {
    /// A file: its symbol there, or what link.exe makes for it.
    File(FileId, Option<SymbolId>),
    /// The export object.
    ExportObject,
    /// No object: the resources.
    Nowhere,
}

/// A static, and what it is from.
type Static<'a> = (Source, Entry<'a>);

impl Map<'_> {
    /// The statics of the map at `path`, in link.exe's order.
    pub fn statics(&self, path: &Path) -> Ordered<'_> {
        let r = self.r;
        // (With `/MAPINFO:PDATA`, the function table's statics: once the
        // table is sorted, where their entries went.)
        let moves = r
            .config
            .map_pdata
            .then(|| self.image.function_table_moves());
        let moved = |rva: Rva| moves.as_ref().map_or(rva, |m| m(rva));
        let files: Vec<FileId> = r.files.places().collect();
        // (The largest objects first: their sizes differ a thousandfold.)
        let symbols = |i: usize| match &r.files[files[i]].kind {
            FileKind::Object { object, .. } => object.symbols.len() as u64,
            _ => 0,
        };
        let found = turbonop_par::map_costed(files.len(), symbols, |i| {
            self.object_statics(files[i], &moved)
        });
        let mut statics: Vec<Static<'_>> = Vec::new();
        self.add_import_debug(&mut statics);
        self.add_resources(&mut statics);
        self.add_tail_merges(&mut statics);
        // (link.exe links its .exp into the image, as an object of the
        // command line's.)
        let exp = r
            .config
            .implib
            .clone()
            .unwrap_or_else(|| path.to_path_buf())
            .with_extension("exp");
        let exp = origin(&exp.display().to_string(), false);
        self.add_exports(&exp, &mut statics);
        let exp = exp.as_bytes();
        // (What each line is from, beside it.)
        let count = found.iter().map(Vec::len).sum::<usize>() + statics.len();
        let mut sources = Vec::with_capacity(count);
        let mut entries = Vec::with_capacity(count);
        for (source, entry) in found.into_iter().flatten().chain(statics) {
            sources.push(source);
            entries.push(entry);
        }
        // (At one address: the command line's objects, then libraries'
        // members, each by its whole name as the link has it (a library's
        // path, then the member's), then by name.)
        // (A generated static: by the /GL object it came from.)
        let key = |source: Source| -> (u8, &[u8]) {
            let (f, k) = match source {
                Source::File(f, k) => (f, k),
                Source::ExportObject => return (0, exp),
                Source::Nowhere => return (2, &[]),
            };
            let file = &r.files[f];
            if file.name == crate::resolve::LTCG_FILE
                && let Some(object) = k.and_then(|k| r.gl_object(k))
            {
                return (u8::from(object.library.is_some()), object.name.as_bytes());
            }
            (u8::from(file.library.is_some()), file.name.as_bytes())
        };
        let tie = |a: usize, b: usize| {
            key(sources[a])
                .cmp(&key(sources[b]))
                .then_with(|| entries[a].name.cmp(&entries[b].name))
        };
        let order = order_by(entries.iter().map(|e| u128::from(e.va)).collect(), tie);
        Ordered { entries, order }
    }

    /// Object `f`'s static symbols (not its sections' or labels), where they
    /// are in the image (`moved`: where a function table's entry went).
    fn object_statics(&self, f: FileId, moved: &(dyn Fn(Rva) -> Rva + Sync)) -> Vec<Static<'_>> {
        /// The names of the DLLs: an import descriptor's static.
        const NAMES: &[u8] = b".idata$6";
        let r = self.r;
        let file = &r.files[f];
        let mut mine = Vec::new();
        let FileKind::Object { object, .. } = &file.kind else {
            return mine;
        };
        for (k, sym) in object.symbols.enumerate() {
            let SymbolKind::Local { section, value } = sym.kind else {
                continue;
            };
            // (Not a section's, a label, or .pdata's (unless
            // `/MAPINFO:PDATA`): link.exe lists none of those.)
            // (Nor one in an empty section: MASM's `$xdatasym` in the empty
            // `.xdata` it starts with.)
            if sym.class != turbonop_coff::StorageClass::STATIC || sym.aux != 0 {
                continue;
            }
            let of = object.sections.get(section);
            let section_name = of.map_or(&[][..], |x| x.name(object));
            if of.is_some_and(|x| x.size == 0) || (section_name == b".pdata" && !r.config.map_pdata)
            {
                continue;
            }
            let name = sym.name(object);
            let chunk = self.chunk_of(f, section);
            let unplaced = |group: &[u8]| {
                // (The file's own name: for the code generated for /GL
                // objects too.)
                let from = if file.name == crate::resolve::LTCG_FILE {
                    Cow::Owned(origin(&file.name, file.library.is_some()))
                } else {
                    self.file_origin(f)
                };
                self.at_value(value, group, name, from)
            };
            let entry = if chunk.is_none() && self.is_listed_anyway(f, section, section_name) {
                unplaced(section_name)
            } else if let Some(piece) = &file.idata {
                // (Only the DLL's name, in the names table.)
                if !matches!(piece, IdataPiece::Descriptor(_)) || name != NAMES {
                    continue;
                }
                match self.dll_name_rva(piece) {
                    Some(rva) => self.at(rva, name, self.file_origin(f)),
                    // A DLL none of whose imports is left (all of them
                    // dead): link.exe lists its name's static anyway, at the
                    // image's base, by the section the names would be in
                    // (llvm-nm with /GL, whose user32 imports code
                    // generation drops).
                    None if self.section_of_group(NAMES).is_some() => unplaced(NAMES),
                    None => continue,
                }
            } else {
                let Some(c) = chunk else {
                    continue;
                };
                // (A function table entry's: where the sorted table has it.)
                let rva = moved(self.l.chunks[c].rva.wrapping_add(value));
                let entry = self.at(rva, name, self.symbol_origin(f, Some(k)));
                if turbonop_coff::symbol_type::is_function(sym.ty) {
                    entry.of_function(self.is_inline(c))
                } else {
                    entry
                }
            };
            mine.push((Source::File(f, Some(k)), entry));
        }
        mine
    }

    /// Whether a static of `section` (named `name`) of object `f`, which
    /// isn't in the image, is listed: a guard table's, or with
    /// `/MAPINFO:PDATA` a function table entry's (its function dropped), or
    /// under `/OPT:NOREF` any (a COMDAT dropped as a copy, a `.volmd`
    /// section's `_volmd`).
    fn is_listed_anyway(&self, f: FileId, section: SectionId, name: &[u8]) -> bool {
        let config = &self.r.config;
        (config.guard_tables()
            && super::GUARD_INPUTS.contains(&name)
            && !self.is_of_lost_comdat(f, section))
            || (config.map_pdata && name == b".pdata")
            || (!config.gc_sections() && self.r.files[f].idata.is_none())
    }

    /// Whether `section` of object `f` goes with a COMDAT that another
    /// object's copy of won. (Not if `/OPT:REF` dropped its function.)
    fn is_of_lost_comdat(&self, f: FileId, section: SectionId) -> bool {
        let FileKind::Object {
            object, globals, ..
        } = &self.r.files[f].kind
        else {
            return false;
        };
        let comdat = object.sections.get(section).and_then(|x| x.comdat);
        let Some(Selection::Associative(parent)) = comdat else {
            return false;
        };
        object
            .comdat_leaders
            .get(parent)
            .and_then(|&k| globals.get(k?))
            .copied()
            .flatten()
            .is_some_and(|g| {
                matches!(self.r.globals[g].def,
                    Def::Section { file, section, .. } if (file, section) != (f, parent))
            })
    }

    /// Whether the `.debug$S` of what link.exe makes are listed: with
    /// `/DEBUG`, or `/OPT:NOREF`. (Under `/OPT:REF` without `/DEBUG` link.exe
    /// drops them unlisted.)
    fn lists_debug_sections(&self) -> bool {
        self.r.config.debug != Debug::None || !self.r.config.gc_sections()
    }

    /// The line of a `.debug$S`: at the image's base, in section 0, its
    /// offset back from where the debug sections would go with `/DEBUG`
    /// (the image's end, or for link.exe the end of the room it kept for
    /// the base relocations, if that is past it); else 0.
    fn debug_section<'m>(&self, origin: Cow<'m, str>) -> Entry<'m> {
        let offset = if self.r.config.debug == Debug::None {
            0
        } else {
            0u32.wrapping_sub(self.debug_sections_rva())
        };
        Entry {
            offset,
            origin,
            ..Entry::at_base(self.image.base, b".debug$S".as_slice())
        }
    }

    /// Where link.exe would put the debug sections: after the last
    /// section, the base relocations' as large as the room it kept for
    /// them ([`crate::layout::Layout::base_relocations_room`]).
    fn debug_sections_rva(&self) -> u32 {
        let l = self.l;
        let Some(relocations) = l.sections.last().filter(|s| s.name == b".reloc") else {
            return l.image_size;
        };
        let page = l.section_align.max(1);
        let align = |size: u32| size.div_ceil(page).saturating_mul(page);
        let room = align(l.base_relocations_room);
        let used = align(relocations.virtual_size);
        l.image_size.saturating_add(room.saturating_sub(used))
    }

    /// Adds each import member's `.debug$S` (link.exe makes one for each
    /// import it loads, kept or not).
    fn add_import_debug<'m>(&'m self, statics: &mut Vec<Static<'m>>) {
        if !self.lists_debug_sections() {
            return;
        }
        for (f, file) in self.r.files.enumerate() {
            if let FileKind::Import { .. } = file.kind {
                let entry = self.debug_section(self.file_origin(f));
                statics.push((Source::File(f, None), entry));
            }
        }
    }

    /// Adds the resources' data, as cvtres names it (`$R000000`), from each
    /// `.res` file.
    fn add_resources(&self, statics: &mut Vec<Static<'_>>) {
        let Some(resources) = &self.l.resources else {
            return;
        };
        let Some(c) = self.image.own_chunk(ChunkKind::Resources) else {
            return;
        };
        for (name, offset, source) in resources.symbols() {
            // (Not the embedded manifest's: no `.res` file's.)
            if source == u32::MAX {
                continue;
            }
            let from = self.r.resources.get(source as usize);
            let from = from.map_or_else(String::new, |(n, _)| origin(n, false));
            let from = Cow::Owned(from);
            let entry = self.at(c.rva + offset, name.into_bytes(), from);
            statics.push((Source::Nowhere, entry));
        }
    }

    /// Adds each delay-loaded DLL's tail merge's unwind data, `xdata`
    /// (x64's: ARM64's is packed in its function table entry).
    fn add_tail_merges<'m>(&'m self, statics: &mut Vec<Static<'m>>) {
        if self.r.config.target_machine().is_arm64() {
            return;
        }
        for (d, dll) in self.l.delay_dlls.enumerate() {
            if let Some(&first) = dll.imports.first()
                && let Some(rva) = self.image.delay_rva(ChunkKind::TailMergeUnwind(d))
            {
                let entry = self.at(rva, b"xdata".as_slice(), self.file_origin(first));
                statics.push((Source::File(first, None), entry));
            }
        }
    }

    /// Adds the export object's (named `exp`), its `.debug$S` as an import
    /// member's. (With `/NOEXP` link.exe's object is a temporary file,
    /// `lnk{GUID}.tmp`, a new GUID each link, and lists only its `.debug$S`:
    /// not done, its name being no one's to repeat.)
    fn add_exports(&self, exp: &str, statics: &mut Vec<Static<'_>>) {
        if let Some(t) = &self.l.exports
            && let Some(c) = self.image.own_chunk(ChunkKind::Exports)
            && !self.r.config.no_exp
        {
            let from = Source::ExportObject;
            for (name, offset) in t.directory.symbols(&t.dll_name) {
                let entry = self.at(
                    c.rva + offset,
                    name.into_bytes(),
                    Cow::Owned(exp.to_owned()),
                );
                statics.push((from, entry));
            }
            if self.lists_debug_sections() {
                statics.push((from, self.debug_section(Cow::Owned(exp.to_owned()))));
            }
        }
    }
}
