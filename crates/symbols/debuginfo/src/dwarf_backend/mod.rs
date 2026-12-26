//! The DWARF backend: debug information in an ELF, Mach-O, or WebAssembly
//! file (the image itself, a separate debug file, or a dSYM's), versions 2
//! to 5.
//!
//! The file is indexed once (its units and their bases, abbreviation
//! tables, type units' signatures); DIEs are read by offset as they are
//! needed. Type references ([`TypeRef`]) are DIE offsets: of
//! `.debug_info`, or of `.debug_types` with the top bit set, and of the
//! file's own sections or (bits 40 to 62: its index, from 1) a split
//! file's; an absent type is `void` ([`VOID`]).
//!
//! Split DWARF (`-gsplit-dwarf`: DWARF 5's, and GNU's extension of DWARF
//! 4) leaves skeleton units in the file and the rest in `.dwo` files, or a
//! `.dwp` package of them: [`DwarfInfo::split_files`] names them, and
//! [`DwarfInfo::add_split`] adds each one found. A split unit is then read
//! as its skeleton's compiland, with the skeleton's addresses.
//!
//! Damaged data gives fewer results, never a panic; trees, names, and
//! chains of references are bounded (see the `MAX_*` constants).

mod compile;
mod debugmap;
mod entries;
pub(crate) mod frames;
mod indexing;
mod inline_sites;
mod layouts;
mod lines;
mod names;
mod packages;
mod ranges;
mod sections;
mod symbols;
mod types;
mod units;
mod vars;

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::OnceLock as OnceCell;
use std::sync::atomic::{AtomicU64, Ordering};
use turbonop_hash::Map as HashMap;

use turbonop_core::{Arch, Endian, Error, ErrorKind, Result};
use turbonop_dwarf::consts::*;
use turbonop_dwarf::{Abbrevs, Attr, Die, Sections, Unit, UnitSection, Value, line_program};
use turbonop_image::{AnyImage, DebugId, FileType, ImageView};

pub use debugmap::AddrMap;
pub use entries::{CodeRanges, UnitNumber, UnitSummary};
pub use packages::{package_paths, split_paths};
use sections::{Contents, DebugSections, Kind};
pub(crate) use types::{basic, distinct_classes};
use units::{Parents, Threads, balanced};

use crate::{
    Compiland, Contribution, DataSymbol, EnclosingFunction, InlineSite, InlineSites, LineSpan,
    SourceLines, Symbol, SymbolKind, TypeRef,
};

/// The type of something with no `DW_AT_type`: `void`.
pub const VOID: TypeRef = TypeRef(u64::MAX);

/// Set in a [`TypeRef`] of a `.debug_types` DIE.
const TYPES: u64 = 1 << 63;

/// Where a [`TypeRef`]'s file index starts: offsets are below this.
const FILE_SHIFT: u32 = 40;

const MAX_OFFSET: u64 = 1 << FILE_SHIFT;

/// How many split files there are at most (one fewer than fit, so that
/// no reference is [`VOID`]).
const MAX_FILES: usize = (1 << (63 - FILE_SHIFT)) - 2;

/// How deep a DIE tree is followed.
const MAX_DEPTH: i64 = 256;

/// How many scopes a qualified name has at most, and how long it is.
const MAX_SCOPES: usize = 64;

const MAX_NAME: usize = 4096;

/// How many references (specifications, abstract origins, typedefs,
/// qualifiers) are followed in a chain.
const MAX_CHAIN: usize = 64;

/// About what reading a unit's own DIE costs, as bytes of units read whole.
const ROOT_COST: u64 = 64;

/// How many units are indexed at once (each is some hundreds of bytes
/// until it is, and a damaged file can have one in every eleven of its
/// own).
const UNITS_AT_ONCE: usize = 1 << 14;

/// A unit, as indexed: where it is, and its bases.
#[derive(Clone, Copy, Debug)]
struct UnitMeta {
    /// The file it is in: 0 for this one, from 1 for split files.
    file: u32,
    section: UnitSection,
    offset: u64,
    end: u64,
    /// Its abbreviations' offset (of the whole `.dwp` section, in a
    /// package).
    abbrev_offset: u64,
    /// Whether it is a split unit.
    split: bool,
    addr_base: u64,
    str_offsets_base: u64,
    rnglists_base: u64,
    loclists_base: u64,
    low_pc: u64,
    /// Its compiland's index, for compile (and partial and skeleton) units,
    /// and a split unit's skeleton's.
    compiland: Option<u32>,
    /// Whether it is of Rust.
    rust: bool,
}

#[derive(Debug, Default)]
struct Index {
    /// By file, section, then offset.
    units: Vec<UnitMeta>,
    /// The order units are walked in: the file's, each split unit after
    /// its skeleton, then split files' other units (type units).
    order: Vec<usize>,
    /// By file and offset.
    abbrevs: HashMap<(u32, u64), Abbrevs>,
    /// Type units' signatures, and their types.
    signatures: HashMap<u64, TypeRef>,
}

/// What a file doesn't have ([`turbonop_core::Error::what`]) that has no
/// DWARF.
pub const NO_DWARF: &str = "DWARF (no .debug_info)";

/// DWARF debug information.
pub struct DwarfInfo<'data> {
    data: &'data [u8],
    endian: Endian,
    arch: Arch,
    /// Whether the file is linked: addresses of 0 (and the tombstone) are
    /// then discarded code.
    linked: bool,
    /// The file's own identities (build ID, UUID).
    ids: Vec<DebugId<'data>>,
    sections: DebugSections<'data>,
    index: OnceCell<Index>,
    /// For qualified names: each DIE's enclosing scope, for DIEs in
    /// namespaces, classes, and the like.
    parents: OnceCell<Parents>,
    functions: OnceCell<HashMap<u64, Vec<TypeRef>>>,
    /// The split files added (file 1 is the first).
    splits: Vec<Split<'data>>,
    /// Where this file's own addresses are in the image, if they aren't
    /// its (a PE image's: virtual, the image's relative).
    rebase: Option<AddrMap>,
    /// How many more ranges [`DwarfInfo::ranges`] may give (see
    /// [`RANGES_PER_BYTE`]).
    ranges_left: AtomicU64,
}

/// The most ranges DIEs may have, all told: this many per byte of debug
/// information. Many DIEs naming one long range list would otherwise each
/// have all of its ranges (a list of 100,000, named by 100,000 DIEs, is
/// 10^10); past it, a DIE has just its first range.
const RANGES_PER_BYTE: u64 = 4;

/// The ranges budget for a file of `len` bytes with these sections (some
/// perhaps decompressed).
fn ranges_budget(len: usize, sections: &DebugSections<'_>) -> u64 {
    (len as u64)
        .saturating_add(sections.die_bytes())
        .saturating_mul(RANGES_PER_BYTE)
        .saturating_add(1 << 20)
}

/// A split file: a `.dwo`'s sections (names without their `.dwo`), or a
/// `.dwp`'s and its units' contributions to them.
struct Split<'data> {
    sections: DebugSections<'data>,
    /// A package's units, by section and start (`None` for a `.dwo`).
    rows: Option<Vec<Row>>,
    /// For an object file of a debug map (not split DWARF: whole units of
    /// their own), where its addresses are in the image.
    map: Option<AddrMap>,
    /// The library (archive) an object file is from, if any.
    library: String,
    /// An object file's name (a member's, for one of an archive).
    object: String,
}

/// A package's unit: its extent in `.debug_info` (or `.debug_types`), and
/// where its contributions to the other sections start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Row {
    types: bool,
    start: u64,
    end: u64,
    abbrev: u64,
    /// Of `.debug_loc.dwo` (DWARF 4) or `.debug_loclists.dwo` (5).
    loc: u64,
    str_offsets: u64,
    rnglists: u64,
}

/// What a split unit takes from its skeleton.
#[derive(Clone, Copy, Debug)]
struct Skeleton {
    addr_base: u64,
    low_pc: u64,
    /// GNU's `DW_AT_GNU_ranges_base`, of the split unit's range lists.
    ranges_base: u64,
    compiland: u32,
}

/// A split file a skeleton unit names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitFile {
    /// Its name (`DW_AT_dwo_name`, or GNU's `DW_AT_GNU_dwo_name`), as the
    /// compiler wrote it: relative to `comp_dir`, often.
    pub name: String,
    /// The compilation directory (`DW_AT_comp_dir`).
    pub comp_dir: String,
    /// The ID the split unit must have.
    pub dwo_id: u64,
}

/// The debug sections of `image`: names without their prefixes (a split
/// file's `.dwo` stripped too, if `split`).
fn debug_sections<'d>(image: &AnyImage<'d>, split: bool) -> DebugSections<'d> {
    let mut sections = named_sections(image);
    if split {
        for (name, _) in &mut sections {
            *name = name.strip_suffix(b".dwo").unwrap_or(name);
        }
    }
    DebugSections::new(sections)
}

fn named_sections<'d>(image: &AnyImage<'d>) -> Vec<(&'d [u8], Contents<'d>)> {
    use crate::decompress::{Compressed, ElfSection};
    if let Some(elf) = image.elf() {
        // (An object's are relocated, which takes their contents.)
        if elf.is_object() {
            return crate::decompress::elf_dwarf_sections(elf, None)
                .into_iter()
                .map(|(n, d, _)| (n, Contents::Plain(d)))
                .collect();
        }
        return crate::decompress::elf_sections_as_they_are(elf)
            .map(|(_, name, contents)| {
                let contents = match contents {
                    ElfSection::Plain(d) => Contents::Plain(Cow::Borrowed(d)),
                    ElfSection::Compressed(c) => Contents::compressed(c),
                };
                (name, contents)
            })
            .collect();
    }
    let mut out = Vec::new();
    for s in image.sections() {
        let Some((name, gnu)) = crate::decompress::debug_name(s.name, b"__debug_", b"__zdebug_")
            .or_else(|| crate::decompress::debug_name(s.name, b".debug_", b".zdebug_"))
            // (Apple's tables keep their whole names.)
            .or_else(|| s.name.starts_with(b"__apple_").then_some((s.name, false)))
        else {
            continue;
        };
        // (Its contents: a PE section's but its padding to the file
        // alignment.)
        let Some(bytes) = image.section_data(s) else {
            continue;
        };
        let compressed = if gnu {
            match Compressed::gnu(bytes) {
                Some(c) => Some(c),
                None => continue,
            }
        } else {
            None
        };
        // A COFF object's (MinGW's): with its relocations applied, as a
        // linker would.
        if let AnyImage::CoffObject(o) = image
            && o.file()
                .sections()
                .get(s.index)
                .is_some_and(|h| h.number_of_relocations.get() > 0)
        {
            let data = match compressed {
                Some(c) => c.inflate(),
                None => Some(bytes.to_vec()),
            };
            let Some(mut data) = data else { continue };
            crate::decompress::coff_relocate(o.file(), o.section_addresses(), s.index, &mut data);
            out.push((name, Contents::Plain(Cow::Owned(data))));
            continue;
        }
        let contents =
            compressed.map_or(Contents::Plain(Cow::Borrowed(bytes)), Contents::compressed);
        out.push((name, contents));
    }
    out
}

impl<'data> DwarfInfo<'data> {
    /// The line program at `offset` in `s`: its rows' addresses as the
    /// code's (a microMIPS row's without the ISA bit LLVM writes in it:
    /// MIPS code is at even addresses).
    pub(crate) fn line_program<'s>(
        &self,
        s: &Sections<'s>,
        offset: u64,
        address_size: u8,
    ) -> Option<turbonop_dwarf::LineProgram<'s>> {
        let mut p = line_program(s, offset, address_size)?;
        if matches!(self.arch, Arch::Mips | Arch::Mips64) {
            for r in &mut p.rows {
                r.address &= !1;
            }
        }
        Some(p)
    }

    /// Reads the DWARF of the ELF, Mach-O, or WebAssembly file `data` (a
    /// universal file's image: the host's architecture's, else the first).
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Self::parse_with(data, turbonop_macho::SliceChoice::Host)
    }

    /// [`DwarfInfo::parse`], of a universal file the image `slice` chooses.
    pub fn parse_with(data: &'data [u8], slice: turbonop_macho::SliceChoice) -> Result<Self> {
        let image = AnyImage::parse_with(data, slice)?;
        // (Each of a static library's objects has its own: see
        // `crate::static_library_backend`.)
        if image.static_library().is_some() {
            return Err(Error::new(ErrorKind::Unsupported, 0, "DWARF of a library"));
        }
        let sections = debug_sections(&image, false);
        if sections.get(Kind::Info).is_none() {
            return Err(Error::new(ErrorKind::BadMagic, 0, NO_DWARF));
        }
        // (A PE image's, MinGW's: its CodeView record's GUID and age, which
        // lld writes from its build ID, and which a separate debug file
        // made from it keeps.)
        let ids = image
            .debug_ids()
            .into_iter()
            .filter(|id| {
                matches!(
                    id,
                    DebugId::BuildId(_) | DebugId::Uuid(_) | DebugId::Pdb { .. }
                )
            })
            .collect();
        // A PE image's DWARF has virtual addresses; the image's are
        // relative to its base.
        let linked = !matches!(image.kind(), FileType::Object);
        let rebase = (image.pe().is_some() && linked && image.image_base() != 0)
            .then(|| AddrMap::rebased(image.image_base()));
        Ok(Self {
            data,
            endian: image.endian(),
            arch: image.arch(),
            linked,
            ids,
            ranges_left: AtomicU64::new(ranges_budget(data.len(), &sections)),
            sections,
            index: OnceCell::new(),
            parents: OnceCell::new(),
            functions: OnceCell::new(),
            splits: Vec::new(),
            rebase,
        })
    }

    /// The debug information of a Mach-O image whose DWARF stays in its
    /// object files (no dSYM): none, until [`DwarfInfo::add_object`] adds
    /// the objects its debug map names.
    ///
    /// # Errors
    ///
    /// If `image` isn't a Mach-O image.
    pub fn from_debug_map(image: &'data [u8]) -> Result<Self> {
        let parsed = AnyImage::parse(image)?;
        if parsed.macho().is_none() {
            return Err(Error::new(ErrorKind::BadMagic, 0, "Mach-O (a debug map)"));
        }
        let ids = parsed
            .debug_ids()
            .into_iter()
            .filter(|id| matches!(id, DebugId::Uuid(_)))
            .collect();
        Ok(Self {
            ids,
            ..Self::none(&parsed)
        })
    }

    /// No debug information, of an image that has none: no units, so no
    /// symbols, types, or lines.
    pub fn none(image: &AnyImage<'data>) -> Self {
        Self {
            data: image.data(),
            endian: image.endian(),
            arch: image.arch(),
            linked: true,
            ids: Vec::new(),
            ranges_left: AtomicU64::new(ranges_budget(0, &DebugSections::default())),
            sections: DebugSections::default(),
            index: OnceCell::new(),
            parents: OnceCell::new(),
            functions: OnceCell::new(),
            splits: Vec::new(),
            rebase: None,
        }
    }

    /// Whether there is no DWARF in it at all ([`DwarfInfo::none`], or a
    /// debug map none of whose objects had any).
    pub fn is_none(&self) -> bool {
        self.sections.is_empty() && self.splits.is_empty()
    }

    /// Adds an object file of the image's debug map, whose functions and
    /// variables the image has at `symbols` (see
    /// [`turbonop_macho_image::ImageFile::debug_map`]), from the archive `library`
    /// (empty if none): its units, their addresses moved to the image's.
    ///
    /// # Errors
    ///
    /// If `data` isn't a Mach-O object file with DWARF, or there are too
    /// many files.
    pub fn add_object(
        &mut self,
        data: &'data [u8],
        symbols: &[turbonop_macho_image::debugmap::DebugMapSymbol<'_>],
        library: &str,
        object_name: &str,
    ) -> Result<()> {
        let image = AnyImage::parse(data)?;
        let Some(object) = image.macho() else {
            return Err(Error::new(ErrorKind::BadMagic, 0, "Mach-O object file"));
        };
        let sections = debug_sections(&image, false);
        if sections.get(Kind::Info).is_none() {
            return Err(Error::new(
                ErrorKind::BadMagic,
                0,
                "DWARF (no __debug_info)",
            ));
        }
        if self.splits.len() >= MAX_FILES {
            return Err(Error::new(
                ErrorKind::Unsupported,
                0,
                "too many object files",
            ));
        }
        let map = AddrMap::new(object, symbols);
        let more = ranges_budget(data.len(), &sections);
        let left = self.ranges_left.load(Ordering::Relaxed);
        self.ranges_left
            .store(left.saturating_add(more), Ordering::Relaxed);
        self.splits.push(Split {
            sections,
            rows: None,
            map: Some(map),
            library: library.to_string(),
            object: object_name.to_string(),
        });
        self.index = OnceCell::new();
        self.parents = OnceCell::new();
        self.functions = OnceCell::new();
        Ok(())
    }

    /// Where file `file`'s addresses are in the image, if they aren't the
    /// image's: an object file's of a debug map, or (file 0) a PE image's
    /// own (virtual addresses, the image's relative to its base).
    fn object_map(&self, file: u32) -> Option<&AddrMap> {
        let Some(i) = file.checked_sub(1) else {
            return self.rebase.as_ref();
        };
        self.splits.get(usize::try_from(i).ok()?)?.map.as_ref()
    }

    /// Whether file `file` is an object file of a debug map.
    fn is_object(&self, file: u32) -> bool {
        file != 0 && self.object_map(file).is_some()
    }

    /// File `file`'s address `addr`, as the image has it (`None` if it
    /// is an object file's address the image doesn't have).
    fn image_addr(&self, file: u32, addr: u64) -> Option<u64> {
        match self.object_map(file) {
            Some(m) => m.addr(addr),
            None => Some(addr),
        }
    }

    /// File `file`'s address `addr` of data (a variable's), as the image
    /// has it: a WebAssembly module's is in its linear memory, which the
    /// image has at `turbonop_image::WASM_MEMORY` (its code's addresses
    /// are its code section's offsets).
    fn image_data_addr(&self, file: u32, addr: u64) -> Option<u64> {
        if matches!(self.arch, Arch::Wasm32 | Arch::Wasm64) {
            return Some(turbonop_image::WASM_MEMORY.wrapping_add(addr));
        }
        self.image_addr(file, addr)
    }

    /// File `file`'s location list entries, as the image has them.
    fn image_list<'a>(
        &self,
        file: u32,
        list: Vec<(u64, u64, &'a [u8])>,
    ) -> Vec<(u64, u64, &'a [u8])> {
        let Some(m) = self.object_map(file) else {
            return list;
        };
        let mut out = Vec::with_capacity(list.len());
        let mut moved = Vec::new();
        for (start, end, expr) in list {
            moved.clear();
            m.range(start, end.saturating_sub(start), &mut moved);
            out.extend(
                moved
                    .iter()
                    .map(|&(at, n)| (at, at.saturating_add(n), expr)),
            );
        }
        out
    }

    /// File `file`'s ranges, as the image has them.
    fn image_ranges(&self, file: u32, ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
        let Some(m) = self.object_map(file) else {
            return ranges;
        };
        let mut out = Vec::with_capacity(ranges.len());
        for (at, size) in ranges {
            m.range(at, size, &mut out);
        }
        out
    }

    /// The instruction set the debug information describes.
    pub fn arch(&self) -> Arch {
        self.arch
    }

    /// The sections, for the DWARF reader, every compressed one inflated.
    pub fn sections(&self) -> Sections<'_> {
        self.sections.whole(self.endian)
    }

    /// The sections of `file` (0: this one) that DIEs are read with, and
    /// those of `more` (others may be empty: compressed ones nothing asked
    /// for): a split file's, with this one's addresses and (GNU's DWARF 4)
    /// range lists, which its units use.
    fn sections_of(&self, file: u32, more: &[Kind]) -> Sections<'_> {
        let main = self.sections.reader(self.endian, more);
        let Some(split) = file
            .checked_sub(1)
            .and_then(|i| self.splits.get(usize::try_from(i).ok()?))
        else {
            return main;
        };
        let mut s = split.sections.reader(self.endian, more);
        // (An object file's units are whole: its own.)
        if split.map.is_none() {
            s.addr = main.addr;
            s.ranges = main.ranges;
        }
        s
    }

    /// Whether this is the debug information `id` names.
    pub fn matches(&self, id: &DebugId<'_>) -> bool {
        match *id {
            DebugId::BuildId(want) | DebugId::AltLink { build_id: want, .. } => self
                .ids
                .iter()
                .any(|i| matches!(i, DebugId::BuildId(have) if *have == want)),
            DebugId::Uuid(want) => self
                .ids
                .iter()
                .any(|i| matches!(i, DebugId::Uuid(have) if *have == want)),
            DebugId::Pdb { guid, age, .. } => self.ids.iter().any(
                |i| matches!(i, DebugId::Pdb { guid: g, age: a, .. } if *g == guid && *a == age),
            ),
            DebugId::DebugLink { crc: Some(crc), .. } => {
                turbonop_core::crc32::checksum(self.data) == crc
            }
            // (WebAssembly's link names a file, and gives nothing to check.)
            DebugId::DebugLink { crc: None, .. } => true,
            _ => false,
        }
    }

    /// Which kinds of thing its units describe, by the DIEs their
    /// abbreviations are of: no DIE is read.
    pub fn recorded(&self) -> crate::Recorded {
        let index = self.index();
        let mut out = crate::Recorded::default();
        for a in index.abbrevs.values().flat_map(Abbrevs::iter) {
            out.functions |= a.tag == DW_TAG_SUBPROGRAM;
            // (Those with a layout: line tables alone have no type, and
            // assemblers' units neither.)
            out.types |= matches!(
                a.tag,
                DW_TAG_BASE_TYPE
                    | DW_TAG_STRUCTURE_TYPE
                    | DW_TAG_CLASS_TYPE
                    | DW_TAG_UNION_TYPE
                    | DW_TAG_ENUMERATION_TYPE
            );
        }
        let files = u32::try_from(self.splits.len()).unwrap_or(u32::MAX);
        out.lines = (0..=files).any(|f| !self.sections_of(f, &[Kind::Line]).line.is_empty());
        out
    }

    /// A unit's abbreviations.
    fn abbrevs_of(&self, u: &Unit<'_>) -> Option<&Abbrevs> {
        self.index().abbrevs.get(&(u.source, u.abbrev_offset))
    }

    /// The index entry of the unit holding the DIE `r` names.
    fn meta_of(&self, r: TypeRef) -> Option<&UnitMeta> {
        self.index().units.get(self.unit_index_of(r)?)
    }

    /// The number, in the index, of the unit holding the DIE `r` names.
    fn unit_index_of(&self, r: TypeRef) -> Option<usize> {
        let (file, section, offset) = locate(r)?;
        let units = &self.index().units;
        let i = units
            .partition_point(|m| (m.file, m.section, m.offset) <= (file, section, offset))
            .checked_sub(1)?;
        let m = units.get(i)?;
        (m.file == file && m.section == section && offset < m.end).then_some(i)
    }

    /// The functions (subprogram DIEs with code), by their first
    /// address.
    fn functions(&self) -> &HashMap<u64, Vec<TypeRef>> {
        turbonop_par::once(&self.functions, || {
            let mut out: HashMap<u64, Vec<TypeRef>> = HashMap::default();
            let units = self.walk(Threads::Own, |out: &mut Vec<(u64, TypeRef)>, w| {
                if w.die.tag == DW_TAG_SUBPROGRAM
                    && let Some(&(low, _)) = self.ranges(w.unit, w.die).first()
                {
                    out.push((low, w.at));
                }
                Walk::Into
            });
            for (low, at) in units.into_iter().flatten() {
                out.entry(low).or_default().push(at);
            }
            out
        })
    }

    /// A unit, its bases set, and its abbreviations.
    fn unit(&self, m: &UnitMeta) -> Option<(Unit<'_>, &Abbrevs)> {
        self.unit_with(m, &[])
    }

    /// [`DwarfInfo::unit`], with the sections of `more` too.
    fn unit_with(&self, m: &UnitMeta, more: &[Kind]) -> Option<(Unit<'_>, &Abbrevs)> {
        let mut u = Unit::iter(self.sections_of(m.file, more), m.section, m.offset).next()?;
        u.source = m.file;
        u.split = m.split;
        u.abbrev_offset = m.abbrev_offset;
        u.addr_base = m.addr_base;
        u.str_offsets_base = m.str_offsets_base;
        u.rnglists_base = m.rnglists_base;
        u.loclists_base = m.loclists_base;
        u.low_pc = m.low_pc;
        let abbrevs = self.index().abbrevs.get(&(m.file, m.abbrev_offset))?;
        Some((u, abbrevs))
    }

    /// The unit holding the DIE `r` names.
    fn unit_of(&self, r: TypeRef) -> Option<(Unit<'_>, &Abbrevs, u64)> {
        let m = self.meta_of(r)?;
        let (u, a) = self.unit(m)?;
        Some((u, a, locate(r)?.2))
    }

    /// The DIE `r` names.
    fn die(&self, r: TypeRef) -> Option<(Unit<'_>, &Abbrevs, Die<'_>)> {
        let (u, a, offset) = self.unit_of(r)?;
        let d = u.entry(a, offset)?;
        Some((u, a, d))
    }

    /// The DIE a reference attribute leads to (a type unit's, by its
    /// signature).
    fn reference(&self, u: &Unit<'_>, attr: &Attr<'_>) -> Option<TypeRef> {
        if attr.form == DW_FORM_REF_SIG8 {
            let Value::Uint(sig) = attr.value else {
                return None;
            };
            return self.index().signatures.get(&sig).copied();
        }
        let at = u.reference(attr)?;
        let section = if attr.form == DW_FORM_REF_ADDR {
            UnitSection::Info
        } else {
            u.section
        };
        Some(to_ref(u.source, section, at))
    }

    /// The type a DIE's `DW_AT_type` names: [`VOID`] if it names none,
    /// `TypeRef(0)` if it leads nowhere.
    fn type_of(&self, u: &Unit<'_>, d: &Die<'_>) -> TypeRef {
        match d.attr(DW_AT_TYPE) {
            None => VOID,
            Some(a) => self.reference(u, a).unwrap_or(TypeRef(0)),
        }
    }

    fn string(u: &Unit<'_>, d: &Die<'_>, name: u16) -> Option<String> {
        let a = d.attr(name)?;
        let s = u.string(&a.value)?;
        Some(String::from_utf8_lossy(s.bytes).into_owned())
    }

    fn uint(u: &Unit<'_>, d: &Die<'_>, name: u16) -> Option<u64> {
        u.uint(&d.attr(name)?.value)
    }

    /// Where the DIE `r` (a type, a function, a variable) is declared: its
    /// `DW_AT_decl_file` (a path, by its unit's line table and compilation
    /// directory) and `DW_AT_decl_line`, or its specification's.
    pub fn type_definition(&self, r: TypeRef) -> Option<(String, u32)> {
        let mut at = r;
        for _ in 0..MAX_CHAIN {
            let (u, a, d) = self.die(at)?;
            if let (Some(file), Some(line)) = (
                Self::uint(&u, &d, DW_AT_DECL_FILE),
                Self::uint(&u, &d, DW_AT_DECL_LINE),
            ) {
                let root = u.entry(a, u.dies)?;
                let offset = Self::uint(&u, &root, DW_AT_STMT_LIST)?;
                let s = self.sections_of(u.source, &[Kind::Line]);
                let program = self.line_program(&s, offset, u.address_size)?;
                let comp_dir = Self::string(&u, &root, DW_AT_COMP_DIR).unwrap_or_default();
                let path = program.path(file, comp_dir.as_bytes())?;
                return Some((path, u32::try_from(line).unwrap_or(u32::MAX)));
            }
            // (A definition apart from its declaration names it.)
            let next = d
                .attr(DW_AT_SPECIFICATION)
                .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))?;
            at = self.reference(&u, next)?;
        }
        None
    }

    /// Every DIE of a unit, depth first, with the DIEs enclosing it; `f`
    /// says whether to read a DIE's children.
    fn walk_unit(&self, m: &UnitMeta, f: &mut impl FnMut(&Walked<'_, '_>) -> Walk) {
        let Some((u, abbrevs)) = self.unit(m) else {
            return;
        };
        let mut stack: Vec<Frame> = Vec::new();
        let mut attrs = Vec::new();
        let mut r = u.dies();
        while let Some(a) = r.next(abbrevs) {
            let offset = r.offset;
            let depth = r.depth - i64::from(a.children);
            if r.attrs(&u, a, &mut attrs).is_none() {
                break;
            }
            while stack.last().is_some_and(|s| s.depth >= depth) {
                stack.pop();
            }
            let die = Die {
                offset,
                tag: a.tag,
                children: a.children,
                attrs: std::mem::take(&mut attrs),
                next: r.position(),
            };
            let at = to_ref(m.file, m.section, offset);
            let what = f(&Walked {
                unit: &u,
                meta: m,
                die: &die,
                at,
                stack: &stack,
            });
            // (The unit's own DIE, whose children are all there is.)
            if what == Walk::Over && stack.is_empty() {
                break;
            }
            if a.children {
                if what == Walk::Over || depth >= MAX_DEPTH {
                    if r.skip_children(&u, abbrevs, a).is_none() {
                        break;
                    }
                } else {
                    let low_pc = (a.tag == DW_TAG_SUBPROGRAM)
                        .then(|| self.ranges(&u, &die).first().map(|r| r.0))
                        .flatten();
                    stack.push(Frame {
                        depth,
                        tag: a.tag,
                        at,
                        low_pc,
                    });
                }
            }
            attrs = die.attrs;
        }
    }

    /// The bytes of the file the debug information is in.
    pub fn file_data(&self) -> &'data [u8] {
        self.data
    }

    /// How many parameters the function DIE `r` declares (an artificial
    /// `this` among them); `None` if it doesn't describe the function
    /// (line tables only, `-gmlt`: a name, and nothing of where it's
    /// declared, what it returns, or what it takes).
    fn parameter_count(&self, r: TypeRef) -> Option<u32> {
        let (u, a, d) = self.die(r)?;
        let children = u.children(a, &d);
        if children.is_empty() && d.attr(DW_AT_DECL_FILE).is_none() && d.attr(DW_AT_TYPE).is_none()
        {
            return None;
        }
        let n = children
            .iter()
            .filter(|c| c.tag == DW_TAG_FORMAL_PARAMETER)
            .count();
        u32::try_from(n).ok()
    }
}

/// Whether an abbreviation is of variables that are somewhere.
fn is_located_variable(a: &turbonop_dwarf::Abbrev) -> bool {
    a.tag == DW_TAG_VARIABLE && a.attrs.iter().any(|s| s.name == DW_AT_LOCATION)
}

struct Walked<'a, 'u> {
    unit: &'a Unit<'u>,
    meta: &'a UnitMeta,
    die: &'a Die<'u>,
    at: TypeRef,
    stack: &'a [Frame],
}

/// An enclosing DIE.
#[derive(Clone, Copy, Debug)]
struct Frame {
    depth: i64,
    tag: u16,
    at: TypeRef,
    low_pc: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Walk {
    Into,
    Over,
}

/// The [`TypeRef`] of the DIE at `offset` of `section` of `file`; one that
/// can't be (an offset too large) leads nowhere.
fn to_ref(file: u32, section: UnitSection, offset: u64) -> TypeRef {
    if offset >= MAX_OFFSET || u64::from(file) > MAX_FILES as u64 {
        return TypeRef(0);
    }
    let r = offset | u64::from(file) << FILE_SHIFT;
    match section {
        UnitSection::Info => TypeRef(r),
        UnitSection::Types => TypeRef(r | TYPES),
    }
}

/// Where the DIE `r` names is: file, section, offset.
fn locate(r: TypeRef) -> Option<(u32, UnitSection, u64)> {
    if r == VOID || r.0 == 0 {
        return None;
    }
    let file = u32::try_from((r.0 & !TYPES) >> FILE_SHIFT).ok()?;
    let offset = r.0 & (MAX_OFFSET - 1);
    let section = if r.0 & TYPES != 0 {
        UnitSection::Types
    } else {
        UnitSection::Info
    };
    Some((file, section, offset))
}

/// Whether a DIE of `tag` is a scope its children's names are in.
fn is_scope(tag: u16) -> bool {
    matches!(
        tag,
        DW_TAG_NAMESPACE
            | DW_TAG_CLASS_TYPE
            | DW_TAG_STRUCTURE_TYPE
            | DW_TAG_UNION_TYPE
            | DW_TAG_INTERFACE_TYPE
            | DW_TAG_ENUMERATION_TYPE
            | DW_TAG_MODULE
    )
}

/// The address of a variable at a fixed place (`DW_OP_addr`), at one from
/// a position-independent WebAssembly module's memory base (a global,
/// `__memory_base`, taken as 0: `DW_OP_WASM_location`, then `DW_OP_addr`
/// and `DW_OP_plus`), or at an offset in the thread-local storage block (a
/// constant, then `DW_OP_form_tls_address` or GNU's
/// `DW_OP_GNU_push_tls_address`): (address, thread-local, from a memory
/// base).
fn static_address(u: &Unit<'_>, v: &Value<'_>) -> Option<(u64, bool, bool)> {
    if let Some(a) = u.location_address(v) {
        return Some((a, false, false));
    }
    let Value::Block(b) = *v else { return None };
    if let Some(a) = wasm_based_address(u, b) {
        // (wasm-ld's tombstone for discarded data, from the base too.)
        return (a != 0xFFFF_FFFF && a != u64::MAX).then_some((a, false, true));
    }
    let (&last, rest) = b.split_last()?;
    if last != DW_OP_FORM_TLS_ADDRESS && last != DW_OP_GNU_PUSH_TLS_ADDRESS {
        return None;
    }
    let mut r = turbonop_dwarf::Reader::new(rest, 1, u.sections().endian);
    let at = match *rest.first()? {
        DW_OP_CONST4U => r.uint(4)?,
        DW_OP_CONST8U => r.uint(8)?,
        DW_OP_CONSTU => r.uleb()?,
        DW_OP_ADDR => r.uint(usize::from(u.address_size))?,
        DW_OP_CONSTX | DW_OP_GNU_CONST_INDEX => u.indexed_address(r.uleb()?)?,
        _ => return None,
    };
    r.is_empty().then_some((at, true, false))
}

/// A position-independent WebAssembly module's variable's address, less
/// its memory base: `DW_OP_WASM_location` of a global (kind 1, its index
/// a ULEB128; or 3, a 4-byte index), then `DW_OP_addr` (or `DW_OP_addrx`),
/// then `DW_OP_plus`.
fn wasm_based_address(u: &Unit<'_>, b: &[u8]) -> Option<u64> {
    if *b.first()? != DW_OP_WASM_LOCATION {
        return None;
    }
    let mut r = turbonop_dwarf::Reader::new(b, 1, u.sections().endian);
    match r.uleb()? {
        1 => {
            r.uleb()?;
        }
        3 => {
            r.uint(4)?;
        }
        _ => return None,
    }
    let a = match r.u8()? {
        DW_OP_ADDR => r.uint(usize::from(u.address_size))?,
        DW_OP_ADDRX | DW_OP_GNU_ADDR_INDEX => u.indexed_address(r.uleb()?)?,
        _ => return None,
    };
    (r.u8()? == DW_OP_PLUS && r.is_empty()).then_some(a)
}

#[cfg(test)]
mod tests {
    use super::packages::package_rows;
    use super::*;

    /// A package index's header: version 2, `columns`, `units`, no slots.
    fn index(columns: u32, units: u32) -> Vec<u8> {
        [2, columns, units, 0]
            .iter()
            .flat_map(|v: &u32| v.to_le_bytes())
            .collect()
    }

    #[test]
    fn package_index_without_columns() {
        // No units: no rows.
        assert_eq!(
            package_rows(&index(0, 0), Endian::Little).map(|r| r.len()),
            Some(0)
        );
        // Units with no columns (no info): damaged, and answered at once,
        // not after counting through billions of them.
        let start = std::time::Instant::now();
        assert!(package_rows(&index(0, 0xFFFF_FF7F), Endian::Little).is_none());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        // Units with columns: bounded by the tables, which aren't there.
        assert!(package_rows(&index(1, 0xFFFF_FF7F), Endian::Little).is_none());
    }

    #[test]
    fn type_refs_round_trip() {
        assert_eq!(
            locate(to_ref(0, UnitSection::Info, 0x40)),
            Some((0, UnitSection::Info, 0x40))
        );
        assert_eq!(
            locate(to_ref(0, UnitSection::Types, 0x40)),
            Some((0, UnitSection::Types, 0x40))
        );
        // The file's own DIEs' references are their offsets.
        assert_eq!(to_ref(0, UnitSection::Info, 0x40), TypeRef(0x40));
        let max_file = u32::try_from(MAX_FILES).unwrap();
        for file in [1, 2, max_file] {
            for section in [UnitSection::Info, UnitSection::Types] {
                let max = MAX_OFFSET - 1;
                assert_eq!(
                    locate(to_ref(file, section, max)),
                    Some((file, section, max))
                );
                assert_eq!(locate(to_ref(file, section, 0)), Some((file, section, 0)));
            }
        }
        // Too large to name: nowhere.
        assert_eq!(to_ref(0, UnitSection::Info, MAX_OFFSET), TypeRef(0));
        assert_eq!(to_ref(max_file + 1, UnitSection::Info, 0), TypeRef(0));
        assert_ne!(to_ref(max_file, UnitSection::Types, MAX_OFFSET - 1), VOID);
        assert_eq!(locate(VOID), None);
        assert_eq!(locate(TypeRef(0)), None);
    }
}
