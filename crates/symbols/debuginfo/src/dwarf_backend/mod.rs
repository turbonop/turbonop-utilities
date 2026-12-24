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

mod debugmap;
mod entries;
pub(crate) mod frames;
mod layouts;
mod sections;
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
use sections::{Contents, DebugSections, Kind};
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

/// Where to look for the `.dwp` package of the debug information at
/// `debug_path` (of the image at `image_path`), in order, as GDB and LLDB
/// look: the debug file's name with `.dwp` added (or in place of a
/// `.debug`), then the image's.
pub fn package_paths(image_path: &Path, debug_path: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let with = |p: &Path, ext: &str| {
        let mut s = p.as_os_str().to_owned();
        s.push(ext);
        PathBuf::from(s)
    };
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    push(with(debug_path, ".dwp"));
    if debug_path.extension().is_some_and(|e| e == "debug") {
        push(debug_path.with_extension("dwp"));
    }
    push(with(image_path, ".dwp"));
    out
}

/// Where to look for the split file `f`, which the debug information at
/// `debug_path` (of the image at `image_path`) names, in order: its path
/// (absolute, or relative to an absolute compilation directory), then by
/// the debug file's directory and the image's, relative to a relative
/// compilation directory and not.
///
/// Only a name ending in `.dwo` is followed, and never to a UNC or device
/// path (`\\server\share`, `//server`): the names are the file's to
/// choose, and the file may be hostile.
pub fn split_paths(image_path: &Path, debug_path: &Path, f: &SplitFile) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let remote = |s: &str| {
        let s = s.as_bytes();
        s.len() >= 2 && matches!(s[0], b'/' | b'\\') && matches!(s[1], b'/' | b'\\')
    };
    let dwo = f
        .name
        .len()
        .checked_sub(4)
        .and_then(|i| f.name.get(i..))
        .is_some_and(|e| e.eq_ignore_ascii_case(".dwo"));
    if !dwo || f.name.contains('\0') || f.comp_dir.contains('\0') || remote(&f.name) {
        return out;
    }
    let comp_dir = if remote(&f.comp_dir) {
        ""
    } else {
        f.comp_dir.as_str()
    };
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    let name = Path::new(&f.name);
    let absolute = |p: &Path| p.has_root() || p.is_absolute();
    if absolute(name) {
        push(name.to_path_buf());
    } else if absolute(Path::new(comp_dir)) {
        push(Path::new(comp_dir).join(name));
    }
    // (The recorded name may use either separator, whatever the host's.)
    let base = f.name.rsplit(['/', '\\']).next().unwrap_or_default();
    for dir in [debug_path.parent(), image_path.parent()] {
        let dir = dir.unwrap_or(Path::new(""));
        if !absolute(name) {
            if !comp_dir.is_empty() && !absolute(Path::new(comp_dir)) {
                push(dir.join(comp_dir).join(name));
            }
            push(dir.join(name));
        }
        if !base.is_empty() {
            push(dir.join(base));
        }
    }
    out
}

/// The units a `.dwp`'s `.debug_cu_index` or `.debug_tu_index` lists
/// (versions 2, GNU's, and 5), or `None` if it is damaged.
fn package_rows(d: &[u8], endian: Endian) -> Option<Vec<Row>> {
    use turbonop_dwarf::Reader;
    let version = if Reader::new(d, 0, endian).uint(2)? == 5 {
        5
    } else if Reader::new(d, 0, endian).uint(4)? == 2 {
        2
    } else {
        return None;
    };
    let mut r = Reader::new(d, 4, endian);
    let columns = usize::try_from(r.uint(4)?).ok()?;
    let units = usize::try_from(r.uint(4)?).ok()?;
    let slots = usize::try_from(r.uint(4)?).ok()?;
    // The signatures and their row numbers, which aren't needed: rows are
    // read in order.
    r.bytes(u64::try_from(slots.checked_mul(12)?).ok()?)?;
    if columns > 16 {
        return None;
    }
    // Every unit has a column (its info, at least): units with none are
    // a damaged index's (whose tables, empty, wouldn't bound them).
    if columns == 0 {
        return (units == 0).then(Vec::new);
    }
    let ids = (0..columns)
        .map(|_| r.uint(4))
        .collect::<Option<Vec<u64>>>()?;
    let table = units.checked_mul(columns)?.checked_mul(4)?;
    let offsets = r.bytes(u64::try_from(table).ok()?)?;
    let sizes = r.bytes(u64::try_from(table).ok()?)?;
    let mut rows = Vec::with_capacity(units.min(d.len()));
    for unit in 0..units {
        let mut row = Row::default();
        let mut has_unit = false;
        for (c, &id) in ids.iter().enumerate() {
            let at = (unit * columns + c) * 4;
            let off = Reader::new(offsets, at, endian).uint(4)?;
            let size = Reader::new(sizes, at, endian).uint(4)?;
            match (version, id) {
                (_, 1) | (2, 2) => {
                    row.types = id == 2;
                    row.start = off;
                    row.end = off + size;
                    has_unit = true;
                }
                (_, 3) => row.abbrev = off,
                (_, 5) => row.loc = off,
                (_, 6) => row.str_offsets = off,
                (5, 8) => row.rnglists = off,
                _ => {}
            }
        }
        if has_unit {
            rows.push(row);
        }
    }
    Some(rows)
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
        let sections = debug_sections(&image, false);
        if sections.get(Kind::Info).is_none() {
            return Err(Error::new(ErrorKind::BadMagic, 0, "DWARF (no .debug_info)"));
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

    /// The split files this file's skeleton units name, in order.
    pub fn split_files(&self) -> Vec<SplitFile> {
        let read = |m: &UnitMeta| {
            if m.file != 0 || m.section != UnitSection::Info {
                return None;
            }
            let (u, a) = self.unit(m)?;
            let d = u.entry(a, u.dies)?;
            let name = Self::string(&u, &d, DW_AT_DWO_NAME)
                .or_else(|| Self::string(&u, &d, DW_AT_GNU_DWO_NAME))?;
            Some(SplitFile {
                name,
                comp_dir: Self::string(&u, &d, DW_AT_COMP_DIR).unwrap_or_default(),
                dwo_id: u.dwo_id.or_else(|| Self::uint(&u, &d, DW_AT_GNU_DWO_ID))?,
            })
        };
        // (By the index, which what reads the units after needs too.)
        self.index().units.iter().filter_map(read).collect()
    }

    /// Adds a split file: a `.dwo`, or a `.dwp` package of them. Its
    /// split units whose skeletons this file has (and not yet given a
    /// split unit) are read as theirs; others are left out.
    ///
    /// # Errors
    ///
    /// If `data` isn't an object file with split DWARF, a package's index
    /// is damaged, or there are too many split files.
    pub fn add_split(&mut self, data: &'data [u8]) -> Result<()> {
        let image = AnyImage::parse(data)?;
        let sections = debug_sections(&image, true);
        if sections.get(Kind::Info).is_none() {
            return Err(Error::new(
                ErrorKind::BadMagic,
                0,
                "split DWARF (no .debug_info.dwo)",
            ));
        }
        let mut rows: Option<Vec<Row>> = None;
        for index in [Kind::CuIndex, Kind::TuIndex] {
            if let Some(d) = sections.get(index) {
                let r = package_rows(d, image.endian()).ok_or_else(|| {
                    Error::new(ErrorKind::Malformed, 0, "split DWARF package index")
                })?;
                rows.get_or_insert_with(Vec::new).extend(r);
            }
        }
        if let Some(rows) = &mut rows {
            rows.sort_unstable_by_key(|r| (r.types, r.start));
        }
        if self.splits.len() >= MAX_FILES {
            return Err(Error::new(
                ErrorKind::Unsupported,
                0,
                "too many split DWARF files",
            ));
        }
        let more = ranges_budget(0, &sections);
        let left = self.ranges_left.load(Ordering::Relaxed);
        self.ranges_left
            .store(left.saturating_add(more), Ordering::Relaxed);
        self.splits.push(Split {
            sections,
            rows,
            map: None,
            library: String::new(),
            object: String::new(),
        });
        self.index = OnceCell::new();
        self.parents = OnceCell::new();
        self.functions = OnceCell::new();
        Ok(())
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

    /// See [`crate::DebugInfo::prepare`].
    pub(crate) fn prepare(&self) {
        self.index();
        self.parents();
    }

    fn index(&self) -> &Index {
        turbonop_par::once(&self.index, || self.build_index())
    }

    fn build_index(&self) -> Index {
        let mut index = Index::default();
        let mut compilands = 0u32;
        let mut skeletons: HashMap<u64, Skeleton> = HashMap::default();
        for (file, split) in (0u32..).zip(std::iter::once(None).chain(self.splits.iter().map(Some)))
        {
            let s = self.sections_of(file, &[]);
            let rows = split.and_then(|p| p.rows.as_deref());
            // (A debug map's object file is whole units, not split ones.)
            let split = split.filter(|p| p.map.is_none());
            for section in [UnitSection::Info, UnitSection::Types] {
                let mut rest = Unit::iter(s, section, 0).take_while(|u| u.end <= MAX_OFFSET);
                loop {
                    let run: Vec<Unit<'_>> = rest.by_ref().take(UNITS_AT_ONCE).collect();
                    if run.is_empty() {
                        break;
                    }
                    let mut units = Vec::with_capacity(run.len());
                    for mut u in run {
                        u.source = file;
                        // A package's unit: where its contributions are.
                        let row = match rows {
                            None => Row::default(),
                            Some(rows) => {
                                let key = (section == UnitSection::Types, u.offset);
                                let i = rows.partition_point(|r| (r.types, r.start) <= key);
                                match i.checked_sub(1).map(|i| rows[i]) {
                                    Some(r) if r.types == key.0 && u.offset < r.end => r,
                                    _ => continue,
                                }
                            }
                        };
                        let Some(abbrev_offset) = u.abbrev_offset.checked_add(row.abbrev) else {
                            continue;
                        };
                        u.abbrev_offset = abbrev_offset;
                        units.push((u, row));
                    }
                    self.read_abbrevs(&s, file, &units, &mut index.abbrevs);
                    // Each unit's own DIE.
                    let abbrevs = &index.abbrevs;
                    let roots = balanced(
                        Threads::Own,
                        units.len(),
                        |_| ROOT_COST,
                        |i| {
                            let (mut u, _) = units[i];
                            let abbrevs = abbrevs.get(&(file, u.abbrev_offset))?;
                            let mut r = u.dies();
                            let a = r.next(abbrevs)?;
                            let mut attrs = Vec::new();
                            r.attrs(&u, a, &mut attrs)?;
                            u.set_bases(&attrs);
                            Some((u, a.tag, attrs))
                        },
                    );
                    for ((_, row), root) in units.iter().zip(roots) {
                        let Some((mut u, tag, attrs)) = root else {
                            continue;
                        };
                        let abbrev_offset = u.abbrev_offset;
                        let attr = |name: u16| {
                            attrs
                                .iter()
                                .find(|a| a.name == name)
                                .and_then(|a| u.uint(&a.value))
                        };
                        let rust = attr(DW_AT_LANGUAGE) == Some(u64::from(DW_LANG_RUST));
                        let dwo_id = u.dwo_id.or_else(|| attr(DW_AT_GNU_DWO_ID));
                        let ranges_base = attr(DW_AT_GNU_RANGES_BASE).unwrap_or(0);
                        if split.is_some() {
                            // Split units' bases are of their contributions
                            // (past DWARF 5's list headers).
                            u.split = true;
                            u.str_offsets_base = u.str_offsets_base.saturating_add(row.str_offsets);
                            if u.version >= 5 {
                                let header = if u.dwarf64 { 20 } else { 12 };
                                u.loclists_base = row.loc.saturating_add(header);
                                u.rnglists_base = row.rnglists.saturating_add(header);
                            } else {
                                u.loclists_base = row.loc;
                            }
                        }
                        let is_type = u.unit_type == DW_UT_TYPE || u.unit_type == DW_UT_SPLIT_TYPE;
                        if let Some((sig, at)) = u.type_signature() {
                            index
                                .signatures
                                .entry(sig)
                                .or_insert_with(|| to_ref(file, section, at));
                        }
                        let is_compile = !is_type
                            && matches!(
                                tag,
                                DW_TAG_COMPILE_UNIT | DW_TAG_PARTIAL_UNIT | DW_TAG_SKELETON_UNIT
                            );
                        let compiland = if split.is_none() {
                            is_compile.then(|| {
                                compilands += 1;
                                compilands - 1
                            })
                        } else if is_compile {
                            // A split unit: its skeleton's compiland, with its
                            // addresses (and no other split unit's).
                            let Some(k) = dwo_id.and_then(|id| skeletons.remove(&id)) else {
                                continue;
                            };
                            u.addr_base = k.addr_base;
                            u.low_pc = k.low_pc;
                            if u.version < 5 {
                                u.rnglists_base = k.ranges_base;
                            }
                            Some(k.compiland)
                        } else {
                            None
                        };
                        if let (None, Some(c), Some(id)) = (split, compiland, dwo_id) {
                            skeletons.entry(id).or_insert(Skeleton {
                                addr_base: u.addr_base,
                                low_pc: u.low_pc,
                                ranges_base,
                                compiland: c,
                            });
                        }
                        index.units.push(UnitMeta {
                            file,
                            section,
                            offset: u.offset,
                            end: u.end,
                            abbrev_offset,
                            split: u.split,
                            addr_base: u.addr_base,
                            str_offsets_base: u.str_offsets_base,
                            rnglists_base: u.rnglists_base,
                            loclists_base: u.loclists_base,
                            low_pc: u.low_pc,
                            compiland,
                            rust,
                        });
                    }
                }
            }
        }
        let split_of: HashMap<u32, usize> = (0..)
            .zip(&index.units)
            .filter(|(_, m)| m.split)
            .filter_map(|(i, m)| Some((m.compiland?, i)))
            .collect();
        for (i, m) in index.units.iter().enumerate() {
            if m.file == 0 || self.is_object(m.file) {
                index.order.push(i);
                if let Some(&j) = m.compiland.and_then(|c| split_of.get(&c)) {
                    index.order.push(j);
                }
            } else if m.compiland.is_none() {
                index.order.push(i);
            }
        }
        index
    }

    /// The abbreviation tables `units` (of `file`, whose sections are `s`)
    /// name, each read once, on every core, into `known`; a damaged one is
    /// left out.
    fn read_abbrevs(
        &self,
        s: &Sections<'_>,
        file: u32,
        units: &[(Unit<'_>, Row)],
        known: &mut HashMap<(u32, u64), Abbrevs>,
    ) {
        let mut wanted: Vec<u64> = units
            .iter()
            .map(|(u, _)| u.abbrev_offset)
            .filter(|&at| !known.contains_key(&(file, at)))
            .collect();
        wanted.sort_unstable();
        wanted.dedup();
        // (A table's length isn't known until it is read: as if each ended
        // where the next starts.)
        let end = s.abbrev.len() as u64;
        let cost = |i: usize| {
            let next = wanted.get(i + 1).copied().unwrap_or(end);
            next.min(end).saturating_sub(wanted[i])
        };
        let tables = balanced(Threads::Own, wanted.len(), cost, |i| {
            Abbrevs::parse(s.abbrev, wanted[i], s.endian)
        });
        for (&at, table) in wanted.iter().zip(tables) {
            if let Some(table) = table {
                known.insert((file, at), table);
            }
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

    /// The DIE a declaration's definition, or an inlined or out-of-line
    /// copy, is of (following `DW_AT_specification` and
    /// `DW_AT_abstract_origin`), and the first name along the way.
    fn origin(&self, r: TypeRef) -> (TypeRef, Option<String>) {
        let mut at = r;
        let mut name = None;
        for _ in 0..MAX_CHAIN {
            let Some((u, _, d)) = self.die(at) else { break };
            if name.is_none() {
                name = Self::string(&u, &d, DW_AT_NAME);
            }
            let next = d
                .attr(DW_AT_SPECIFICATION)
                .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))
                .and_then(|a| self.reference(&u, a));
            match next {
                Some(n) if n != at => at = n,
                _ => break,
            }
        }
        (at, name)
    }

    /// The enclosing scope of every DIE in a namespace, class, structure,
    /// union, or enumeration.
    fn parents(&self) -> &Parents {
        turbonop_par::once(&self.parents, || Parents::read(self))
    }

    /// The qualified name of the DIE `r` names (that of what it defines or
    /// is a copy of): its scopes' names and its own, joined by `::`.
    pub fn qualified_name(&self, r: TypeRef) -> String {
        let (decl, name) = self.origin(r);
        let parents = self.parents();
        self.qualified_in(decl, name, |at| {
            parents.get(self.unit_index_of(TypeRef(at))?, at)
        })
    }

    /// The qualified name of the DIE `decl` (named `name`, if it is), by
    /// the enclosing scopes `parent` gives.
    fn qualified_in(
        &self,
        decl: TypeRef,
        name: Option<String>,
        parent: impl Fn(u64) -> Option<u64>,
    ) -> String {
        let mut parts = vec![name.unwrap_or_else(|| self.anonymous(decl))];
        let mut at = decl.0;
        while let Some(p) = parent(at) {
            if parts.len() >= MAX_SCOPES || p == at {
                break;
            }
            let Some((u, _, d)) = self.die(TypeRef(p)) else {
                break;
            };
            parts.push(
                Self::string(&u, &d, DW_AT_NAME).unwrap_or_else(|| self.anonymous(TypeRef(p))),
            );
            at = p;
        }
        parts.reverse();
        let mut out = parts.join("::");
        if out.len() > MAX_NAME {
            let mut end = MAX_NAME;
            while !out.is_char_boundary(end) {
                end -= 1;
            }
            out.truncate(end);
            out.push_str("...");
        }
        out
    }

    /// What an unnamed DIE is called, as LLVM's tools call it.
    fn anonymous(&self, r: TypeRef) -> String {
        let tag = self.die(r).map_or(0, |(_, _, d)| d.tag);
        match tag {
            DW_TAG_NAMESPACE => "(anonymous namespace)",
            DW_TAG_CLASS_TYPE => "(anonymous class)",
            DW_TAG_STRUCTURE_TYPE => "(anonymous struct)",
            DW_TAG_UNION_TYPE => "(anonymous union)",
            DW_TAG_ENUMERATION_TYPE => "(anonymous enum)",
            _ => "(anonymous)",
        }
        .to_string()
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

    /// A DIE's code: its `DW_AT_low_pc` and `DW_AT_high_pc`, or its
    /// `DW_AT_ranges`, as (address, size), discarded code left out.
    fn ranges(&self, u: &Unit<'_>, d: &Die<'_>) -> Vec<(u64, u64)> {
        self.ranges_in_image(u, self.ranges_said(u, d))
    }

    /// `ranges`, as `u` says them, as the image has them.
    fn ranges_in_image(&self, u: &Unit<'_>, ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
        let mut out = self.image_ranges(u.source, ranges);
        out.retain(|&(at, size)| size > 0 && (!self.linked || u.is_valid_address(at)));
        out
    }

    /// A DIE's code, its addresses as `u` says them.
    fn ranges_said(&self, u: &Unit<'_>, d: &Die<'_>) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        if let Some(low) = d.attr(DW_AT_LOW_PC).and_then(|a| u.uint(&a.value))
            && let Some(high) = d.attr(DW_AT_HIGH_PC)
        {
            let size = match high.form {
                DW_FORM_ADDR
                | DW_FORM_ADDRX
                | DW_FORM_ADDRX1
                | DW_FORM_ADDRX2
                | DW_FORM_ADDRX3
                | DW_FORM_ADDRX4
                | DW_FORM_GNU_ADDR_INDEX => u.uint(&high.value).and_then(|h| h.checked_sub(low)),
                _ => u.uint(&high.value),
            };
            if let Some(size) = size {
                out.push((low, size));
            }
        }
        if let Some(a) = d.attr(DW_AT_RANGES) {
            // (No more of a list than there are ranges left to give: many
            // DIEs may name one long list.)
            let most = usize::try_from(self.ranges_left.load(Ordering::Relaxed))
                .unwrap_or(usize::MAX)
                .max(1);
            let list = match a.value {
                Value::ListIndex(i) => u.rnglist_offset(i).and_then(|o| u.rnglist_up_to(o, most)),
                _ => u.uint(&a.value).and_then(|o| {
                    if u.version >= 5 {
                        u.rnglist_up_to(o, most)
                    } else {
                        // (A split unit's are of its skeleton's
                        // `DW_AT_GNU_ranges_base`.)
                        let base = if u.split { u.rnglists_base } else { 0 };
                        u.range_list_up_to(o.checked_add(base)?, u.low_pc, most)
                    }
                }),
            };
            if let Some((list, _)) = list {
                let n = list.len() as u64;
                let left = self.take_ranges(n);
                let take = usize::try_from(n.min(left.max(1))).unwrap_or(usize::MAX);
                out.extend(list.into_iter().take(take));
            }
        }
        out
    }

    /// Takes `n` ranges of those left to give; how many were left before.
    /// (At once: units are read on several threads.)
    fn take_ranges(&self, n: u64) -> u64 {
        let mut left = self.ranges_left.load(Ordering::Relaxed);
        while let Err(now) = self.ranges_left.compare_exchange_weak(
            left,
            left.saturating_sub(n),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            left = now;
        }
        left
    }

    /// The code of a unit's functions (subprograms).
    fn function_ranges(&self, u: &Unit<'_>, abbrevs: &Abbrevs) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut attrs = Vec::new();
        let mut r = u.dies();
        while let Some(a) = r.next(abbrevs) {
            let offset = r.offset;
            if r.attrs(u, a, &mut attrs).is_none() {
                break;
            }
            if a.tag == DW_TAG_SUBPROGRAM {
                let die = Die {
                    offset,
                    tag: a.tag,
                    children: a.children,
                    attrs: std::mem::take(&mut attrs),
                    next: r.position(),
                };
                out.extend(self.ranges(u, &die));
                attrs = die.attrs;
            }
        }
        out
    }

    /// The compilands: compile, partial, and skeleton units, in order (see [`crate::DebugInfo::compilands`]).
    pub fn compilands(&self) -> Result<Vec<Compiland>> {
        let mut out = Vec::new();
        let name = |m: &UnitMeta, names: &[u16]| {
            let (u, a) = self.unit(m)?;
            let d = u.entry(a, u.dies)?;
            names.iter().find_map(|&n| Self::string(&u, &d, n))
        };
        for m in &self.index().units {
            let Some(c) = m.compiland else { continue };
            if m.split {
                // The split unit's name, over its skeleton's.
                if let (Some(n), Some(o)) = (
                    name(m, &[DW_AT_NAME]),
                    usize::try_from(c).ok().and_then(|c| out.get_mut(c)),
                ) {
                    let o: &mut Compiland = o;
                    o.name = n;
                }
            } else {
                // A skeleton without its split unit is named by its file.
                out.push(Compiland {
                    name: name(m, &[DW_AT_NAME, DW_AT_DWO_NAME, DW_AT_GNU_DWO_NAME])
                        .unwrap_or_default(),
                    library: m
                        .file
                        .checked_sub(1)
                        .and_then(|i| self.splits.get(usize::try_from(i).ok()?))
                        .map(|f| f.library.clone())
                        .unwrap_or_default(),
                });
            }
        }
        Ok(out)
    }

    /// Whether any unit is Rust's (see [`crate::DebugInfo::has_rust`]).
    pub fn has_rust(&self) -> bool {
        self.index().units.iter().any(|m| {
            m.compiland.is_some()
                && self.unit(m).is_some_and(|(u, a)| {
                    u.entry(a, u.dies)
                        .and_then(|d| Self::uint(&u, &d, DW_AT_LANGUAGE))
                        == Some(u64::from(DW_LANG_RUST))
                })
        })
    }

    /// How each compiland was compiled (see [`crate::DebugInfo::compile_options`]):
    /// its unit's `DW_AT_producer` (a split unit's, over its skeleton's),
    /// or its `DW_AT_APPLE_flags` (where Apple targets record the command
    /// line), or, where neither records arguments, the command line in the
    /// file's `.GCC.command.line` that names its source.
    pub fn compile_options(&self) -> Result<Vec<crate::CompileOptions>> {
        use crate::options;
        let mut out: Vec<(crate::CompileOptions, String)> = Vec::new();
        let attr = |m: &UnitMeta, n: u16| {
            let (u, a) = self.unit(m)?;
            let d = u.entry(a, u.dies)?;
            Self::string(&u, &d, n)
        };
        let language = |m: &UnitMeta| {
            let (u, a) = self.unit(m)?;
            let d = u.entry(a, u.dies)?;
            let l = Self::uint(&u, &d, DW_AT_LANGUAGE)?;
            Some(turbonop_dwarf::spelling::language(l).map_or_else(
                || format!("{l:#x}"),
                |s| s.trim_start_matches("DW_LANG_").into(),
            ))
        };
        for m in &self.index().units {
            let Some(c) = m.compiland else { continue };
            let producer = attr(m, DW_AT_PRODUCER);
            let name = attr(m, DW_AT_NAME).unwrap_or_default();
            let apple = attr(m, DW_AT_APPLE_FLAGS)
                .map(|f| options::parse_command_line(&f))
                .filter(|a| !a.is_empty());
            if m.split {
                if let Some(o) = usize::try_from(c).ok().and_then(|c| out.get_mut(c)) {
                    if let Some(p) = producer {
                        let parsed = options::parse_producer(&p);
                        if parsed.args.is_some() || o.0.compiler.is_empty() {
                            o.0.compiler = parsed.compiler;
                            o.0.args = parsed.args;
                        }
                    }
                    if let Some(l) = language(m) {
                        o.0.language = l;
                    }
                    if !name.is_empty() {
                        o.0.source.clone_from(&name);
                        o.1 = name;
                    }
                }
            } else {
                let mut o = producer
                    .map(|p| options::parse_producer(&p))
                    .unwrap_or_default();
                if o.args.is_none() {
                    o.args = apple;
                }
                o.language = language(m).unwrap_or_default();
                o.directory = attr(m, DW_AT_COMP_DIR).unwrap_or_default();
                o.source.clone_from(&name);
                if let Some(f) = m
                    .file
                    .checked_sub(1)
                    .and_then(|i| self.splits.get(usize::try_from(i).ok()?))
                {
                    o.object.clone_from(&f.object);
                }
                out.push((o, name));
            }
        }
        if out.iter().any(|o| o.0.args.is_none()) {
            let lines = self.recorded_command_lines();
            for (o, name) in &mut out {
                if o.args.is_none()
                    && let Some(l) = options::command_line_for(&lines, name)
                {
                    o.args = Some(l.to_vec());
                }
            }
        }
        Ok(out.into_iter().map(|o| o.0).collect())
    }

    /// The command lines in the file's `.GCC.command.line` (clang's
    /// `-frecord-command-line`), each split; none if it's not ELF or has
    /// none.
    fn recorded_command_lines(&self) -> Vec<Vec<String>> {
        let Ok(elf) = turbonop_elf::Elf::parse(self.data) else {
            return Vec::new();
        };
        let Some(s) = elf.section_by_name(b".GCC.command.line") else {
            return Vec::new();
        };
        elf.section_data(s)
            .split(|&b| b == 0)
            .filter(|l| !l.is_empty())
            .take(1 << 20)
            .map(|l| crate::options::parse_command_line(&String::from_utf8_lossy(l)))
            .collect()
    }

    /// The compilands' code (see [`crate::DebugInfo::contributions`]).
    pub fn contributions(&self) -> Result<Vec<Contribution>> {
        let mut out: Vec<Contribution> = Vec::new();
        // The compilands with code so far.
        let mut with_code = turbonop_hash::Set::default();
        for m in &self.index().units {
            let Some(compiland) = m.compiland else {
                continue;
            };
            // A split unit's code is its skeleton's, unless the skeleton
            // gave none.
            if m.split && with_code.contains(&compiland) {
                continue;
            }
            let Some((u, a)) = self.unit(m) else { continue };
            let Some(d) = u.entry(a, u.dies) else {
                continue;
            };
            for (addr, size) in self.ranges(&u, &d) {
                with_code.insert(compiland);
                out.push(Contribution {
                    addr,
                    size,
                    compiland,
                    characteristics: 0,
                });
            }
        }
        // Units without ranges: the address ranges table's.
        if out.is_empty() {
            let s = self.sections_of(0, &[Kind::Aranges]);
            let by_offset: HashMap<u64, u32> = self
                .index()
                .units
                .iter()
                .filter(|m| m.file == 0 && m.section == UnitSection::Info)
                .filter_map(|m| Some((m.offset, m.compiland?)))
                .collect();
            for e in turbonop_dwarf::aranges(s.aranges, s.endian) {
                if let Some(&compiland) = by_offset.get(&e.info_offset)
                    && e.length > 0
                {
                    out.push(Contribution {
                        addr: e.address,
                        size: e.length,
                        compiland,
                        characteristics: 0,
                    });
                }
            }
        }
        // Data: each unit's variables at fixed addresses (as a PDB's
        // section contributions have its data too), where no code is,
        // each address once (a variable many units define, an inline one,
        // is the first's).
        let mut code: Vec<(u64, u64)> = out
            .iter()
            .map(|c| (c.addr, c.addr.saturating_add(c.size)))
            .collect();
        code.sort_unstable();
        let in_code = |addr: u64| {
            let i = code.partition_point(|&(s, _)| s <= addr);
            i > 0 && addr < code[i - 1].1
        };
        let mut data: Vec<Contribution> = self
            .symbols()?
            .into_iter()
            .filter(|s| s.kind == crate::SymbolKind::Data && !s.thread_local)
            .filter_map(|s| {
                let size = s.size.filter(|&n| n > 0)?;
                (s.addr != 0 && !in_code(s.addr)).then_some(Contribution {
                    addr: s.addr,
                    size,
                    compiland: s.compiland?,
                    characteristics: 0,
                })
            })
            .collect();
        data.sort_unstable_by_key(|c| (c.addr, c.compiland));
        data.dedup_by_key(|c| c.addr);
        out.extend(data);
        out.sort_unstable_by_key(|c| (c.addr, c.size, c.compiland));
        Ok(out)
    }

    /// The line tables (see [`crate::DebugInfo::source_lines`]).
    pub fn source_lines(&self) -> Result<SourceLines> {
        let mut files: Vec<String> = Vec::new();
        let mut by_name: HashMap<String, u32> = HashMap::default();
        let mut spans = Vec::new();
        // Each unit's lines, their files numbered as the unit meets them,
        // on every core; then the files' numbers among all units'. (By the
        // units as the index has them, not as they are walked.)
        let read = self.each_unit(|m| {
            // (A split unit's lines are its skeleton's.)
            let compiland = m.compiland.filter(|_| !m.split)?;
            let lines = self.unit_lines(m)?;
            let mut names: Vec<String> = Vec::new();
            let mut local: HashMap<u64, u32> = HashMap::default();
            let spans: Vec<LineSpan> = lines
                .rows
                .iter()
                .map(|&(addr, size, index, line)| {
                    let file = *local.entry(index).or_insert_with(|| {
                        names.push(lines.path(index).unwrap_or_default());
                        u32::try_from(names.len() - 1).unwrap_or(u32::MAX)
                    });
                    LineSpan {
                        addr,
                        size,
                        file,
                        line,
                        compiland,
                    }
                })
                .collect();
            Some((names, spans))
        });
        for (names, mut unit) in read.into_iter().flatten() {
            let numbers: Vec<u32> = names
                .into_iter()
                .map(|name| {
                    *by_name.entry(name).or_insert_with_key(|name| {
                        files.push(name.clone());
                        u32::try_from(files.len() - 1).unwrap_or(u32::MAX)
                    })
                })
                .collect();
            for l in &mut unit {
                l.file = usize::try_from(l.file)
                    .ok()
                    .and_then(|i| numbers.get(i).copied())
                    .unwrap_or(u32::MAX);
            }
            spans.append(&mut unit);
        }
        spans.sort_unstable_by_key(|l| (l.addr, l.size));
        Ok(SourceLines { files, spans })
    }

    /// The line table of the unit `m` (a compile or skeleton unit), its
    /// addresses as the image has them, in the program's order.
    fn unit_lines(&self, m: &UnitMeta) -> Option<UnitLines<'_>> {
        let (u, a) = self.unit(m)?;
        let d = u.entry(a, u.dies)?;
        let offset = Self::uint(&u, &d, DW_AT_STMT_LIST)?;
        let s = self.sections_of(m.file, &[Kind::Line]);
        let map = self.object_map(m.file);
        let mut moved = Vec::new();
        // An object's rows run on over the padding between its
        // functions: they are kept to the unit's code (as dsymutil
        // keeps them).
        let mut code = match map {
            Some(_) => self.function_ranges(&u, a),
            None => Vec::new(),
        };
        code.sort_unstable();
        let program = self.line_program(&s, offset, u.address_size)?;
        let comp_dir = Self::string(&u, &d, DW_AT_COMP_DIR).unwrap_or_default();
        let mut rows = Vec::new();
        for w in program.rows.windows(2) {
            let (row, next) = (&w[0], &w[1]);
            // (An object file's code starts at 0: not discarded.)
            let discarded = row.discarded && map.is_none();
            if row.end_sequence || discarded || next.address <= row.address {
                continue;
            }
            let size = next.address - row.address;
            moved.clear();
            match map {
                Some(map) => {
                    map.range(row.address, size, &mut moved);
                    clip(&mut moved, &code);
                }
                None => moved.push((row.address, size)),
            }
            for &(addr, size) in &moved {
                if self.linked && !u.is_valid_address(addr) {
                    continue;
                }
                rows.push((
                    addr,
                    size,
                    row.file,
                    u32::try_from(row.line).unwrap_or(u32::MAX),
                ));
            }
        }
        // A WebAssembly function starts with its locals, which are no
        // instructions: its first row is after them. They are its first
        // line's too.
        if matches!(self.arch, Arch::Wasm32 | Arch::Wasm64) {
            let mut starts: Vec<(u64, usize)> =
                rows.iter().enumerate().map(|(i, r)| (r.0, i)).collect();
            starts.sort_unstable();
            for (at, size) in self.function_ranges(&u, a) {
                let i = starts.partition_point(|s| s.0 < at);
                if let Some(&(first, row)) = starts.get(i)
                    && first > at
                    && first - at < size
                {
                    rows[row].0 = at;
                    rows[row].1 += first - at;
                }
            }
        }
        Some(UnitLines {
            rows,
            program,
            comp_dir,
        })
    }

    /// The functions, blocks, and variables (see [`crate::DebugInfo::symbols`]).
    pub fn symbols(&self) -> Result<Vec<Symbol>> {
        let units = self.walk(Threads::Pool, |out: &mut Vec<Symbol>, w| {
            let d = w.die;
            let u = w.unit;
            let compiland = w.meta.compiland;
            let function = w
                .stack
                .iter()
                .rev()
                .find(|f| f.tag == DW_TAG_SUBPROGRAM)
                .copied();
            match d.tag {
                DW_TAG_SUBPROGRAM => {
                    if d.flag(DW_AT_DECLARATION) {
                        return Walk::Into;
                    }
                    let ranges = self.ranges(u, d);
                    let Some(&(addr, size)) = ranges.first() else {
                        return Walk::Into;
                    };
                    let (decl, name) = self.origin(w.at);
                    // (What the compiler made has no name in the source,
                    // only its symbol's: `_GLOBAL__sub_I_x.cpp`, a thunk's.)
                    let name = match name {
                        None => self.linkage_name(w.at),
                        Some(_) => None,
                    }
                    .unwrap_or_else(|| self.qualified_name(w.at));
                    out.push(Symbol {
                        kind: SymbolKind::Function,
                        addr,
                        size: Some(size),
                        name,
                        compiland,
                        global: self.external(decl),
                        thread_local: false,
                        parent: None,
                        function: None,
                        type_index: w.at.0,
                        flags: 0,
                    });
                    // Pieces of the function elsewhere.
                    if ranges.len() < 2 {
                        return Walk::Into;
                    }
                    let name = self.qualified_name(w.at);
                    for &(at, size) in &ranges[1..] {
                        out.push(Symbol {
                            kind: SymbolKind::SeparatedBlock,
                            addr: at,
                            size: Some(size),
                            name: name.clone(),
                            compiland,
                            global: false,
                            thread_local: false,
                            parent: Some(addr),
                            function: None,
                            type_index: w.at.0,
                            flags: 0,
                        });
                    }
                }
                DW_TAG_LEXICAL_BLOCK | DW_TAG_LABEL => {
                    let kind = if d.tag == DW_TAG_LABEL {
                        SymbolKind::Label
                    } else {
                        SymbolKind::Block
                    };
                    let mut ranges = self.ranges(u, d);
                    if d.tag == DW_TAG_LABEL
                        && let Some(low) = Self::uint(u, d, DW_AT_LOW_PC)
                    {
                        ranges = match self.image_addr(u.source, low) {
                            Some(low) => vec![(low, 0)],
                            None => Vec::new(),
                        };
                    }
                    for (addr, size) in ranges {
                        out.push(Symbol {
                            kind,
                            addr,
                            size: (size > 0).then_some(size),
                            name: Self::string(u, d, DW_AT_NAME).unwrap_or_default(),
                            compiland,
                            global: false,
                            thread_local: false,
                            parent: function.and_then(|f| f.low_pc),
                            function: None,
                            type_index: 0,
                            flags: 0,
                        });
                    }
                }
                DW_TAG_VARIABLE => {
                    let Some((addr, tls)) = self.variable_address(u, d) else {
                        return Walk::Into;
                    };
                    let (decl, _) = self.origin(w.at);
                    let mut ty = self.declared_type(w.at);
                    let mut size = self.type_size(ty);
                    let mut name = self.qualified_name(w.at);
                    // (Clang 21 and later describe a class's vtable as a
                    // variable of one pointer in it, at first named
                    // `_vtable$`: named here as its symbol is, its size
                    // not said.)
                    if let Some(class) = name
                        .strip_suffix("::__clang_vtable")
                        .or_else(|| name.strip_suffix("::_vtable$"))
                    {
                        name = format!("vtable for {class}");
                        size = None;
                        ty = TypeRef(0);
                    }
                    let enclosing = function.and_then(|f| self.enclosing(f.at));
                    out.push(Symbol {
                        kind: SymbolKind::Data,
                        addr,
                        size,
                        name,
                        compiland,
                        global: self.external(decl),
                        thread_local: tls,
                        parent: function.and_then(|f| f.low_pc),
                        function: enclosing.map(Box::new),
                        type_index: ty.0,
                        flags: 0,
                    });
                }
                _ => {}
            }
            Walk::Into
        });
        let mut out: Vec<Symbol> = units.into_iter().flatten().collect();
        turbonop_par::sort_by(&mut out, |a, b| {
            (a.addr, a.kind, &a.name).cmp(&(b.addr, b.kind, &b.name))
        });
        out.dedup_by(|a, b| a.addr == b.addr && a.kind == b.kind && a.name == b.name);
        Ok(out)
    }

    /// Where a variable is, if it is at one address (for thread-local
    /// data, its offset in its block), and whether it is thread-local.
    /// None for one the linker discarded.
    fn variable_address(&self, u: &Unit<'_>, d: &Die<'_>) -> Option<(u64, bool)> {
        let (raw, tls, based) = static_address(u, &d.attr(DW_AT_LOCATION)?.value)?;
        let addr = if tls {
            self.image_addr(u.source, raw)
        } else {
            self.image_data_addr(u.source, raw)
        }?;
        // (A discarded variable's address, as the linker left it: in
        // linear memory, before it is placed there. One from a module's
        // memory base is valid at 0.)
        let wasm = matches!(self.arch, Arch::Wasm32 | Arch::Wasm64);
        let discarded =
            self.linked && !tls && !based && !u.is_valid_address(if wasm { raw } else { addr });
        (!discarded).then_some((addr, tls))
    }

    /// The variables (see [`crate::DebugInfo::data_symbols`]).
    pub fn data_symbols(&self) -> Vec<DataSymbol> {
        let units = self.scan(
            Threads::Pool,
            is_located_variable,
            |out: &mut Vec<DataSymbol>, u, m, d| {
                let at = to_ref(m.file, m.section, d.offset);
                if let Some((addr, false)) = self.variable_address(u, d)
                && let Some(size) = self.type_size(self.declared_type(at))
                && size > 0
                // (A string literal has none.)
                && let name = self.linkage_name(at).unwrap_or_default()
                // (A class's vtable, described as one pointer in it.)
                && !name.starts_with("_ZTV")
                {
                    out.push(DataSymbol { addr, size, name });
                }
            },
        );
        let mut out: Vec<DataSymbol> = units.into_iter().flatten().collect();
        out.sort_by(|a, b| {
            (a.addr, std::cmp::Reverse(a.size), &a.name).cmp(&(
                b.addr,
                std::cmp::Reverse(b.size),
                &b.name,
            ))
        });
        out.dedup();
        out
    }

    /// The bytes of the file the debug information is in.
    pub fn file_data(&self) -> &'data [u8] {
        self.data
    }

    /// What the linker did to functions, as a linked file's subprograms
    /// show it (see [`crate::DiscardedFunctions`]); nothing in an object.
    pub fn discarded_functions(&self) -> Result<crate::DiscardedFunctions> {
        let mut out = crate::DiscardedFunctions::default();
        if !self.linked {
            return Ok(out);
        }
        // Kept: each function's qualified name, and (address, compiland,
        // name) of each; dropped: its qualified and its symbol's name.
        // What kept code calls: its call sites' origins.
        #[derive(Default)]
        struct Found {
            kept: Vec<(u64, Option<u32>, String)>,
            dropped: Vec<(String, Option<String>)>,
            called: turbonop_hash::Set<TypeRef>,
        }
        let units = self.walk(Threads::Pool, |found: &mut Found, w| {
            let d = w.die;
            if matches!(d.tag, DW_TAG_CALL_SITE | DW_TAG_GNU_CALL_SITE) {
                let in_kept = w
                    .stack
                    .iter()
                    .rev()
                    .find(|f| f.tag == DW_TAG_SUBPROGRAM)
                    .is_some_and(|f| f.low_pc.is_some());
                if in_kept
                    && let Some(r) = d
                        .attr(DW_AT_CALL_ORIGIN)
                        .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))
                        .and_then(|a| self.reference(w.unit, a))
                {
                    found.called.insert(r);
                }
                return Walk::Over;
            }
            if d.tag != DW_TAG_SUBPROGRAM
                || d.flag(DW_AT_DECLARATION)
                || d.attr(DW_AT_LOW_PC).is_none() && d.attr(DW_AT_RANGES).is_none()
            {
                return Walk::Into;
            }
            let name = self.qualified_name(w.at);
            match self.ranges(w.unit, d).first() {
                Some(&(at, _)) => found.kept.push((at, w.meta.compiland, name)),
                None => found.dropped.push((name, self.linkage_name(w.at))),
            }
            Walk::Into
        });
        let mut kept = Vec::new();
        let mut dropped = Vec::new();
        let mut called = turbonop_hash::Set::default();
        for mut unit in units {
            kept.append(&mut unit.kept);
            dropped.append(&mut unit.dropped);
            called.extend(unit.called);
        }
        let kept_names: turbonop_hash::Set<&str> = kept.iter().map(|k| k.2.as_str()).collect();
        dropped.retain(|(n, _)| !n.is_empty() && !kept_names.contains(n.as_str()));
        // A dropped function kept code calls wasn't collected (nothing
        // refers to what is): it was folded into another, whose code its
        // calls reach (mold, which keeps no symbol of it).
        let called: Vec<TypeRef> = called.into_iter().collect();
        let called: turbonop_hash::Set<String> =
            turbonop_par::map(&called, 1024, |&r| self.qualified_name(r))
                .into_iter()
                .collect();
        out.called = dropped
            .iter()
            .filter(|(n, _)| called.contains(n))
            .filter_map(|(_, l)| l.clone())
            .collect();
        out.called.sort_unstable();
        out.called.dedup();
        out.dropped = dropped.into_iter().filter_map(|(_, l)| l).collect();
        out.dropped.sort_unstable();
        out.dropped.dedup();
        kept.sort_unstable();
        // Functions of different names with code at one address: folded.
        // (A compiler's aliases have no definitions of their own; gold
        // points a folded function's at the kept one's code, in its
        // compiland too.)
        out.shared = kept
            .chunk_by(|a, b| a.0 == b.0)
            .any(|at| at.iter().any(|a| at.iter().any(|b| a.2 != b.2)));
        Ok(out)
    }

    /// The name of a function's symbol: its `DW_AT_linkage_name` (or
    /// `DW_AT_MIPS_linkage_name`), else its name (C's), through its
    /// specification or origin.
    fn linkage_name(&self, r: TypeRef) -> Option<String> {
        let mut at = r;
        let mut name = None;
        for _ in 0..MAX_CHAIN {
            let (u, _, d) = self.die(at)?;
            if let Some(l) = Self::string(&u, &d, DW_AT_LINKAGE_NAME)
                .or_else(|| Self::string(&u, &d, DW_AT_MIPS_LINKAGE_NAME))
            {
                return Some(l);
            }
            if name.is_none() {
                name = Self::string(&u, &d, DW_AT_NAME);
            }
            match d
                .attr(DW_AT_SPECIFICATION)
                .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))
                .and_then(|a| self.reference(&u, a))
            {
                Some(n) if n != at => at = n,
                _ => break,
            }
        }
        name
    }

    /// The definitions of the variables at `wanted`'s (address,
    /// compiland) pairs: where each is declared, and whether it is
    /// constant.
    pub fn variable_definitions(
        &self,
        wanted: &turbonop_hash::Set<(u64, u32)>,
    ) -> Result<HashMap<(u64, u32), crate::VariableDefinition>> {
        if wanted.is_empty() {
            return Ok(HashMap::default());
        }
        type Found = Vec<((u64, u32), crate::VariableDefinition)>;
        let units = self.scan(
            Threads::Pool,
            is_located_variable,
            |out: &mut Found, u, m, d| {
                if let Some(compiland) = m.compiland
                    && let Some(loc) = d.attr(DW_AT_LOCATION)
                    && let Some((addr, false, _)) = static_address(u, &loc.value)
                    && let Some(addr) = self.image_data_addr(u.source, addr)
                    && wanted.contains(&(addr, compiland))
                {
                    let at = to_ref(m.file, m.section, d.offset);
                    out.push((
                        (addr, compiland),
                        crate::VariableDefinition {
                            declared: self.type_definition(at),
                            constant: self.constant(self.declared_type(at)),
                        },
                    ));
                }
            },
        );
        // (Of several at one address, the last.)
        Ok(units.into_iter().flatten().collect())
    }

    /// Whether `ty` is `const` (through typedefs and qualifiers; an array
    /// by its elements).
    fn constant(&self, ty: TypeRef) -> bool {
        let mut at = ty;
        for _ in 0..MAX_CHAIN {
            let Some((u, _, d)) = self.die(at) else {
                return false;
            };
            match d.tag {
                DW_TAG_CONST_TYPE => return true,
                DW_TAG_TYPEDEF
                | DW_TAG_VOLATILE_TYPE
                | DW_TAG_ATOMIC_TYPE
                | DW_TAG_LLVM_PTRAUTH_TYPE
                | DW_TAG_ARRAY_TYPE => {
                    at = self.type_of(&u, &d);
                }
                _ => return false,
            }
        }
        false
    }

    /// Whether the declaration `decl` has external linkage.
    fn external(&self, decl: TypeRef) -> bool {
        self.die(decl)
            .is_some_and(|(_, _, d)| d.flag(DW_AT_EXTERNAL))
    }

    /// The type a DIE declares (its own, or its declaration's).
    fn declared_type(&self, r: TypeRef) -> TypeRef {
        let mut at = r;
        for _ in 0..MAX_CHAIN {
            let Some((u, _, d)) = self.die(at) else {
                return TypeRef(0);
            };
            if d.attr(DW_AT_TYPE).is_some() {
                return self.type_of(&u, &d);
            }
            match d
                .attr(DW_AT_SPECIFICATION)
                .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))
                .and_then(|a| self.reference(&u, a))
            {
                Some(n) if n != at => at = n,
                _ => return VOID,
            }
        }
        TypeRef(0)
    }

    /// The function the subprogram DIE `r` is, for a variable in it.
    fn enclosing(&self, r: TypeRef) -> Option<EnclosingFunction> {
        let (decl, _) = self.origin(r);
        let (u, a, d) = self.die(decl)?;
        let params = u
            .children(a, &d)
            .iter()
            .filter(|c| c.tag == DW_TAG_FORMAL_PARAMETER && !c.flag(DW_AT_ARTIFICIAL))
            .map(|c| {
                (
                    Self::string(&u, c, DW_AT_NAME).unwrap_or_default(),
                    self.type_of(&u, c),
                )
            })
            .collect();
        Some(EnclosingFunction {
            name: self.qualified_name(r),
            ty: decl,
            params,
        })
    }

    /// Every inline site (see [`crate::DebugInfo::inline_sites`]); or only
    /// those of `compiland`, or of the function at `only`.
    pub fn inline_sites_in(
        &self,
        compiland: Option<u32>,
        only: Option<u64>,
    ) -> Result<InlineSites> {
        // Each unit's sites, by their functions' DIEs (each reference to one
        // followed once); then the functions, numbered as they are met, and
        // each named once.
        #[derive(Default)]
        struct Found {
            sites: Vec<(TypeRef, InlineSite)>,
            origins: HashMap<TypeRef, TypeRef>,
        }
        let units = self.walk(Threads::Pool, |found: &mut Found, w| {
            let d = w.die;
            if w.stack.is_empty() && compiland.is_some_and(|c| w.meta.compiland != Some(c)) {
                return Walk::Over;
            }
            if d.tag != DW_TAG_INLINED_SUBROUTINE {
                // (Another function, not one nested in this.)
                let another = only.is_some_and(|only| {
                    d.tag == DW_TAG_SUBPROGRAM
                        && w.stack.iter().all(|f| f.tag != DW_TAG_SUBPROGRAM)
                        && (self.ranges(w.unit, d).first()).is_some_and(|r| r.0 != only)
                });
                return if another { Walk::Over } else { Walk::Into };
            }
            let ranges = self.ranges(w.unit, d);
            let function = w
                .stack
                .iter()
                .find(|f| f.tag == DW_TAG_SUBPROGRAM)
                .and_then(|f| f.low_pc);
            let (Some(function), Some(compiland)) = (function, w.meta.compiland) else {
                return Walk::Into;
            };
            if ranges.is_empty() {
                return Walk::Into;
            }
            let depth = w
                .stack
                .iter()
                .filter(|f| f.tag == DW_TAG_INLINED_SUBROUTINE)
                .count();
            let of = d
                .attr(DW_AT_SPECIFICATION)
                .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))
                .and_then(|a| self.reference(w.unit, a))
                .unwrap_or(w.at);
            let origin = *(found.origins)
                .entry(of)
                .or_insert_with(|| self.origin(of).0);
            found.sites.push((
                origin,
                InlineSite {
                    inlinee: 0,
                    function,
                    ranges,
                    compiland,
                    depth: u32::try_from(depth).unwrap_or(u32::MAX),
                },
            ));
            Walk::Into
        });
        let mut origins: Vec<TypeRef> = Vec::new();
        let mut by_origin: HashMap<u64, u32> = HashMap::default();
        let mut sites = Vec::with_capacity(units.iter().map(|u| u.sites.len()).sum());
        for (origin, mut site) in units.into_iter().flat_map(|u| u.sites) {
            site.inlinee = *by_origin.entry(origin.0).or_insert_with(|| {
                origins.push(origin);
                u32::try_from(origins.len() - 1).unwrap_or(u32::MAX)
            });
            sites.push(site);
        }
        let (inlinees, params) = turbonop_par::map(&origins, 256, |&origin| {
            (self.qualified_name(origin), self.parameter_count(origin))
        })
        .into_iter()
        .unzip();
        Ok(InlineSites {
            inlinees,
            params,
            sites,
        })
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

/// `spans` (address, size), cut to the parts within the sorted `code`
/// ranges.
fn clip(spans: &mut Vec<(u64, u64)>, code: &[(u64, u64)]) {
    let mut out = Vec::with_capacity(spans.len());
    for &(at, size) in spans.iter() {
        let end = at.saturating_add(size);
        let first = code.partition_point(|c| c.0.saturating_add(c.1) <= at);
        for &(c, n) in &code[first..] {
            if c >= end {
                break;
            }
            let lo = at.max(c);
            let hi = end.min(c.saturating_add(n));
            if hi > lo {
                out.push((lo, hi - lo));
            }
        }
    }
    *spans = out;
}

/// A DIE being walked, and those enclosing it.
/// A unit's line table: its rows, as (address, size, file index, line),
/// and its file table.
struct UnitLines<'a> {
    rows: Vec<(u64, u64, u64, u32)>,
    program: turbonop_dwarf::LineProgram<'a>,
    comp_dir: String,
}

impl UnitLines<'_> {
    /// The path of the file the program numbers `index`.
    fn path(&self, index: u64) -> Option<String> {
        self.program.path(index, self.comp_dir.as_bytes())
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
