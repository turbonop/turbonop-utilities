//! bloaty's *data sources* for an image: ways of labeling every byte of
//! the file and of the loaded image, combined into reports by
//! [`crate::rollup`].
//!
//! The base map labels each byte by where the file format puts it (the
//! headers, each section, the structures outside sections, and
//! `[Unmapped]` for the rest of the file) and relates memory addresses to
//! file offsets. Every other source labels what it knows (symbols,
//! compilands, ...) and leaves the rest to its *fallback*: the base map's
//! label, with section names written `[section .text]`, as bloaty does.

use std::borrow::Cow;

use turbonop_image::{AnyImage, ImageView};
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::directory;
use turbonop_pe_image::exception::RuntimeFunction;

use crate::crates::Crates;
use crate::rangemap::{DualMap, Entry, Label, Labels, RangeMap};
use turbonop_program_model::Model;
use turbonop_program_model::symbols::Symbol;

/// A data source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Source {
    /// The file's sections.
    Sections,
    /// Its segments (PE and WebAssembly have none, so these are the same).
    Segments,
    /// COFF groups (`.text$mn`, `.rdata$r`, ...), which only PE has.
    Groups,
    /// Symbols: functions, data, and the image's own structures, each
    /// function charged its unwind and exception data too. For ELF,
    /// names are demangled short, as bloaty's `symbols` (`shortsymbols`).
    Symbols,
    /// Symbols with names as mangled (bloaty's `rawsymbols`).
    RawSymbols,
    /// Symbols with names demangled in full (bloaty's `fullsymbols`).
    FullSymbols,
    /// Object files (a PDB's compilands, a linker map's inputs), or DWARF's
    /// compile units (bloaty's `compileunits`).
    CompileUnits,
    /// Archive members (bloaty's `armembers`): for an image, its
    /// compilands; for a library, its members.
    ArMembers,
    /// Libraries (bloaty's `armembers` names the archive members, which
    /// for an image are its compilands; this names the archives).
    Libraries,
    /// The input file's name.
    InputFiles,
    /// Source lines (bloaty's `inlines`): `file:line` for each span of code,
    /// from the line tables; PDB or DWARF.
    Inlines,
    /// Source files: each span of code labeled by the file its line table
    /// names (a header's inlined code, the header's); PDB or DWARF.
    SourceFiles,
    /// The architecture of each image (of a universal Mach-O file, one
    /// per slice).
    Archs,
    /// Rust crates, with their versions: each symbol by the crate it is of
    /// (C++'s by their top-level namespace); see [`crate::crates`].
    Crates,
    /// Where each symbol's crate came from: the standard library, a
    /// registry or repository, or the program's own sources.
    CrateOrigins,
}

impl Source {
    pub const ALL: &[Source] = &[
        Source::Sections,
        Source::Segments,
        Source::Groups,
        Source::Symbols,
        Source::RawSymbols,
        Source::FullSymbols,
        Source::CompileUnits,
        Source::ArMembers,
        Source::Libraries,
        Source::InputFiles,
        Source::Inlines,
        Source::SourceFiles,
        Source::Archs,
        Source::Crates,
        Source::CrateOrigins,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Source::Sections => "sections",
            Source::Segments => "segments",
            Source::Groups => "groups",
            Source::Symbols => "symbols",
            Source::RawSymbols => "rawsymbols",
            Source::FullSymbols => "fullsymbols",
            Source::CompileUnits => "compileunits",
            Source::ArMembers => "armembers",
            Source::Libraries => "libraries",
            Source::InputFiles => "inputfiles",
            Source::Archs => "archs",
            Source::Inlines => "inlines",
            Source::SourceFiles => "sourcefiles",
            Source::Crates => "crates",
            Source::CrateOrigins => "crateorigins",
        }
    }

    /// What its labels are, in any format (see [`crate::terms`] for what
    /// they are in each).
    pub fn description(self) -> &'static str {
        match self {
            Source::Sections => "the file's sections",
            Source::Segments => "the segments a loader maps",
            Source::Groups => "the parts of sections, as compilers named them (.text$mn)",
            Source::Symbols => "functions, data, and the file's own structures, by name",
            Source::RawSymbols => "symbols, their names as mangled",
            Source::FullSymbols => "symbols, their names demangled in full",
            Source::CompileUnits => "what was compiled at once: object files, or compile units",
            Source::ArMembers => "a static library's members",
            Source::Libraries => "the libraries object files are from (a Rust unit's: its crate)",
            Source::InputFiles => "the files the report is of",
            Source::Archs => "architectures",
            Source::Inlines => "source lines (file:line), code by its line tables",
            Source::SourceFiles => {
                "source files: code by the file its line tables name (a header's, the header)"
            }
            Source::Crates => "Rust crates, with their versions; C++ top-level namespaces",
            Source::CrateOrigins => {
                "Rust crates by origin: std, dependencies, or the program's own"
            }
        }
    }

    /// The source named `name` (bloaty's names are accepted too).
    pub fn parse(name: &str) -> Option<Source> {
        Some(match name {
            "sections" => Source::Sections,
            "segments" => Source::Segments,
            "groups" | "coffgroups" => Source::Groups,
            "symbols" | "shortsymbols" => Source::Symbols,
            "rawsymbols" => Source::RawSymbols,
            "fullsymbols" => Source::FullSymbols,
            "compileunits" | "compilands" => Source::CompileUnits,
            "armembers" => Source::ArMembers,
            "libraries" | "libs" => Source::Libraries,
            "inputfiles" => Source::InputFiles,
            "archs" => Source::Archs,
            "inlines" => Source::Inlines,
            "sourcefiles" | "sources" => Source::SourceFiles,
            "crates" | "namespaces" => Source::Crates,
            "crateorigins" => Source::CrateOrigins,
            _ => return None,
        })
    }

    /// Whether this is one of the symbol sources.
    pub fn is_symbols(self) -> bool {
        matches!(
            self,
            Source::Symbols | Source::RawSymbols | Source::FullSymbols
        )
    }

    /// Whether this is one of the crate sources.
    pub fn is_crates(self) -> bool {
        matches!(self, Source::Crates | Source::CrateOrigins)
    }

    /// Whether the source needs the debug information.
    pub fn needs_debug_info(self) -> bool {
        matches!(
            self,
            Source::Groups
                | Source::Symbols
                | Source::RawSymbols
                | Source::FullSymbols
                | Source::Crates
                | Source::CrateOrigins
                | Source::CompileUnits
                | Source::ArMembers
                | Source::Libraries
                | Source::Inlines
                | Source::SourceFiles
        )
    }
}

/// The crate a (demangled) symbol's name is in: a Rust path's first
/// component (`core::fmt::write`: `core`), of an impl's type
/// (`<alloc::vec::Vec<T> as core::ops::Drop>::drop`: `alloc`) or, its type
/// a generic, a primitive's, or the standard library's, of its trait
/// (`<&T as core::fmt::Debug>::fmt`: `core`; `<alloc::string::String as
/// app::Named>::name`: `app`, which alone may write it); a C++ name's top-level namespace (`std::vector<int>::size()`:
/// `std`), or `[global]` for one in none. `None` for what isn't a symbol's
/// name (a label in brackets: `[section .rodata]`).
pub fn crate_of(name: &str) -> Option<String> {
    // An object's unnamed data (`[.rdata of turbonop_powerpc]`): a Rust
    // object's is its crate's (another object's name has a dot).
    if let Some((_, object)) = name
        .strip_prefix('[')
        .and_then(|n| n.strip_suffix(']'))
        .and_then(|n| n.rsplit_once(" of "))
        && !object.is_empty()
        && !object.contains(['.', ' ', '[', ']'])
    {
        return Some(object.to_string());
    }
    if name.starts_with('[') || name.is_empty() {
        return None;
    }
    // MSVC's names of Rust's types (`enum2$<T>`, `ref$<T>`, `tuple$<T, U>`,
    // `slice2$<T>`): what's inside is whose (its first type's).
    if let Some(inner) = msvc_wrapped(name) {
        return crate_of(inner);
    }
    let first = |path: &str| -> Option<String> {
        let path = path
            .trim_start_matches(['&', '*', ' ', '(', '['])
            .trim_start_matches("mut ")
            .trim_start_matches("const ");
        let path = path.trim_start_matches(['&', '*', ' ']);
        let end = path.find("::")?;
        let head = &path[..end];
        // (A generic's parameters, a lifetime: not a path's crate.)
        (!head.is_empty() && !head.contains(['<', ' ', '\'', ','])).then(|| head.to_string())
    };
    if let Some(inner) = name.strip_prefix('<') {
        // `<Type as Trait>::f`, or `<Type>::f`: the type's crate, else the
        // trait's.
        let (ty, of) = qualified(inner);
        let of = of.and_then(first);
        return Some(match (first(ty), of) {
            (Some(t), Some(of)) if is_std(&t) && !is_std(&of) => of,
            (Some(c), _) | (None, Some(c)) => c,
            (None, None) => "[global]".to_string(),
        });
    }
    if name.starts_with("(anonymous namespace)::") || name.starts_with("`anonymous namespace'::") {
        return Some("(anonymous namespace)".to_string());
    }
    // (Before the parameters: `f(std::string)` is global.)
    let head = name.split('(').next().unwrap_or(name);
    Some(first(head).unwrap_or_else(|| "[global]".to_string()))
}

/// Whether a crate named so is the standard library's.
fn is_std(name: &str) -> bool {
    matches!(name, "core" | "alloc" | "std")
}

/// The parts of `Type as Trait>...`: its type and its trait, if it has one.
fn qualified(inner: &str) -> (&str, Option<&str>) {
    let mut depth = 0usize;
    let mut split = None;
    let mut close = inner.len();
    let mut before = ' ';
    for (i, c) in inner.char_indices() {
        match c {
            '<' => depth += 1,
            // (Not `->`'s.)
            '>' if before == '-' => {}
            '>' if depth == 0 => {
                close = i;
                break;
            }
            '>' => depth -= 1,
            ' ' if depth == 0 && inner[i..].starts_with(" as ") && split.is_none() => {
                split = Some(i);
            }
            _ => {}
        }
        before = c;
    }
    match split {
        Some(at) => (&inner[..at], inner.get(at + 4..close)),
        None => (&inner[..close], None),
    }
}

/// The trait of `<Type as Trait>::f`.
pub(crate) fn qualified_trait(name: &str) -> Option<&str> {
    qualified(name.strip_prefix('<')?).1
}

/// Labels of the base map for what isn't a section.
pub const HEADERS: &str = "[PE Headers]";
pub const SECTION_HEADERS: &str = "[PE Section Headers]";
pub const UNMAPPED: &str = "[Unmapped]";
pub const CERTIFICATES: &str = "[PE Certificate Table]";
pub const COFF_SYMBOLS: &str = "[COFF Symbol Table]";
pub const COFF_STRINGS: &str = "[COFF String Table]";
pub const DEBUG_DATA: &str = "[PE Debug Data]";

/// The maps of one image, for several sources.
#[derive(Clone, Debug, Default)]
pub struct Maps {
    pub labels: Labels,
    pub base: DualMap,
    /// One map per requested source, in order.
    pub sources: Vec<(Source, DualMap)>,
    /// The file's size, all of which the maps label.
    pub file_size: u64,
    /// Whether rolling up counts short fallback ranges as padding of the
    /// range before them, as bloaty does (ELF, Mach-O, WebAssembly; not PE
    /// and COFF, whose reports follow SizeBench, which counts padding apart).
    pub absorb_padding: bool,
    /// Where sections (and a WebAssembly module's functions and data
    /// segments) start: what padding never runs on into.
    pub starts: crate::rangemap::Starts,
    /// Whether symbols are labeled by what the image shows without a symbol
    /// table or debug information ([`turbonop_program_model::inferred`]).
    pub inferred: bool,
}

impl Maps {
    /// The labels of source `k` as reports count them, in memory (`vm`) or
    /// in the file: with padding absorbed, where it is.
    pub fn counted(&self, k: usize, vm: bool) -> Cow<'_, RangeMap> {
        let map = &self.sources[k].1;
        let (map, base, starts) = if vm {
            (&map.vm, &self.base.vm, &self.starts.vm)
        } else {
            (&map.file, &self.base.file, &self.starts.file)
        };
        if self.absorb_padding {
            let is_fallback = |l| self.labels.name(l).starts_with('[');
            Cow::Owned(map.with_padding_absorbed(base, starts, is_fallback))
        } else {
            Cow::Borrowed(map)
        }
    }

    /// The maps as if the file's `ranges` (file offsets: what a strip
    /// removes, see [`crate::strip`]) weren't there: every map forgets
    /// them, and the memory they are loaded at, if they are (Mach-O's
    /// `__LINKEDIT`). The rest keeps its offsets and labels.
    pub fn strip(&mut self, ranges: &[(u64, u64)]) {
        let len = self.file_size;
        for &(start, end) in ranges {
            let end = end.min(len);
            if start >= end {
                continue;
            }
            let gone = self.base.file.remove(start, end);
            // The memory loaded from the bytes removed: where the base map
            // has it from them (in a universal file, another slice may have
            // the same addresses).
            let mut loaded = Vec::new();
            for g in &gone {
                let Some(o) = g.other else { continue };
                let (vs, ve) = (o, o.wrapping_add(g.end - g.start));
                for b in self.base.vm.overlapping(vs, ve) {
                    let (s, e) = (vs.max(b.start), ve.min(b.end));
                    let Some(bo) = b.other.filter(|_| s < e) else {
                        continue;
                    };
                    let from = bo.wrapping_add(s - b.start);
                    let (fs, fe) = (from.max(start), from.wrapping_add(e - s).min(end));
                    if fs < fe {
                        loaded.push((s + (fs - from), s + (fe - from)));
                    }
                }
            }
            self.file_size -= gone.iter().map(|e| e.end - e.start).sum::<u64>();
            for map in
                std::iter::once(&mut self.base).chain(self.sources.iter_mut().map(|(_, m)| m))
            {
                map.file.remove(start, end);
                for &(s, e) in &loaded {
                    map.vm.remove(s, e);
                }
            }
        }
    }
}

/// What the sources other than the sections need.
#[derive(Clone, Copy, Debug)]
pub struct Inputs<'a> {
    /// The size model (groups, compilands, libraries).
    pub model: Option<&'a Model>,
    pub symbols: Option<&'a [Symbol]>,
    /// The input file's name.
    pub file_name: &'a str,
    /// The line tables (for `sourcefiles` and `inlines`).
    pub lines: Option<&'a turbonop_debuginfo::SourceLines>,
    /// The program's crates (for `crates` and `crateorigins`; without them,
    /// symbols are told by their names alone).
    pub crates: Option<&'a Crates>,
}

/// The base map of a PE image.
pub fn pe_base(pe: &ImageFile<'_>, labels: &mut Labels) -> DualMap {
    let data = pe.data();
    let len = data.len() as u64;
    let clamp = |start: u64, size: u64| -> (u64, u64) {
        let start = start.min(len);
        (start, size.min(len - start))
    };
    let mut base = DualMap::default();
    // The headers are loaded at the image's base, byte for byte.
    let headers = u64::from(pe.optional_header().size_of_headers());
    let table =
        pe.file_header_offset() + 20 + u64::from(pe.file_header().size_of_optional_header.get());
    let table_size = 40 * pe.sections().len() as u64;
    let section_headers = labels.intern(SECTION_HEADERS);
    let header_label = labels.intern(HEADERS);
    let (t, ts) = clamp(table, table_size);
    base.add_range(t, ts, t, ts, section_headers);
    let (h, hs) = clamp(0, headers.max(table + table_size));
    base.add_range(h, hs, h, hs, header_label);
    // Sections.
    for s in pe.sections() {
        let name = String::from_utf8_lossy(pe.section_name(s)).into_owned();
        let label = labels.intern(&name);
        let raw = u64::from(s.size_of_raw_data.get());
        let ptr = u64::from(s.pointer_to_raw_data.get());
        let (ptr, raw) = if ptr == 0 { (0, 0) } else { clamp(ptr, raw) };
        let vsize = match s.virtual_size.get() {
            0 => raw,
            v => u64::from(v),
        };
        base.add_range(u64::from(s.virtual_address.get()), vsize, ptr, raw, label);
    }
    // Structures the headers locate by file offset, outside the sections.
    let mut file_only = |start: u64, size: u64, name: &str| {
        let (s, n) = clamp(start, size);
        if n > 0 {
            let l = labels.intern(name);
            base.file.add(s, s + n, l);
        }
    };
    if let Some(d) = pe.data_directory(directory::SECURITY) {
        file_only(
            u64::from(d.virtual_address.get()),
            u64::from(d.size.get()),
            CERTIFICATES,
        );
    }
    let header = pe.file_header();
    let symbols = u64::from(header.pointer_to_symbol_table.get());
    if symbols != 0 {
        let size = 18 * u64::from(header.number_of_symbols.get());
        file_only(symbols, size, COFF_SYMBOLS);
        let strings = symbols + size;
        if let Some(b) = data.get(strings as usize..(strings as usize).saturating_add(4))
            && let Ok(b) = <[u8; 4]>::try_from(b)
        {
            file_only(
                strings,
                u64::from(u32::from_le_bytes(b)).max(4),
                COFF_STRINGS,
            );
        }
    }
    for d in pe.debug_directories().unwrap_or(&[]) {
        let ptr = u64::from(d.pointer_to_raw_data.get());
        if ptr != 0 {
            file_only(ptr, u64::from(d.size_of_data.get()), DEBUG_DATA);
        }
    }
    let unmapped = labels.intern(UNMAPPED);
    base.file.add(0, len, unmapped);
    base
}

/// Header structures, for the symbols source.
fn pe_header_symbols(pe: &ImageFile<'_>, labels: &mut Labels, out: &mut DualMap, base: &DualMap) {
    let data_len = pe.data().len() as u64;
    let nt = pe.file_header_offset().saturating_sub(4);
    let optional = pe.file_header_offset() + 20;
    let optional_size = u64::from(pe.file_header().size_of_optional_header.get());
    let directories = pe.data_directories().len() as u64 * 8;
    let mut add = |start: u64, end: u64, name: &str| {
        let end = end.min(data_len);
        if start < end {
            let l = labels.intern(name);
            out.add_file(start, end, l, base);
        }
    };
    add(0, 64, "[DOS Header]");
    add(64, nt, "[DOS Stub]");
    add(nt, optional, "[PE File Header]");
    let dirs_start = (optional + optional_size).saturating_sub(directories);
    add(optional, dirs_start, "[PE Optional Header]");
    add(
        dirs_start,
        optional + optional_size,
        "[PE Data Directories]",
    );
}

/// The fallback label for `label` of the base map: sections become
/// `[section <name>]`.
fn fallback(labels: &mut Labels, label: Label) -> Label {
    let name = labels.name(label);
    if name.starts_with('[') {
        label
    } else {
        let f = format!("[section {name}]");
        labels.intern(&f)
    }
}

/// Relabels `maps`' `libraries` source by `model`'s libraries (each of its
/// compilands' pieces by the library the compiland is in; a compiland in
/// none, `[no library]`, or in one that isn't known, so), the rest of the
/// image keeping its labels: an image's libraries as it and its debug
/// information name them (see `turbonop_program_model::libraries`), as a
/// Unix linker's map does ([`crate::unixmap`]). `file`: for a WebAssembly
/// module, whose maps are of its file alone, where in it an address is.
pub fn apply_libraries(maps: &mut Maps, model: &Model, file: Option<&dyn Fn(u64) -> Option<u64>>) {
    for (source, map) in &mut maps.sources {
        if *source != Source::Libraries {
            continue;
        }
        let libs: Vec<Label> = (0u32..)
            .take(model.compilands.len())
            .map(|c| maps.labels.intern(model.library_label(c)))
            .collect();
        let mut m = DualMap::default();
        for p in &model.pieces {
            if let Some(&l) = libs.get(p.compiland as usize) {
                match file {
                    None => m.add_vm(p.range.addr, p.range.end(), l, &maps.base),
                    Some(_) if p.range.zero_fill => 0,
                    Some(offset) => match offset(p.range.addr) {
                        Some(at) => m.add_file(at, at.saturating_add(p.range.len), l, &maps.base),
                        None => 0,
                    },
                };
            }
        }
        // (What is no compiland's: as the source labels it without them.)
        let rest = std::mem::take(map);
        m.fill_from(&rest, |l| l);
        m.vm.compress();
        m.file.compress();
        *map = m;
    }
}

fn fill(labels: &mut Labels, map: &mut DualMap, base: &DualMap) {
    let mut cache = turbonop_hash::Map::default();
    map.fill_from(base, |l| {
        *cache.entry(l).or_insert_with(|| fallback(labels, l))
    });
}

/// bloaty's `DisassembleFindReferences` for a PE image: data that no
/// symbol labels, which functions' code refers to (string literals, jump
/// tables, constants a PDB leaves unnamed), to the first function that
/// refers to it. x64 (RIP-relative operands) and ARM64 (ADRP pairs, ADR,
/// literal loads) code; x86's references are absolute addresses, which
/// the base relocations say better (as ELF's x86 is left).
fn pe_references(
    pe: &ImageFile<'_>,
    symbols: &[Symbol],
    model: Option<&Model>,
    map: &mut DualMap,
    base: &DualMap,
) {
    use turbonop_coff::Machine;
    use turbonop_listing::disasm::Arch;
    use turbonop_program_model::symbols::SymbolKind;
    let arch = match pe.machine() {
        Machine::AMD64 => Arch::X64,
        Machine::ARM64 => Arch::Arm64,
        _ => return,
    };
    let loaded: Vec<(u64, u64)> = pe
        .sections()
        .iter()
        .map(|s| {
            let at = u64::from(s.virtual_address.get());
            (at, at + u64::from(s.virtual_size.get()))
        })
        .collect();
    let functions: Vec<(u64, &[u8])> = symbols
        .iter()
        .filter(|s| {
            !s.folded
                && s.size.file > 0
                && matches!(
                    s.kind,
                    SymbolKind::Function | SymbolKind::PrimaryBlock | SymbolKind::SeparatedBlock
                )
        })
        .filter_map(|s| {
            let rva = u32::try_from(s.addr).ok()?;
            let size = u32::try_from(s.size.file).ok()?;
            Some((s.addr, pe.bytes_at_rva(turbonop_core::Rva(rva), size).ok()?))
        })
        .collect();
    // The functions in parts, a thread each; their references in order
    // (the first to an address is charged).
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(functions.len().max(1));
    let chunk = functions.len().div_ceil(threads).max(1);
    // The objects' contributions (sorted by start: the model's are).
    let pieces: Vec<&turbonop_program_model::Piece> = model
        .map(|m| m.pieces.iter().filter(|p| p.range.len > 0).collect())
        .unwrap_or_default();
    let compiland = |at: u64| {
        let i = pieces.partition_point(|p| p.range.addr <= at);
        let p = pieces.get(i.checked_sub(1)?)?;
        (at < p.range.end()).then_some(p.compiland)
    };
    let labeled = &map.vm;
    // (See `disasm::code_mode`.)
    let position_independent = pe.optional_header().image_base().get() > u64::from(u32::MAX);
    let refs: Vec<turbonop_listing::disasm::Reference> = std::thread::scope(|scope| {
        let handles: Vec<_> = functions
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    let mut out = Vec::new();
                    for &(at, code) in part {
                        // (Addresses are RVAs: the image starts at 0.)
                        turbonop_listing::disasm::references_in_image(
                            arch,
                            position_independent,
                            code,
                            at,
                            Some(0),
                            &mut out,
                        );
                    }
                    // What a symbol labels isn't charged (most references);
                    // nor another object's data, which is that object's,
                    // not a referrer's (an identical constant folded into
                    // it, say, or a table it exports).
                    out.retain(|r| {
                        labeled.get(r.to).is_none()
                            && compiland(r.to).is_none_or(|to| compiland(r.from) == Some(to))
                    });
                    out
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let bounds: Vec<(u64, u64)> = pieces
        .iter()
        .map(|p| (p.range.addr, p.range.end()))
        .collect();
    crate::charging::charge(map, base, &refs, &loaded, &bounds);
}

/// The base's ranges as [`fill`] labels them, but for the objects'
/// pieces, which are the objects': `[.rdata of turbonop_powerpc]` (a Rust
/// object's crate), `[.data of foo.obj]` (another's file name), not the
/// section's; in memory and in the file (each disjoint, in order), for
/// [`DualMap::fill_from_entries`] (what no symbol nor reference has).
/// `named`: another label for an object's piece at an address.
fn object_overlay(
    model: &Model,
    labels: &mut Labels,
    base: &DualMap,
    named: &(dyn Fn(&str, u64) -> Option<String> + Sync),
) -> (Vec<Entry>, Vec<Entry>) {
    let mut cache: turbonop_hash::Map<(u32, u32), Label> = turbonop_hash::Map::default();
    let mut pieces: Vec<Entry> = Vec::with_capacity(model.pieces.len());
    let mut done = 0u64;
    for p in &model.pieces {
        let (Some(section), Some(compiland)) = (
            model.sections.get(p.section as usize),
            model.compilands.get(p.compiland as usize),
        ) else {
            continue;
        };
        let (start, end) = (p.range.addr.max(done), p.range.end());
        if start >= end || compiland.name.is_empty() {
            continue;
        }
        done = end;
        let label = *cache.entry((p.section, p.compiland)).or_insert_with(|| {
            let object = object_name(&compiland.name);
            let name = named(object, p.range.addr)
                .unwrap_or_else(|| format!("[{} of {object}]", section.name));
            labels.intern(&name)
        });
        pieces.push(Entry {
            start,
            end,
            label,
            other: None,
        });
    }
    let mut fallbacks = turbonop_hash::Map::default();
    let mut fallback_of = |l: Label| *fallbacks.entry(l).or_insert_with(|| fallback(labels, l));
    // In memory: the pieces where the base has the image, translated to
    // the file where it is there; the rest, the base's fallbacks.
    let (vm, placed) = overlay(&base.vm, &pieces, true, &mut fallback_of);
    // In the file: the same pieces, where they are there.
    let mut in_file: Vec<Entry> = placed
        .iter()
        .filter_map(|e| {
            let o = e.other?;
            Some(Entry {
                start: o,
                end: o.wrapping_add(e.end - e.start),
                label: e.label,
                other: Some(e.start),
            })
        })
        .collect();
    in_file.sort_by_key(|e| e.start);
    let mut reach = 0;
    in_file.retain(|e| {
        let keep = e.start >= reach;
        reach = reach.max(e.end);
        keep
    });
    let (file, _) = overlay(&base.file, &in_file, false, &mut fallback_of);
    (vm, file)
}

/// `base`'s ranges, with `pieces` (disjoint, in order) where they lie in
/// them, and `fallback` of `base`'s labels elsewhere: disjoint, in order.
/// `translate`: a piece's place in the other domain is the base's there.
/// Also the parts of the pieces placed (with their places there).
fn overlay(
    base: &RangeMap,
    pieces: &[Entry],
    translate: bool,
    fallback: &mut impl FnMut(Label) -> Label,
) -> (Vec<Entry>, Vec<Entry>) {
    let mut out = Vec::with_capacity(pieces.len() * 2 + base.len());
    let mut placed = Vec::with_capacity(pieces.len());
    let mut i = 0usize;
    for b in base.iter() {
        let other_at = |at: u64| b.other.map(|o| o.wrapping_add(at - b.start));
        let mut cur = b.start;
        let mut label = None;
        let mut gap = |out: &mut Vec<Entry>, from: u64, to: u64| {
            if from < to {
                let l = *label.get_or_insert_with(|| fallback(b.label));
                out.push(Entry {
                    start: from,
                    end: to,
                    label: l,
                    other: other_at(from),
                });
            }
        };
        while i < pieces.len() && pieces[i].end <= cur {
            i += 1;
        }
        while let Some(p) = pieces.get(i).filter(|p| p.start < b.end) {
            let start = p.start.max(cur);
            let end = p.end.min(b.end);
            gap(&mut out, cur, start);
            let other = if translate {
                other_at(start)
            } else {
                p.other.map(|o| o.wrapping_add(start - p.start))
            };
            let e = Entry {
                start,
                end,
                label: p.label,
                other,
            };
            out.push(e);
            placed.push(e);
            cur = end;
            if p.end > b.end {
                break;
            }
            i += 1;
        }
        gap(&mut out, cur, b.end);
    }
    (out, placed)
}

/// What an MSVC name of a Rust type wraps (`enum2$<alloc::X>::f` and
/// `ref$<alloc::X>`: `alloc::X...`), if it is one: an identifier and `$<`.
fn msvc_wrapped(name: &str) -> Option<&str> {
    let at = name.find("$<")?;
    let head = &name[..at];
    (!head.is_empty() && head.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .then(|| &name[at + 2..])
}

/// A compiland's object, shortly: a Rust object's crate
/// (`turbonop_powerpc-0123.turbonop_powerpc.4567-cgu.0.rcgu.o`:
/// `turbonop_powerpc`), another's file name.
pub fn object_name(path: &str) -> &str {
    let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match file.strip_suffix(".rcgu.o") {
        Some(_) => file.split(['-', '.']).next().unwrap_or(file),
        None => file,
    }
}

/// Builds the maps of `image` for `sources`. Sources that need debug
/// information get only their fallback labels without it.
pub fn maps(image: &AnyImage<'_>, inputs: Inputs<'_>, sources: &[Source]) -> Maps {
    let mut labels = Labels::default();
    let Some(pe) = image.pe() else {
        return Maps::default();
    };
    let base = pe_base(pe, &mut labels);
    let mut out = Vec::new();
    let unread = Crates::default();
    let crates = inputs.crates.unwrap_or(&unread);
    for &source in sources {
        let mut map = DualMap::default();
        match source {
            Source::Sections | Source::Segments => map = base.clone(),
            Source::Inlines | Source::SourceFiles => {
                if let Some(lines) = inputs.lines {
                    // (Spans may overlap: the first to cover a byte has it.)
                    let mut end = 0u64;
                    let ids: Vec<_> = match source {
                        Source::SourceFiles => {
                            lines.files.iter().map(|f| labels.intern(f)).collect()
                        }
                        _ => Vec::new(),
                    };
                    for s in &lines.spans {
                        let start = s.addr.max(end);
                        let stop = s.addr.saturating_add(s.size);
                        if stop > start {
                            let l = match source {
                                Source::SourceFiles => ids.get(s.file as usize).copied(),
                                _ => (lines.files.get(s.file as usize))
                                    .map(|f| labels.intern(&format!("{f}:{}", s.line))),
                            };
                            if let Some(l) = l {
                                map.add_vm(start, stop, l, &base);
                            }
                            end = stop;
                        }
                    }
                }
                fill(&mut labels, &mut map, &base);
            }
            Source::Archs => {
                let l = labels.intern(image.arch().name());
                map.fill_from(&base, |_| l);
            }
            Source::InputFiles => {
                let l = labels.intern(inputs.file_name);
                map.fill_from(&base, |_| l);
            }
            Source::Groups => {
                if let Some(model) = inputs.model {
                    for g in &model.groups {
                        let l = labels.intern(&g.name);
                        map.add_vm(g.addr, g.addr.saturating_add(g.extent()), l, &base);
                    }
                }
                fill(&mut labels, &mut map, &base);
            }
            Source::Symbols
            | Source::RawSymbols
            | Source::FullSymbols
            | Source::Crates
            | Source::CrateOrigins => {
                pe_header_symbols(pe, &mut labels, &mut map, &base);
                let kept: Vec<_> = inputs
                    .symbols
                    .unwrap_or_default()
                    .iter()
                    .filter(|s| !s.folded && s.size.vm.max(s.size.file) > 0)
                    .collect();
                // A function's exception data (`[pdata] f`, `[unwind]
                // f`, its C++ EH tables) is charged to the function, as
                // ELF's unwind entries are; the sections source still
                // tells them apart.
                let names: Vec<&str> = kept
                    .iter()
                    .map(|s| {
                        s.kind
                            .prefix()
                            .and_then(|p| s.name.strip_prefix(p))
                            .and_then(|n| n.strip_prefix(' '))
                            .unwrap_or(&s.name)
                    })
                    .collect();
                // (A managed image's symbols are IL and metadata: its
                // crates are its namespaces, and it has no native code to
                // read for references.)
                let managed = pe
                    .data_directory(directory::COM_DESCRIPTOR)
                    .is_some_and(|d| d.virtual_address.get() != 0 && d.size.get() != 0);
                let namespace = |at: u64| {
                    let model = inputs.model.filter(|_| managed)?;
                    let i = model.pieces.partition_point(|p| p.range.addr <= at);
                    let p = model.pieces.get(i.checked_sub(1)?)?;
                    let p = (at < p.range.end()).then_some(p)?;
                    turbonop_program_model::clr::namespace_of(model, p.compiland)
                        .map(str::to_string)
                };
                let ls = if source.is_crates() {
                    // (Unwind data is its function's, wherever it is.)
                    let mut functions = turbonop_hash::Map::default();
                    for e in pe.runtime_functions() {
                        let function = u64::from(e.function.begin().0);
                        functions.entry(u64::from(e.rva.0)).or_insert(function);
                        if let RuntimeFunction::X64 { unwind, .. } = e.function {
                            functions.entry(u64::from(unwind.0)).or_insert(function);
                        }
                    }
                    let of = |(s, name): (&&Symbol, &&str)| {
                        let at = functions.get(&s.addr).copied().unwrap_or(s.addr);
                        namespace(s.addr)
                            .filter(|_| source == Source::Crates)
                            .or_else(|| crates.label(source, name, None, Some(at)))
                            .unwrap_or_else(|| (*name).to_string())
                    };
                    let whose: Vec<String> = kept.iter().zip(&names).map(of).collect();
                    let whose: Vec<&str> = whose.iter().map(String::as_str).collect();
                    labels.intern_many(&whose)
                } else {
                    labels.intern_many(&names)
                };
                // An object's piece: its crate's; or, unread, a Rust
                // object's by its name (another object's has a dot).
                let named = |object: &str, at: u64| {
                    if !source.is_crates() {
                        return None;
                    }
                    crates.unit_label(source, at).or_else(|| {
                        (source == Source::Crates
                            && !crates.is_rust()
                            && !object.is_empty()
                            && !object.contains(['.', ' ', '[', ']']))
                        .then(|| object.to_string())
                    })
                };
                // The objects' pieces, laid out while the code is read for
                // references (which they don't depend on).
                let objects = std::thread::scope(|scope| {
                    let objects = inputs
                        .model
                        .map(|m| scope.spawn(|| object_overlay(m, &mut labels, &base, &named)));
                    for (s, l) in kept.iter().zip(ls) {
                        let size = s.size.vm.max(s.size.file);
                        map.add_vm(s.addr, s.addr.saturating_add(size), l, &base);
                    }
                    if let Some(symbols) = inputs.symbols
                        && !managed
                    {
                        pe_references(pe, symbols, inputs.model, &mut map, &base);
                    }
                    objects.map(|h| h.join().unwrap_or_default())
                });
                match objects {
                    Some((vm, file)) => map.fill_from_entries(&vm, &file),
                    None => fill(&mut labels, &mut map, &base),
                }
            }
            Source::CompileUnits | Source::ArMembers | Source::Libraries => {
                if let Some(model) = inputs.model {
                    let names: Vec<Label> = if source == Source::Libraries {
                        (0u32..)
                            .take(model.compilands.len())
                            .map(|c| labels.intern(model.library_label(c)))
                            .collect()
                    } else {
                        model
                            .compilands
                            .iter()
                            .map(|c| {
                                labels.intern(if c.name.is_empty() {
                                    "[unknown compiland]"
                                } else {
                                    &c.name
                                })
                            })
                            .collect()
                    };
                    for p in &model.pieces {
                        let l = names[p.compiland as usize];
                        map.add_vm(p.range.addr, p.range.end(), l, &base);
                    }
                }
                fill(&mut labels, &mut map, &base);
            }
        }
        map.vm.compress();
        map.file.compress();
        out.push((source, map));
    }
    Maps {
        labels,
        base,
        sources: out,
        file_size: image.data().len() as u64,
        absorb_padding: false,
        starts: Default::default(),
        inferred: false,
    }
}

#[cfg(test)]
#[path = "sources_tests.rs"]
mod tests;
