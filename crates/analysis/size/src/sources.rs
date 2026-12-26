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

use crate::crates::Crates;
pub use crate::pe::maps;
use crate::rangemap::{DualMap, Labels, RangeMap};
use turbonop_program_model::Model;
use turbonop_program_model::linkage::LinkageNames;
use turbonop_program_model::symbols::{BLOCK_OF, Symbol};
use turbonop_program_model::templates::without_return_type;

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
                | Source::SourceFiles
                | Source::Inlines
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
    // (A string literal, whatever it says.)
    let unprefixed = name.trim_start_matches(['L', 'u', 'U', '8']);
    if unprefixed.starts_with('"') {
        return Some("[global]".to_string());
    }
    // MSVC's names of Rust's types (`enum2$<T>`, `ref$<T>`, `tuple$<T, U>`,
    // `slice2$<T>`): what's inside is whose (its first type's).
    if let Some(inner) = msvc_wrapped(name) {
        return crate_of(qualified(inner).0.trim_end());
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
    // What the Itanium ABI's compilers make for something is its:
    // `vtable for a::C`, `guard variable for a::f()::x`. And a function's
    // variable, the function's: `x (in int a::f())`.
    let mut name = name.strip_prefix(BLOCK_OF).unwrap_or(name);
    while let Some((_, of)) = name.split_once(" for ").filter(|(made, _)| {
        matches!(
            *made,
            "vtable"
                | "VTT"
                | "typeinfo"
                | "typeinfo name"
                | "construction vtable"
                | "guard variable"
                | "reference temporary"
                | "TLS init function"
                | "TLS wrapper function"
        )
    }) {
        name = of;
    }
    for thunk in [
        "non-virtual thunk to ",
        "virtual thunk to ",
        "covariant return thunk to ",
    ] {
        name = name.strip_prefix(thunk).unwrap_or(name);
    }
    if let Some((_, function)) = name.split_once(" (in ")
        && let Some(function) = function.strip_suffix(')')
    {
        name = function;
    }
    // What Visual C++ makes for a variable, and what is in a function's
    // block, are the variable's and the function's:
    // `` `dynamic initializer for 'a::x'' ``, `` `a::f'::`2'::C::g ``.
    for made in [
        "`dynamic initializer for '",
        "`dynamic atexit destructor for '",
    ] {
        name = name.strip_prefix(made).unwrap_or(name);
    }
    if name.starts_with('`') && !name.starts_with("`string'") {
        name = name.trim_start_matches('`');
        if name.starts_with("anonymous namespace'::") {
            return Some("(anonymous namespace)".to_string());
        }
    }
    // (A template's has its return type first, and `f(std::string)` is
    // global.)
    // (Visual C++'s have none here, and spaces in what it quotes:
    // `` a::C::`RTTI Complete Object Locator' ``.)
    let name = match name.contains('`') {
        true => name,
        false => without_return_type(name),
    };
    if name.starts_with("(anonymous namespace)::") {
        return Some("(anonymous namespace)".to_string());
    }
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

/// What the base map calls the file's bytes that nothing else has.
pub const UNMAPPED: &str = "[Unmapped]";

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
    /// The debug information that was found for it, and why it doesn't do,
    /// if so.
    pub refused: Option<String>,
    /// What else is to be said of what they count, and as whose.
    pub notes: Vec<String>,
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
    /// The linker's names (for `rawsymbols`: without them, symbols are as
    /// they are shown).
    pub linkage: Option<&'a LinkageNames>,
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
        let mut m = DualMap::default();
        for (place, l) in crate::pe::library_pieces(model, &mut maps.labels) {
            let crate::builder::Place::Memory(start, end) = place else {
                continue;
            };
            match file {
                None => {
                    m.add_vm(start, end, l, &maps.base);
                }
                Some(offset) => {
                    if let Some(at) = offset(start) {
                        m.add_file(at, at.saturating_add(end - start), l, &maps.base);
                    }
                }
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

#[cfg(test)]
#[path = "sources_tests.rs"]
mod tests;
