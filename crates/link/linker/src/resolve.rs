//! Loading the inputs and resolving symbols: objects first (all of them,
//! parsed in parallel), then libraries searched as `link.exe` searches
//! them, then weak externals, alternate names, and the entry point.
//!
//! # How libraries are searched
//!
//! `link.exe` searches the libraries in order (the command line's, then
//! the default libraries in the order objects name them), each one for
//! every symbol undefined at that moment, until it defines no more; then
//! the next. When a pass over all of them has loaded anything, it starts
//! over from the first. So a symbol that becomes undefined while the third
//! library is searched comes from the third library if it defines it,
//! even if the first does too (lld-link takes it from the first, always).
//! turbonop-link does as `link.exe` does. Members are parsed ahead on other
//! threads, and each is added as the walk reaches the name it defines.
//!
//! The names are in the order the link met them: the command line's
//! `/INCLUDE`s and `/ENTRY`, then the objects' (a directive's `/INCLUDE`s
//! after its object's symbols), then an inferred entry point. The exports
//! join them only once nothing more is found, then weak externals' defaults
//! and alternate names, then the load configuration.
//!
//! # `/GL` objects
//!
//! An LTCG (`/GL`) object, on the command line or a library's member, is
//! handed to the link's [`Ltcg`] as it loads; what comes back, a stand-in
//! COFF object with its definitions, references and directives, is
//! resolved like any other. Once the search is over, the [`Ltcg`] generates
//! code for the program from the link as resolved. The stand-ins leave the
//! link, the generated object joins it, first (where link.exe lays it
//! out), and the libraries are searched again for what the code refers to,
//! as link.exe does. Nothing loaded before is unloaded, as with link.exe.

/// The pending names' members in a library, as a walk starts: (position,
/// member) for those it has, by position, among the first `upto`.
struct Members {
    hits: Vec<(u32, u64)>,
    upto: usize,
}
mod hints;
mod wanted;

use std::path::{Path, PathBuf};

use turbonop_archive::Archive;
use turbonop_coff_object::import_object::{ImportObject, ImportType};
use turbonop_hash::{Map, Set};

use crate::config::{Config, Entry, NoDefaultLib, OptionProblem};
use crate::diagnostic::{Code, Diagnostic, member_name, shown_name};
use crate::object::{Choice, ComdatCopy, Object, Selection, SymbolKind};
use crate::paths::{InputKind, identify};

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
        /// For each symbol record, the global it is (`NONE` for local
        /// symbols and auxiliary records).
        globals: Vec<u32>,
        /// For each section, whether it stays (a COMDAT that lost to
        /// another copy doesn't).
        kept: Vec<bool>,
    },
    /// An import object: one function or variable of a DLL.
    Import {
        /// The import.
        import: ImportObject<'static>,
        /// The `__imp_` global (the import address table's entry).
        address: u32,
        /// The thunk's global (functions only): the name itself.
        thunk: Option<u32>,
        /// Whether it is delay-loaded (`/DELAYLOAD`).
        delay: bool,
    },
}

/// The DLLs of the Windows subsystems and their C runtimes, which a native
/// image (a driver, or what runs before Windows does) can't import from:
/// link.exe's list.
const WIN32_DLLS: [&str; 15] = [
    "ADVAPI32.DLL",
    "GDI32.DLL",
    "KERNEL32.DLL",
    "MSVCR100.DLL",
    "MSVCR110.DLL",
    "MSVCR120.DLL",
    "MSVCR70.DLL",
    "MSVCR71.DLL",
    "MSVCR80.DLL",
    "MSVCR90.DLL",
    "MSVCRT.DLL",
    "NETAPI32.DLL",
    "USER32.DLL",
    "WS2_32.DLL",
    "WSOCK32.DLL",
];

/// LNK4237 for each of [`WIN32_DLLS`] that `files` import from, in that
/// order, about the first import of it: what link.exe says of a native
/// image without `/DRIVER`.
fn win32_imports(files: &[File]) -> Vec<Diagnostic> {
    let mut first: [Option<&File>; WIN32_DLLS.len()] = [None; WIN32_DLLS.len()];
    for file in files {
        if let FileKind::Import { import, .. } = &file.kind
            && let Some(k) = WIN32_DLLS
                .iter()
                .position(|dll| import.dll.eq_ignore_ascii_case(dll.as_bytes()))
        {
            first[k].get_or_insert(file);
        }
    }
    WIN32_DLLS
        .iter()
        .zip(first)
        .filter_map(|(dll, file)| {
            let message = format!(
                "a native image can't import from {dll}, which needs a Windows subsystem: give /SUBSYSTEM:CONSOLE or /SUBSYSTEM:WINDOWS"
            );
            Some(Diagnostic::warning(Code::NATIVE_IMPORTS_WIN32, message).about(&file?.name))
        })
        .collect()
}

/// No global.
pub const NONE: u32 = u32::MAX;

/// What refers to a global ([`Global::referenced_by`]) when no file does: the
/// command line (an `/INCLUDE`, an export, the entry point).
pub const COMMAND_LINE: u32 = u32::MAX - 1;

/// What defines a global.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Def {
    /// Nothing yet.
    Undefined,
    /// A section of an object (`section` 0-based), at `value`.
    Section {
        /// The file.
        file: u32,
        /// 0-based.
        section: u32,
        /// The offset in the section.
        value: u32,
    },
    /// Common data of this size (the largest given), first defined by
    /// `file`.
    Common {
        /// The file.
        file: u32,
        /// Its size.
        size: u32,
    },
    /// An absolute value.
    Absolute(u64),
    /// An absolute value the linker gives (`__guard_flags`), which any
    /// object's definition replaces.
    Synthetic(Synthetic),
    /// An import's address table entry (`__imp_x`).
    ImportAddress(u32),
    /// An import's thunk (`x`: `jmp [__imp_x]`).
    ImportThunk(u32),
    /// Another global's definition (a weak external's default, an
    /// `/ALTERNATENAME`).
    Alias(u32),
    /// `__imp_x` for an `x` the image defines itself (link.exe's locally
    /// imported symbol, LNK4217): a pointer to global `x` the linker
    /// adds to `.rdata`.
    LocalImport(u32),
    /// Defined by a `/GL` object, but left out of the code generated for
    /// it (the back end was told it was dead, or found it so): not looked
    /// for in libraries and not unresolved, as link.exe has it; a section
    /// in the image that refers to it is an error when the image is
    /// written.
    Dropped,
}

/// What the linker defines itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Synthetic {
    /// `__ImageBase`: the image's base address (RVA 0).
    ImageBase,
    /// A value the link fills in (the `/GUARD` tables and counts, zero
    /// when they are absent).
    Zero,
    /// `__guard_flags` without `/GUARD:CF`, where an object was compiled for
    /// it: "instrumented" (0x100).
    Instrumented,
    /// `__volatile_metadata`: the volatile metadata link.exe adds (x64).
    VolatileMetadata,
    /// One of `/GUARD:CF`'s tables, counts, or its flags.
    Guard(GuardSymbol),
    /// x86's `___safe_se_handler_table`: the SafeSEH handlers' table
    /// (`.rdata$sxdata`), 0 without one.
    SafeSehTable,
    /// x86's `___safe_se_handler_count`: how many handlers it has.
    SafeSehCount,
}

/// A global symbol.
#[derive(Clone, Debug)]
pub struct Global {
    /// Its name.
    pub name: &'static [u8],
    /// What defines it.
    pub def: Def,
    /// A weak external's default: the file and its symbol index, and the
    /// search characteristics (the first weak external of the name).
    pub weak: Option<(u32, u32, u32)>,
    /// The first file that refers to it (for messages), [`COMMAND_LINE`] if
    /// only that does, or [`NONE`].
    pub referenced_by: u32,
    /// Whether nothing is wrong if it stays undefined (`_load_config_used`:
    /// taken from a library if one has it).
    pub optional: bool,
    /// Its alias is an `/ALTERNATENAME`'s: a library's definition still
    /// replaces it, as link.exe takes one (the alternate name is for a
    /// name nothing defines).
    pub alternate: bool,
    /// Only an `/ALTERNATENAME` asks for it (as its target): not needed
    /// once nothing is an alias of it.
    pub alias_only: bool,
    /// A section defines it that is a COMDAT by another symbol (its leader),
    /// or by its parent: no other copy may define it.
    pub follows_leader: bool,
}

/// A default library that can't be opened, or isn't a library: an error
/// only once the search comes to it with a name still undefined.
struct Unopened {
    /// Its name's stem ([`lib_stem`]).
    stem: String,
    /// Its place among the default libraries ([`Library::order`]).
    order: u32,
    error: Diagnostic,
}

/// What the search comes to: a library, or where one would be (each by its
/// index).
#[derive(Clone, Copy)]
enum Searched {
    Library(usize),
    Unopened(usize),
}

/// A library being searched.
struct Library {
    /// A default library (`/DEFAULTLIB`), searched after the command
    /// line's: its name's stem ([`lib_stem`]).
    default: Option<String>,
    /// A default library's name as given, for a repro case: noted once the
    /// search comes to it, as link.exe opens it only then.
    unread: Option<String>,
    /// Its place in the search, among its kind (the command line's or the
    /// default libraries): when it was added, or when the command line
    /// named it (a default library the command line names later is the
    /// command line's, where it names it, as link.exe searches it).
    order: u32,
    path: PathBuf,
    archive: Archive<'static>,
    /// Each symbol's member (its header's offset), the first member that
    /// defines it.
    index: LibraryIndex,
    loaded: Set<u64>,
    /// The names whose lookups loaded its members (their globals), with
    /// the members (their headers' offsets), in order: what a patch needs to know whether a name now another
    /// member's first would have taken another member.
    found_by: Vec<(u32, u64)>,
    /// Members parsed ahead and not loaded (yet): kept from walk to walk,
    /// so that none is parsed twice.
    parsed: Map<u64, Parsed>,
    /// Each member's place among those of its name (see
    /// [`File::member_ordinal`]), by offset: worked out once a member is
    /// loaded.
    ordinals: Option<Map<u64, u32>>,
    /// Whether its members are of another machine than the target's
    /// (its first member's, found when it is first searched): then it is
    /// not searched (LNK4272), as link.exe skips it.
    foreign: Option<bool>,
    /// The globals below this were looked up in its index by its last
    /// walk (every one pending then: a name not pending then isn't again,
    /// but as [`Linker::forget_lookups`] says): of them, only `found`'s
    /// are in it.
    looked_upto: u32,
    /// The names its last walk found in it whose members weren't loaded,
    /// with those members, by global.
    found: Vec<(u32, u64)>,
}

/// The machine of an archive member: an object's, or an import object's
/// (or a big object's); `None` if it is neither or says none.
fn member_machine(data: &[u8]) -> Option<turbonop_coff::Machine> {
    let u16_at = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let m = if u16_at(0)? == 0 && u16_at(2)? == 0xFFFF {
        u16_at(6)?
    } else {
        u16_at(0)?
    };
    Some(turbonop_coff::Machine(m)).filter(|&m| m != turbonop_coff::Machine::UNKNOWN)
}

/// A library's index (see [`Library`]): built on the pool from when the
/// library is added (while other files are read and added), until a walk
/// of it first needs it. (Not on a thread of its own: chrome.dll's 2,540
/// libraries made as many threads, each of whose heaps, left behind with
/// its index in it, kept memory no other thread reused.) A build not begun
/// when its library is given up (one never searched, or a link that
/// failed) is called off, one begun waited for: no thread reads an input
/// once the link is over (see `inputs::quiesce`).
struct LibraryIndex {
    building: Option<turbonop_par::Task<turbonop_hash::Names<'static, u64>>>,
    built: std::sync::Arc<turbonop_hash::Names<'static, u64>>,
}

impl LibraryIndex {
    /// Starts building `archive`'s index.
    fn start(archive: Archive<'static>) -> LibraryIndex {
        let building = turbonop_par::spawn(move || {
            let symbols = archive.symbols();
            // (The names hashed on every core; each found in the order
            // the index has them, the first member that defines a name
            // its.)
            let hashes = turbonop_par::map(&symbols, 4096, |s| turbonop_hash::name_hash(s.name));
            let mut index = turbonop_hash::Names::default();
            for (s, &hash) in symbols.iter().zip(&hashes) {
                index.get_or_insert_with(hash, s.name, || s.member);
            }
            index
        });
        LibraryIndex {
            building: Some(building),
            built: std::sync::Arc::default(),
        }
    }

    /// The index, once built (waited for, or built now).
    fn get(&mut self) -> &std::sync::Arc<turbonop_hash::Names<'static, u64>> {
        if let Some(task) = self.building.take() {
            self.built = std::sync::Arc::new(task.join());
        }
        &self.built
    }
}

/// The link after symbol resolution.
pub struct Resolved {
    /// The loaded files, in order (their place is their index).
    pub files: Vec<File>,
    /// The globals.
    pub globals: Vec<Global>,
    /// The globals that were commons when first defined, in that order
    /// (some may be defined otherwise since, or be here twice).
    pub commons: Vec<u32>,
    /// Each name's global.
    pub names: crate::global_names::GlobalNames,
    /// The entry point's global, if there is one.
    pub entry: Option<u32>,
    /// The configuration, with what the objects' directives added.
    pub config: crate::config::Settled,
    /// `/VERBOSE`'s lines.
    pub log: Vec<String>,
    /// The `.res` files, in order: their names and contents.
    pub resources: Vec<(String, &'static [u8])>,
    /// Its phases' times.
    pub times: Vec<(&'static str, std::time::Duration)>,
    /// The libraries (their indices, as files name them) in the order they
    /// are searched: the command line's, then the default libraries.
    pub library_order: Vec<u32>,
    /// Where link.exe's line about the import library ("   Creating
    /// library ...") goes among the link's messages: where its exports
    /// pass ended (before the unresolved symbols' lines and the layout's
    /// warnings).
    pub creating_library_at: usize,
    /// Whether the link had `/GL` objects (their code generated).
    pub ltcg: bool,
    /// The `/GL` objects there were, where each was in the link.
    pub ltcg_objects: Vec<GlObject>,
    /// Where the generated object joined the link: the first of `files`
    /// loaded after code generation (the files before it, the generated
    /// object aside, were loaded before).
    pub ltcg_join: u32,
    /// Where link.exe loads the export object: before this one of `files`,
    /// the first loaded after the exports were looked up.
    pub export_object_at: u32,
    /// For each of the generated object's symbol records, the `/GL` object
    /// its definition came from: its place in [`Self::ltcg_objects`].
    pub ltcg_origins: Vec<Option<u32>>,
    /// The generated object's sections whose address is taken
    /// ([`GeneratedCode::address_taken`]).
    pub ltcg_address_taken: Vec<bool>,
    /// Each library's path, by its index (see [`File::library`]).
    pub library_paths: Vec<PathBuf>,
    /// Each library's names whose lookups loaded its members (their
    /// globals), with the members (their headers' offsets), by its index.
    pub library_found_by: Vec<Vec<(u32, u64)>>,
    /// Precompiled headers' records' hashes, made while symbols were
    /// resolved (see [`crate::warm`]): some, or all, or none.
    pub header_hashes: crate::warm::HeaderHashes,
}

/// The global that defines `g`: `g`, or where its aliases lead. An alias only
/// if it is one of a cycle, which nothing defines; there are none once the
/// symbols are resolved ([`Linker::end_alias_cycles`]).
pub(crate) fn definition(globals: &[Global], g: u32) -> u32 {
    // (`behind` goes one alias for every two: they meet only in a cycle.)
    let (mut at, mut behind) = (g, g);
    loop {
        for _ in 0..2 {
            match globals[at as usize].def {
                Def::Alias(to) => at = to,
                _ => return at,
            }
        }
        if let Def::Alias(to) = globals[behind as usize].def {
            behind = to;
        }
        if at == behind {
            return at;
        }
    }
}

/// One of the link's modules, as link.exe walks them ([`Resolved::walk`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Walked {
    /// A file, the generated object too.
    File(u32),
    /// A `/GL` object, whose code is the generated object's now.
    Generated,
}

impl Resolved {
    /// The link's modules in the order link.exe walks them (its Rich header
    /// shows it, and `/DEBUGTYPE:FIXUP`'s list): the command line's objects
    /// from the last to the first, then library by library as they are
    /// searched, each one's members from the last in the archive to the first.
    /// (link.exe makes the command line's modules in order, and a library's in
    /// the order of their offsets, each put at the front of its list.)
    pub(crate) fn walk(&self) -> Vec<Walked> {
        let mut walk = Vec::with_capacity(self.files.len() + self.ltcg_objects.len());
        // (Each library's members, gathered once: not every file looked at
        // for each library.)
        let mut members: Map<u32, Vec<(Option<u64>, Walked)>> = Map::default();
        let mut generated_after = vec![0usize; self.files.len() + 1];
        for object in &self.ltcg_objects {
            match object.library {
                Some(library) => {
                    let of_library = members.entry(library).or_default();
                    of_library.push((object.member, Walked::Generated));
                }
                None => generated_after[object.after as usize] += 1,
            }
        }
        let put =
            |walk: &mut Vec<Walked>, n| walk.extend(std::iter::repeat_n(Walked::Generated, n));
        put(&mut walk, generated_after[self.files.len()]);
        for (i, file) in self.files.iter().enumerate().rev() {
            put(&mut walk, generated_after[i]);
            let walked = Walked::File(crate::n32(i));
            match file.library {
                Some(library) => members
                    .entry(library)
                    .or_default()
                    .push((file.member, walked)),
                None => walk.push(walked),
            }
        }
        let mut of_library = |library: u32| {
            let mut mine = members.remove(&library).unwrap_or_default();
            mine.sort_by_key(|&(member, _)| std::cmp::Reverse(member));
            walk.extend(mine.into_iter().map(|(_, walked)| walked));
        };
        for &library in &self.library_order {
            of_library(library);
        }
        // (Any library not searched in order: after the rest.)
        for library in 0..crate::n32(self.library_paths.len()) {
            of_library(library);
        }
        walk
    }

    /// The global that defines `g`, its aliases followed.
    pub fn definition(&self, g: u32) -> u32 {
        definition(&self.globals, g)
    }

    /// Whether any import was loaded from a library, in the image or not:
    /// any that's delay-loaded, or any that isn't.
    pub fn loads_imports(&self, delayed: bool) -> bool {
        (self.files.iter())
            .any(|f| matches!(f.kind, FileKind::Import { delay, .. } if delay == delayed))
    }

    /// The `/GL` object that defines the generated object's symbol record
    /// `k`, if one does.
    pub fn gl_object(&self, k: usize) -> Option<&GlObject> {
        let object = (*self.ltcg_origins.get(k)?)?;
        self.ltcg_objects.get(object as usize)
    }

    /// Whether section `section` of file `file` is kept: not a COMDAT
    /// another copy of which is, nor one associated with such.
    pub fn keeps(&self, file: u32, section: u32) -> bool {
        match self.files.get(file as usize).map(|f| &f.kind) {
            Some(FileKind::Object { kept, .. }) => {
                kept.get(section as usize).copied().unwrap_or(true)
            }
            _ => true,
        }
    }
}

/// A `/GL` object, and where it was in the link before its code was generated
/// (its stand-in has left `files`).
#[derive(Clone, Debug)]
pub struct GlObject {
    /// Its name in the link, as a file's.
    pub name: String,
    /// The library it was a member of, and the member's offset.
    pub library: Option<u32>,
    pub member: Option<u64>,
    /// How many of `files` came before it (the generated object aside).
    pub after: u32,
}

/// `path`'s bytes, for the rest of the process (inputs are never let go:
/// what refers to them lives as long; see [`crate::inputs`]).
fn map(path: &Path) -> std::io::Result<&'static [u8]> {
    crate::inputs::read(path)
}

/// Where a library member's bytes are: in the library (the file at
/// `library`) at the offset, or, a thin library's member, in its own file
/// (named against the library's directory, as lld-link has it), at 0; or,
/// a GNU thin archive's member of another archive, in that one.
pub(crate) fn member_file(
    archive: &Archive<'static>,
    library: &str,
    m: &turbonop_archive::Member<'static>,
) -> (PathBuf, u64) {
    if !archive.is_thin() {
        return (PathBuf::from(library), m.data_offset);
    }
    let path = PathBuf::from(Archive::thin_member_path(library, &m.name));
    let offset = m.origin.map_or(Some(0), |at| {
        let other = Archive::parse(map(&path).ok()?).ok()?;
        Some(other.member_at_offset(at)?.data_offset)
    });
    (path, offset.unwrap_or(0))
}

/// A library member's bytes: in the library (the file at `library`), or a
/// thin library's member's own ([`member_file`]). Its file missing is
/// LNK1181, as a missing input is.
pub(crate) fn member_bytes(
    archive: &Archive<'static>,
    library: &str,
    m: &turbonop_archive::Member<'static>,
) -> Result<&'static [u8], Diagnostic> {
    if !archive.is_thin() {
        return Ok(m.data);
    }
    let path = Archive::thin_member_path(library, &m.name);
    let data = map(Path::new(&path)).map_err(|_| {
        Diagnostic::error(
            Code::CANNOT_OPEN_INPUT,
            format!("cannot open input file '{path}'"),
        )
    })?;
    let Some(at) = m.origin else {
        return Ok(data);
    };
    Archive::parse(data)
        .ok()
        .and_then(|a| a.member_at_offset(at))
        .map(|m| m.data)
        .ok_or_else(|| {
            Diagnostic::error(
                Code::UNKNOWN_FILE_KIND,
                format!("no member at offset {at:#x}"),
            )
            .about(&path)
        })
}

/// `LIB`'s directories.
pub(crate) fn library_directories() -> Vec<PathBuf> {
    std::env::var_os("LIB")
        .map(|v| std::env::split_paths(&v).collect())
        .unwrap_or_default()
}

/// The file the command line's input `path` is: as named, or else where
/// libraries are looked for (`kernel32.lib`), in each `/LIBPATH` and then in
/// `LIB`'s directories. As named if there is none.
pub(crate) fn find_input(path: &str, lib_paths: &[PathBuf], lib_env: &[PathBuf]) -> PathBuf {
    let named = PathBuf::from(path);
    if named.is_file() || named.is_absolute() {
        return named;
    }
    (lib_paths.iter().chain(lib_env))
        .map(|directory| directory.join(path))
        .find(|p| p.is_file())
        .unwrap_or(named)
}

/// Whether a file may join a `/KERNEL` image without a word: `@feat.00`
/// doesn't say it was compiled without `/kernel` (an object of no compiler
/// that knows the option says nothing).
fn is_for_kernel(kind: &LoadedKind) -> bool {
    use turbonop_coff::object_features::{KERNEL, KNOWS_KERNEL};
    let feat_00 = match kind {
        LoadedKind::Object(object) => object.feat_00,
        LoadedKind::Import(_) => None,
        LoadedKind::Il { data, .. } => turbonop_coff_object::ltcg::LtcgObject::parse(data)
            .ok()
            .and_then(|object| object.feat_00()),
    };
    feat_00.is_none_or(|f| f & (KNOWS_KERNEL | KERNEL) != KNOWS_KERNEL)
}

struct Linker {
    config: Config,
    /// [`Resolved::commons`].
    commons: Vec<u32>,
    /// The exports' names, as objects' directives add exports.
    directives: crate::directives::Directives,
    /// What the command line wants: the `/INCLUDE`s, in order, then the
    /// entry point (link.exe reports these first when unresolved).
    command_line_wants: Vec<u32>,
    /// How far the search for the exports' symbols is.
    exports: wanted::ExportSearch,
    /// Each section name's (before any `$`) attribute sets so far, for
    /// LNK4078.
    section_attributes: Map<Vec<u8>, Vec<u32>>,
    files: Vec<File>,
    globals: Vec<Global>,
    names: crate::global_names::GlobalNames,
    /// Each global's name's hash ([`turbonop_hash::name_hash`]), by
    /// global: for the libraries' indexes.
    hashes: Vec<u32>,
    libraries: Vec<Library>,
    /// The libraries' paths, lower case, so that each is searched once.
    library_paths: Set<String>,
    /// The next library's place in the search (see [`Library`]).
    next_library_order: u32,
    /// The default libraries that couldn't be opened.
    unopened: Vec<Unopened>,
    /// Each `/WHOLEARCHIVE:lib`'s library, once an input is it:
    /// its index in `libraries`.
    whole_taken: Vec<Option<usize>>,
    /// `/DEFAULTLIB`s seen so far (lower case), so that each is added once.
    default_libs_seen: Set<String>,
    /// Each default library's name as it was first named (`MSVCRT`), by
    /// its stem: LNK4098 names it so.
    default_lib_names: Map<String, String>,
    errors: Vec<Diagnostic>,
    /// `LIB`'s directories.
    lib_env: Vec<PathBuf>,
    /// `/VERBOSE`'s lines.
    log: Vec<String>,
    /// Whether the load configuration has been asked for (after the
    /// rest of the search).
    load_config_wanted: bool,
    /// The library the file being added comes from.
    loading_from: Option<u32>,
    /// The member being loaded's offset (with `loading_from`).
    loading_member: Option<u64>,
    /// For a link that makes a PDB: each object's type records touched as
    /// it loads (see [`crate::warm`]).
    warm: Option<crate::warm::Warm>,
    /// Whether a delay-loaded import has asked for `__delayLoadHelper2`.
    delay_helper_wanted: bool,
    /// Globals that may want a library's definition: every new global,
    /// until it is seen not to (a definition is never taken back, so a
    /// global dropped from here never needs one again).
    pending: Vec<u32>,
    /// The `.res` files, in order: their names and contents.
    resources: Vec<(String, &'static [u8])>,
    /// Link-time code generation, until the code is generated.
    ltcg: Option<Box<dyn Ltcg>>,
    /// The `/GL` objects' stand-ins (their files), in the order they were
    /// opened.
    stand_ins: Vec<u32>,
    /// Whether code was generated for `/GL` objects.
    generated: bool,
    /// The `/GL` objects there were, where each was.
    ltcg_objects: Vec<GlObject>,
    /// Where the generated object joined the link (see [`Resolved`]).
    ltcg_join: u32,
    /// Where the export object would be among the files (see [`Resolved`]).
    export_object_at: u32,
    /// The generated object's symbols' objects (see [`Resolved`]).
    ltcg_origins: Vec<Option<u32>>,
    /// The generated object's address-taken sections (see [`Resolved`]).
    ltcg_address_taken: Vec<bool>,
    /// Time spent: reading libraries' indexes, parsing members, adding
    /// files' symbols.
    t_index: std::time::Duration,
    t_members: std::time::Duration,
    /// (For `/TIME+`: the libraries' walks, and the names they looked up.)
    walks: usize,
    walks_skipped: usize,
    walk_lookups: usize,
    /// /FAILIFMISMATCH's keys: the first value each was given, and by
    /// which file.
    mismatch_keys: Map<String, (String, String)>,
    /// How many files' /FAILIFMISMATCH values didn't match (LNK2038).
    mismatches: usize,
    /// Whether `/FORCE` let a problem through (LNK4088 once the image is
    /// made): a multiply defined symbol's.
    forced: bool,
    /// The libraries not searched, their members being of another machine
    /// than the target's (LNK4272 once the link's errors are said), with that
    /// machine; in order.
    wrong_machine: Vec<(u32, turbonop_coff::Machine)>,
    /// `/DISALLOWLIB`'s libraries, each once.
    disallowed: Vec<Disallowed>,
    t_add: std::time::Duration,
}

impl Linker {
    fn intern(&mut self, name: &'static [u8]) -> u32 {
        self.intern_hashed(name, turbonop_hash::name_hash(name))
    }

    /// [`Linker::intern`] for the symbol C name `name` is on the target
    /// machine (x86's decorated: `___ImageBase`).
    fn intern_symbol(&mut self, name: &[u8]) -> u32 {
        let symbol = self.config.symbol(name);
        match self.names.get(&symbol[..]) {
            Some(g) => g,
            None => self.intern(Box::leak(symbol.into_boxed_slice())),
        }
    }

    /// [`Linker::intern`], of a name whose hash is `hash` (worked out
    /// ahead, as its object was read).
    fn intern_hashed(&mut self, name: &'static [u8], hash: u32) -> u32 {
        // (One lookup, whether it's new or not.)
        let (g, found) = self.names.get_or_insert(hash, name);
        if found {
            return g;
        }
        self.hashes.push(hash);
        // A function override's name (`f_$fo$`) that nothing defines is the
        // image's base (RVA 0), as link.exe makes it without /FUNCTIONOVERRIDE:
        // no library is searched for it, and an /ALTERNATENAME for it is not
        // used (memcpy.obj's memcpy_$fo$; checkcfg.obj's
        // _guard_check_icall_$fo$). Only that suffix: `f$fo$` is searched for.
        let def = if name.ends_with(b"_$fo$") {
            Def::Synthetic(Synthetic::ImageBase)
        } else {
            Def::Undefined
        };
        self.globals.push(Global {
            name,
            def,
            weak: None,
            referenced_by: NONE,
            optional: false,
            alternate: false,
            alias_only: false,
            follows_leader: false,
        });
        self.pending.push(g);
        g
    }

    /// Adds the loaded file, its symbols resolved against those before it.
    fn add(&mut self, name: String, kind: LoadedKind) {
        // The target machine: `/MACHINE`, or the first file's. A file of
        // another: an object, LNK1112 (fatal); a library's member, skipped
        // without a word, as link.exe does (LNK4272 is said of a library
        // that isn't searched at all).
        let machine = match &kind {
            LoadedKind::Object(o) => Some(o.machine),
            LoadedKind::Import(i) => Some(i.machine),
            // (Its header's: the machine it was compiled for.)
            LoadedKind::Il { data, .. } => data
                .get(6..8)
                .map(|m| turbonop_coff::Machine(u16::from_le_bytes([m[0], m[1]]))),
        }
        .filter(|&m| m != turbonop_coff::Machine::UNKNOWN);
        if let Some(m) = machine {
            match self.config.machine {
                // (Set once it's opened: the back end is told of the first
                // one's that it isn't known yet.)
                None if matches!(kind, LoadedKind::Il { .. }) => {}
                None if m == turbonop_coff::Machine::ARM64EC => self.errors.push(
                    Diagnostic::error(
                        Code::NEEDS_ARM64EC,
                        "this object needs /MACHINE:ARM64EC or /MACHINE:ARM64X",
                    )
                    .about(&name),
                ),
                None => match crate::config::Machine::of_coff(m) {
                    Some(machine) => self.config.machine = Some(machine),
                    None => self.errors.push(
                        Diagnostic::error(
                            None,
                            format!(
                                "objects of machine type '{}' are not supported yet",
                                crate::config::machine_name(m)
                            ),
                        )
                        .about(&name),
                    ),
                },
                Some(t) if !t.takes(m) => {
                    if self.loading_from.is_some() {
                        self.loading_member = None;
                        return;
                    }
                    self.errors.push(
                        Diagnostic::error(
                            Code::OTHER_MACHINE,
                            format!(
                                "an object for {}, in a link for {}",
                                crate::config::machine_name(m),
                                crate::config::machine_name(t.coff())
                            ),
                        )
                        .about_as_given(&name),
                    );
                    return;
                }
                Some(_) => {}
            }
        }
        // (Its /GL objects were checked: not what was generated for them.)
        if self.config.kernel && name != LTCG_FILE && !is_for_kernel(&kind) {
            self.errors.push(
                Diagnostic::warning(
                    Code::NOT_FOR_KERNEL,
                    "not compiled with /kernel, so the image may not work in kernel mode",
                )
                .about(&name),
            );
        }
        let start = std::time::Instant::now();
        if let (Some(w), LoadedKind::Object(o)) = (&self.warm, &kind) {
            for s in o
                .sections
                .iter()
                .filter(|s| matches!(s.name(o), b".debug$T" | b".debug$P" | b".debug$S"))
            {
                w.touch(s.data(o));
                // (A symbols section's relocations, too: its records are
                // relocated as the PDB is made.)
                if s.name(o) == b".debug$S" {
                    w.touch_relocations(s.relocations(o));
                }
                if s.name(o) == b".debug$P" {
                    w.hash_header(s.data(o));
                }
            }
        }
        self.add_file(name, kind);
        // (A member's place among its library's members of its name is
        // only the incremental state's: finding it reads every member's
        // header, pages all through a large library.)
        let ordinal = self
            .loading_from
            .zip(self.loading_member)
            .filter(|_| self.config.incremental_layout())
            .map(|(lib, member)| {
                let l = &mut self.libraries[lib as usize];
                let archive = &l.archive;
                l.ordinals
                    .get_or_insert_with(|| crate::resolve::member_ordinals(archive))
                    .get(&member)
                    .copied()
                    .unwrap_or(0)
            });
        if let Some(f) = self.files.last_mut() {
            f.library = self.loading_from;
            f.member = self.loading_member.take();
            f.member_ordinal = ordinal;
        }
        self.t_add += start.elapsed();
    }

    /// Sections of one name (before any `$`) with other attributes: LNK4078
    /// for each new set of attributes after a name's first, about the
    /// object it first comes in (as it loads, after its directives'
    /// messages), with its section's characteristics, as link.exe 14.52's.
    /// (Alignment and the COMDAT, info and remove flags don't count.)
    fn section_attributes_said(&mut self, object: &Object, name: &str) {
        // (Each name and attributes once, found as the object was read: an
        // object has thousands of sections, of a few names.)
        for &(base, attributes, characteristics) in &object.section_kinds {
            let known = match self.section_attributes.get_mut(base) {
                Some(k) => k,
                None => self.section_attributes.entry(base.to_vec()).or_default(),
            };
            if known.contains(&attributes) {
                continue;
            }
            let first = known.is_empty();
            known.push(attributes);
            if !first {
                self.errors.push(
                    Diagnostic::warning(
                        Code::SECTION_ATTRIBUTES_DIFFER,
                        format!(
                            "another section '{}', with attributes of its own ({:08X})",
                            String::from_utf8_lossy(base),
                            characteristics
                        ),
                    )
                    .about(name),
                );
            }
        }
    }

    fn add_file(&mut self, name: String, kind: LoadedKind) {
        let place = u32::try_from(self.files.len()).expect("fewer than 4 billion files");
        match kind {
            LoadedKind::Object(mut object) => {
                let hashes = std::mem::take(&mut object.hashes);
                let mut external = 0;
                let n = object.symbols.len();
                let mut globals = vec![NONE; n];
                let mut kept = vec![true; object.sections.len()];
                // Directives first: they name libraries and alternate
                // names (the order of the objects is kept).
                let mut diags = Vec::new();
                let before = self.config.default_libs.len();
                let includes_before = self.config.includes.len();
                let mismatch_before = self.config.fail_if_mismatch.len();
                let disallow_before = self.config.disallow_libs.len();
                let exports_before = self.config.exports.len();
                let export_messages_before = self.config.unsaid.exports.len();
                let merges_before = self.config.merges.len();
                self.directives
                    .apply(&mut self.config, &object.directives, &mut diags);
                // (Its `/SUBSYSTEM`'s version too low: LNK4010, the default
                // assumed, whatever else is wrong.)
                if let Some(m) = self.config.settle_subsystem_version() {
                    self.errors
                        .push(Diagnostic::warning(Code::BAD_SUBSYSTEM_VERSION, m));
                }
                for merge in &mut self.config.merges[merges_before..] {
                    merge.by = Some(name.clone());
                }
                // (Its exports' messages are about it.)
                for e in &mut self.config.unsaid.exports[export_messages_before..] {
                    *e = std::mem::take(e).about(&name);
                }
                // (x86's directives name exports by their symbols, as the
                // compiler writes them: `_f`, `_g@4`.)
                if self.config.target_machine().is_x86() {
                    for e in &mut self.config.exports[exports_before..] {
                        e.as_symbol = true;
                    }
                }
                // /DISALLOWLIB: a default library the link uses anyway is
                // LNK4098 (named for this file if the library comes later).
                for lib in &self.config.disallow_libs[disallow_before..] {
                    let stem = lib_stem(lib);
                    if !self.disallowed.iter().any(|d| d.stem == stem) {
                        self.disallowed.push(Disallowed {
                            stem,
                            given: lib.clone(),
                            by: name.clone(),
                            named_after: false,
                        });
                    }
                }
                // /FAILIFMISMATCH: the first value a key is given (in the
                // order the files load) is what the others must match;
                // each one that doesn't is LNK2038, named for its file.
                for (key, value) in &self.config.fail_if_mismatch[mismatch_before..] {
                    match self.mismatch_keys.get(key) {
                        None => {
                            self.mismatch_keys
                                .insert(key.clone(), (value.clone(), name.clone()));
                        }
                        Some((first, by)) if first != value => {
                            self.errors.push(
                                Diagnostic::error(
                                    Code::MISMATCH,
                                    format!(
                                        "'{key}' is '{value}' here, but '{first}' in {}",
                                        shown_name(by)
                                    ),
                                )
                                .about(&name),
                            );
                            self.mismatches += 1;
                        }
                        Some(_) => {}
                    }
                }
                let new_includes = self.config.includes.split_off(includes_before);
                // (A directive's: about its object; link.exe's fatal ones
                // fatal, LNK1117 a value it can't read; link.exe stops at
                // the first of those.)
                for d in diags {
                    let e = match d {
                        OptionProblem::Bad(m) => Diagnostic::warning(Code::BAD_DIRECTIVE, m),
                        OptionProblem::Missing(_) | OptionProblem::Said(_) => match d.message() {
                            Some(e) => e,
                            None => continue,
                        },
                        OptionProblem::NotYet(o) => Diagnostic::warning(
                            None,
                            format!("'{o}' is not supported yet, skipped"),
                        ),
                        OptionProblem::Unknown(_) | OptionProblem::Ignored(_) => continue,
                    };
                    let fatal = e.is_error();
                    self.errors.push(e.about(&name));
                    if fatal {
                        break;
                    }
                }
                self.section_attributes_said(&object, &name);
                // (Taken while added, not copied: adding reads none.)
                let libs = std::mem::take(&mut self.config.default_libs);
                for lib in &libs[before..] {
                    self.add_default_lib(lib);
                }
                self.config.default_libs = libs;
                let mut idata = None;
                for (i, s) in object.symbols.iter().enumerate() {
                    if !s.is_external() {
                        continue;
                    }
                    let symbol_name = s.name(&object);
                    // (An import library's descriptor objects' names start
                    // `__` or 0x7F: other names aren't compared.)
                    if let SymbolKind::Defined { .. } = s.kind
                        && matches!(symbol_name.first(), Some(b'_' | 0x7f))
                    {
                        if let Some(x) = symbol_name.strip_prefix(b"__IMPORT_DESCRIPTOR_") {
                            idata = Some(IdataPiece::Descriptor(x.to_vec()));
                        } else if symbol_name == b"__NULL_IMPORT_DESCRIPTOR" {
                            idata = Some(IdataPiece::NullDescriptor);
                        } else if let Some(x) = symbol_name
                            .strip_prefix(b"\x7f")
                            .and_then(|n| n.strip_suffix(b"_NULL_THUNK_DATA"))
                        {
                            idata = Some(IdataPiece::NullThunk(x.to_vec()));
                        }
                    }
                    // (What the next names' lookups read, ahead: see
                    // `GlobalNames::warm`.)
                    if external % WARM_RUN == 0
                        && let Some(run) = hashes.get(external..)
                    {
                        let globals = &self.globals;
                        self.names.warm(&run[..run.len().min(WARM_RUN)], |g| {
                            u64::from(globals[g as usize].referenced_by)
                        });
                    }
                    let hash = hashes
                        .get(external)
                        .copied()
                        .unwrap_or_else(|| turbonop_hash::name_hash(symbol_name));
                    external += 1;
                    let g = self.intern_hashed(symbol_name, hash);
                    globals[i] = g;
                    self.define(g, place, &object, i, &mut kept, &name);
                }
                // An object's /INCLUDEs are wanted as the command line's are
                // (and are roots of /OPT:REF's mark); after its symbols, as
                // link.exe adds them to the names still wanted (libucrt's
                // _file.obj's __acrt_stdio_initializer is searched for after
                // its __pioinfo).
                for include in &new_includes {
                    let g = self.intern(Box::leak(include.clone().into_bytes().into_boxed_slice()));
                    if self.globals[g as usize].referenced_by == NONE {
                        self.globals[g as usize].referenced_by = place;
                    }
                    self.globals[g as usize].alias_only = false;
                }
                self.config.includes.extend(new_includes);
                self.files.push(File {
                    name,
                    idata,
                    library: None,
                    member: None,
                    member_ordinal: None,
                    kind: FileKind::Object {
                        object,
                        globals,
                        kept,
                    },
                });
            }
            LoadedKind::Il { data, path } => self.add_il(name, data, path),
            LoadedKind::Import(import) => {
                let mut imp = b"__imp_".to_vec();
                imp.extend_from_slice(import.symbol);
                let address = self.intern(Box::leak(imp.into_boxed_slice()));
                self.define_import(address, Def::ImportAddress(place), &name);
                let thunk = (import.kind == ImportType::Code).then(|| {
                    let t = self.intern(import.symbol);
                    self.define_import(t, Def::ImportThunk(place), &name);
                    t
                });
                // /DELAYLOAD names the archive member an import came from
                // (link.exe's rule: a member named z.dll of DLL x.dll is
                // delay-loaded by /DELAYLOAD:z.dll, not x.dll); an import
                // not from a library, by its DLL.
                let delay = match self.loading_from.and_then(|_| member_name(&name)) {
                    Some(member) => self.config.is_delay_loaded(member.as_bytes()),
                    None => self.config.is_delay_loaded(import.dll),
                };
                if delay {
                    // A delay-loaded import wants no import descriptor, but
                    // the helper that loads its DLL (from delayimp.lib), as
                    // link.exe asks for it once the first one loads.
                    if !self.delay_helper_wanted {
                        self.delay_helper_wanted = true;
                        let h = self.intern(self.config.target_machine().delay_load_helper());
                        let global = &mut self.globals[h as usize];
                        if global.referenced_by == NONE {
                            global.referenced_by = place;
                        }
                    }
                } else {
                    // An import wants its DLL's import descriptor (from its
                    // library), as link.exe's do: where that loads orders
                    // the import directory and the DLLs' names.
                    let descriptor = [&b"__IMPORT_DESCRIPTOR_"[..], dll_stem(import.dll)].concat();
                    let d = self.intern(Box::leak(descriptor.into_boxed_slice()));
                    let global = &mut self.globals[d as usize];
                    global.optional = true;
                    if global.referenced_by == NONE {
                        global.referenced_by = place;
                    }
                }
                self.files.push(File {
                    name,
                    idata: None,
                    library: None,
                    member: None,
                    member_ordinal: None,
                    kind: FileKind::Import {
                        import,
                        address,
                        thunk,
                        delay,
                    },
                });
            }
        }
    }

    /// Defines global `g` as an import: over a common and an alias, as
    /// link.exe does; a duplicate where something else defines it.
    fn define_import(&mut self, g: u32, def: Def, file: &str) {
        let global = &mut self.globals[g as usize];
        match global.def {
            Def::Undefined
            | Def::Dropped
            | Def::Synthetic(_)
            | Def::Common { .. }
            | Def::Alias(_) => global.def = def,
            _ => self.duplicate(g, file),
        }
    }

    /// Resolves symbol `i` of `object` (file `place`), global `g`.
    // (The object's parts it needs are passed apart: `object` is being
    // added, not yet one of `self`'s files.)
    fn define(
        &mut self,
        g: u32,
        place: u32,
        object: &Object,
        i: usize,
        kept: &mut [bool],
        file_name: &str,
    ) {
        let s = &object.symbols[i];
        let global = &mut self.globals[g as usize];
        // (No file, or only the command line.)
        if global.referenced_by >= COMMAND_LINE {
            global.referenced_by = place;
        }
        global.alias_only = false;
        match s.kind {
            SymbolKind::Undefined => {}
            SymbolKind::Weak { default, search } => {
                // The first weak external of the name, but a regular one
                // over an anti-dependency (`IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY`,
                // 4), as link.exe takes them.
                let replaces = match global.weak {
                    None => true,
                    Some((_, _, old)) => old == 4 && search != 4,
                };
                if replaces {
                    global.weak = Some((place, default, search));
                }
            }
            SymbolKind::Common(size) => match global.def {
                Def::Undefined | Def::Dropped | Def::Synthetic(_) => {
                    global.def = Def::Common { file: place, size };
                    self.commons.push(g);
                }
                // (The first file's still, its place in .bss that file's.)
                Def::Common { file, size: old } if size > old => {
                    global.def = Def::Common { file, size };
                }
                _ => {}
            },
            SymbolKind::Absolute(v) => match global.def {
                Def::Undefined
                | Def::Dropped
                | Def::Synthetic(_)
                | Def::Common { .. }
                | Def::Alias(_) => {
                    global.def = Def::Absolute(u64::from(v));
                }
                Def::Absolute(old) if old == u64::from(v) => {}
                _ => self.duplicate(g, file_name),
            },
            SymbolKind::Defined { section, value } => {
                let comdat = object.sections[section as usize].comdat;
                let leader = object.comdat_leaders[section as usize] == crate::n32(i);
                let follows_leader = comdat.is_some() && !leader;
                // (A section associated with one dropped is dropped too. Its
                // symbols, and the others of a COMDAT dropped, are still
                // definitions, as link.exe takes them: the image's base.)
                if follows_leader && !parents_kept(object, kept, section) {
                    kept[section as usize] = false;
                }
                let new = Def::Section {
                    file: place,
                    section,
                    value,
                };
                match global.def {
                    Def::Undefined
                    | Def::Dropped
                    | Def::Synthetic(_)
                    | Def::Common { .. }
                    | Def::Alias(_) => {
                        global.def = new;
                        global.follows_leader = follows_leader;
                    }
                    Def::Section {
                        file,
                        section: other,
                        ..
                    } => {
                        let defined_follows = global.follows_leader;
                        let defined = self.section_of(file, other);
                        let defined =
                            defined.and_then(|s| s.comdat.map(|c| (c, s.checksum, s.size)));
                        match (comdat, defined) {
                            (
                                Some(selection),
                                Some((defined_selection, defined_checksum, other_size)),
                            ) => {
                                let crate::object::Section { checksum, size, .. } =
                                    object.sections[section as usize];
                                // The code generated for /GL objects replaces
                                // a native object's copy of its COMDATs,
                                // unless that copy is a "largest" one at
                                // least as large (as link.exe keeps the
                                // generated copy of what it rooted for a
                                // native copy that came first: llvm-min-
                                // tblgen's _Xlen_string and its kind, of
                                // Process.cpp's object; but the CRT's
                                // exception vtable, larger in llvm-min-tblgen
                                // and the same size in a C++ program's).
                                let generated = file_name == LTCG_FILE
                                    && self
                                        .files
                                        .get(file as usize)
                                        .is_some_and(|f| f.name != LTCG_FILE);
                                if generated && follows_leader {
                                    // (With its section, as that was chosen.)
                                    if kept[section as usize] {
                                        self.globals[g as usize].def = new;
                                        self.globals[g as usize].follows_leader = true;
                                    }
                                    return;
                                }
                                if generated
                                    && !(selection == Selection::Largest && other_size >= size)
                                {
                                    self.discard(file, other);
                                    self.globals[g as usize].def = new;
                                    self.globals[g as usize].follows_leader = false;
                                    return;
                                }
                                if defined_follows {
                                    self.duplicate(g, file_name);
                                    return;
                                }
                                // (Another symbol of a COMDAT, where the name
                                // leads one: the first stays, as link.exe has
                                // it.)
                                if !leader {
                                    return;
                                }
                                let first = ComdatCopy {
                                    selection: defined_selection,
                                    checksum: defined_checksum,
                                    size: other_size,
                                };
                                match first.choose(ComdatCopy {
                                    selection,
                                    checksum,
                                    size,
                                }) {
                                    Choice::First => kept[section as usize] = false,
                                    Choice::Later => {
                                        self.discard(file, other);
                                        self.globals[g as usize].def = new;
                                    }
                                    Choice::Duplicate => {
                                        self.duplicate(g, file_name);
                                        kept[section as usize] = false;
                                    }
                                    Choice::Invalid => self.errors.push(
                                        Diagnostic::error(
                                            Code::UNKNOWN_SELECTION,
                                            format!(
                                                "unknown kind of COMDAT: section {:#x}",
                                                section + 1
                                            ),
                                        )
                                        .about(file_name),
                                    ),
                                }
                            }
                            _ => self.duplicate(g, file_name),
                        }
                    }
                    _ => self.duplicate(g, file_name),
                }
            }
            SymbolKind::Local { .. } | SymbolKind::Aux | SymbolKind::Other => {}
        }
    }

    fn section_of(&self, file: u32, section: u32) -> Option<&crate::object::Section> {
        match &self.files.get(file as usize)?.kind {
            FileKind::Object { object, .. } => object.sections.get(section as usize),
            FileKind::Import { .. } => None,
        }
    }

    /// Drops section `section` of file `file`, and the sections associated
    /// with it: another copy of it is kept.
    fn discard(&mut self, file: u32, section: u32) {
        let Some(File {
            kind: FileKind::Object { object, kept, .. },
            ..
        }) = self.files.get_mut(file as usize)
        else {
            return;
        };
        // (Each associated section comes after its parent: LNK1243.)
        kept[section as usize] = false;
        for (s, other) in object.sections.iter().enumerate().skip(section as usize) {
            if let Some(Selection::Associative(parent)) = other.comdat
                && parent >= section
                && !kept[parent as usize]
            {
                kept[s] = false;
            }
        }
    }

    fn duplicate(&mut self, g: u32, file: &str) {
        // (link.exe has stopped at a fatal error.)
        if self.errors.last().is_some_and(Diagnostic::is_fatal) {
            return;
        }
        let name = shown_symbol(&String::from_utf8_lossy(self.globals[g as usize].name));
        let first = match self.globals[g as usize].def {
            Def::Section { file, .. }
            | Def::Common { file, .. }
            | Def::ImportAddress(file)
            | Def::ImportThunk(file) => self.files.get(file as usize).map(|f| shown_name(&f.name)),
            _ => None,
        };
        let message = match first {
            Some(f) => format!("{name} is also defined in {f}"),
            None => format!("{name} defined more than once"),
        };
        // (With /FORCE:MULTIPLE, link.exe's warning; the image is made,
        // LNK4088 says.)
        if self.config.force_multiple {
            self.forced = true;
            self.errors.push(
                Diagnostic::warning(
                    Code::DUPLICATE_IGNORED,
                    format!("{message}; the first definition is used"),
                )
                .about(file),
            );
            return;
        }
        self.errors
            .push(Diagnostic::error(Code::DUPLICATE_SYMBOL, message).about(file));
    }

    /// Finds the library `name` names: as given, then in each `/LIBPATH`,
    /// then in each of `LIB`'s directories; `.lib` added if it has no
    /// extension.
    fn find_library(&self, name: &str) -> Option<PathBuf> {
        let mut file = PathBuf::from(name);
        if file.extension().is_none() {
            file.set_extension("lib");
        }
        if file.is_file() {
            return Some(file);
        }
        if file.is_absolute() {
            return None;
        }
        self.config
            .lib_paths
            .iter()
            .chain(&self.lib_env)
            .map(|dir| dir.join(&file))
            .find(|p| p.is_file())
    }

    fn add_default_lib(&mut self, name: &str) {
        // (Lowered on the stack: every object names its libraries again.)
        let mut buf = [0u8; 256];
        let lowered;
        let key: &str = match buf.get_mut(..name.len()) {
            Some(b) => {
                b.copy_from_slice(name.as_bytes());
                b.make_ascii_lowercase();
                // (ASCII lowered in UTF-8 is still UTF-8.)
                std::str::from_utf8(b).unwrap_or_else(|_| unreachable!())
            }
            None => {
                lowered = name.to_ascii_lowercase();
                &lowered
            }
        };
        let stem = key.strip_suffix(".lib").unwrap_or(key);
        // (Seen already, as most are, object after object: nothing more
        // to do, whatever /NODEFAULTLIB says now.)
        if self.default_libs_seen.contains(stem) {
            return;
        }
        match &self.config.no_default_lib {
            NoDefaultLib::All => return,
            NoDefaultLib::These(list)
                if list
                    .iter()
                    .any(|n| n == key || n.strip_suffix(".lib").unwrap_or(n) == stem) =>
            {
                return;
            }
            _ => {}
        }
        let stem = stem.to_owned();
        self.default_libs_seen.insert(stem.clone());
        self.default_lib_names
            .insert(stem.clone(), name.trim_matches('"').to_owned());
        // (A library of its file name given already, by any path, is it:
        // an input, before or after the object that names it, or one
        // added, as link.exe and lld have it.)
        // (Compared without case and without a `.lib`, none copied.)
        let same_stem = |p: &Path, wanted: &str| {
            p.file_name().is_some_and(|f| {
                let f = f.to_string_lossy();
                let f = match f.len().checked_sub(4) {
                    Some(n) if f.is_char_boundary(n) && f[n..].eq_ignore_ascii_case(".lib") => {
                        &f[..n]
                    }
                    _ => &f[..],
                };
                f.eq_ignore_ascii_case(wanted)
            })
        };
        let wanted = Path::new(name).file_name().map(|f| {
            let f = f.to_string_lossy().to_ascii_lowercase();
            f.strip_suffix(".lib").map_or(f.clone(), str::to_owned)
        });
        if let Some(wanted) = wanted
            && (self
                .config
                .inputs
                .iter()
                .any(|i| same_stem(Path::new(i), &wanted))
                || self.libraries.iter().any(|l| same_stem(&l.path, &wanted)))
        {
            return;
        }
        let disallowed = self.disallowed.iter_mut().find(|d| d.stem == stem);
        let already_disallowed = disallowed.is_some();
        if let Some(d) = disallowed {
            d.named_after = true;
        }
        // (Opened now, for its index to be made meanwhile; link.exe opens
        // it when the search comes to it.)
        let opened = match self.find_library(name) {
            Some(path) => self.open_library(path, Some(&stem)),
            None => Err(Diagnostic::error(
                Code::CANNOT_OPEN_FILE,
                format!("cannot open file '{}'", with_lib(name)),
            )),
        };
        match opened {
            Ok(lib) => {
                if self.config.found.reads.is_some() {
                    self.libraries[lib].unread = Some(name.to_owned());
                }
            }
            // (One disallowed already, link.exe opens as it is named.)
            Err(error) if already_disallowed => self.errors.push(error),
            Err(error) => {
                let order = self.next_library_order;
                self.next_library_order += 1;
                self.unopened.push(Unopened { stem, order, error });
            }
        }
    }

    /// The libraries in the order they are searched: the command line's,
    /// then the default libraries, each in their order. Without those a
    /// `/NODEFAULTLIB` rules out, though an object says so after another
    /// named them.
    fn search_order(&self) -> Vec<Searched> {
        let ruled_out = |stem: &str| match &self.config.no_default_lib {
            NoDefaultLib::None => false,
            NoDefaultLib::All => true,
            NoDefaultLib::These(list) => list.iter().any(|n| lib_stem(n) == stem),
        };
        let mut order: Vec<((bool, u32), Searched)> = Vec::new();
        for (i, l) in self.libraries.iter().enumerate() {
            if !l.default.as_deref().is_some_and(ruled_out) {
                order.push(((l.default.is_some(), l.order), Searched::Library(i)));
            }
        }
        for (i, u) in self.unopened.iter().enumerate() {
            if !ruled_out(&u.stem) {
                order.push(((true, u.order), Searched::Unopened(i)));
            }
        }
        order.sort_by_key(|&(place, _)| place);
        order.into_iter().map(|(_, what)| what).collect()
    }

    /// Whether a name the link refers to has no definition yet, so that
    /// link.exe opens the next library: those it would define itself once
    /// the libraries were searched (`__ImageBase`), and any weak external,
    /// count.
    fn anything_undefined(&self) -> bool {
        self.globals.iter().any(|g| match g.def {
            Def::Undefined => g.referenced_by != NONE || g.weak.is_some(),
            Def::Alias(_) => g.alternate && g.referenced_by != NONE,
            Def::Synthetic(_) => g.referenced_by != NONE,
            _ => false,
        }) || (self.load_config_wanted
            && self
                .names
                .get(&self.config.symbol(b"_load_config_used")[..])
                .is_some_and(|g| self.globals[g as usize].def == Def::Undefined))
    }

    /// Adds the command line's library at `path` to those searched (once);
    /// its index in `libraries`, if it could be read.
    fn add_library(&mut self, path: PathBuf) -> Option<usize> {
        match self.open_library(path, None) {
            Ok(lib) => Some(lib),
            Err(e) => {
                self.errors.push(e);
                None
            }
        }
    }

    /// Adds the library at `path` to those searched, once (`default`: a
    /// default library, of that stem); its index in `libraries`.
    fn open_library(&mut self, path: PathBuf, default: Option<&str>) -> Result<usize, Diagnostic> {
        let key = path.to_string_lossy().to_ascii_lowercase();
        let order = self.next_library_order;
        self.next_library_order += 1;
        if self.library_paths.contains(&key) {
            let same = |l: &Library| path.as_os_str().eq_ignore_ascii_case(l.path.as_os_str());
            if let Some(i) = self.libraries.iter().position(same) {
                if default.is_none() && self.libraries[i].default.is_some() {
                    self.libraries[i].default = None;
                    self.libraries[i].order = order;
                }
                return Ok(i);
            }
        }
        let data = map(&path).map_err(|e| {
            Diagnostic::error(
                Code::CANNOT_OPEN_FILE,
                format!("cannot open file '{}': {e}", path.display()),
            )
        })?;
        let archive = Archive::parse(data).map_err(|e| {
            Diagnostic::error(
                Code::UNKNOWN_FILE_KIND,
                format!("not a file of a known kind, or a damaged one ({e})"),
            )
            .about(&path.display().to_string())
        })?;
        self.library_paths.insert(key);
        self.libraries.push(Library {
            order,
            path,
            archive,
            index: LibraryIndex::start(archive),
            loaded: Set::default(),
            found_by: Vec::new(),
            parsed: Map::default(),
            looked_upto: 0,
            found: Vec::new(),
            ordinals: None,
            default: default.map(str::to_owned),
            unread: None,
            foreign: None,
        });
        Ok(self.libraries.len() - 1)
    }

    /// Whether `/WHOLEARCHIVE` takes all of the library `lib` (an input,
    /// named `given` on the command line): `/WHOLEARCHIVE` alone, or a
    /// `/WHOLEARCHIVE:lib` that names it and no input before it. As
    /// link.exe has it, each `/WHOLEARCHIVE:lib` is one library: with a
    /// directory, the one at that path; a file name alone, the first input
    /// of that name. (One no input is: added after them.)
    fn whole(&mut self, given: &str, lib: usize) -> bool {
        let path = self.libraries[lib].path.clone();
        self.whole_taken
            .resize(self.config.whole_archive.len(), None);
        let mut whole = false;
        for (k, w) in self.config.whole_archive.iter().enumerate() {
            let Some(w) = w else {
                whole = true;
                continue;
            };
            if self.whole_taken[k].is_none_or(|t| t == lib) && Self::names_library(w, given, &path)
            {
                self.whole_taken[k] = Some(lib);
                whole = true;
            }
        }
        whole
    }

    /// Whether `/WHOLEARCHIVE:w` names the library at `path` (given as
    /// `given`): with a directory, by the path, made absolute (`.` and `..`
    /// resolved), letters' case aside; a file name alone, by its file name.
    fn names_library(w: &str, given: &str, path: &Path) -> bool {
        if w.eq_ignore_ascii_case(given) {
            return true;
        }
        let named = Path::new(w);
        let has_directory = named.parent().is_some_and(|d| !d.as_os_str().is_empty());
        if !has_directory {
            return path
                .file_name()
                .is_some_and(|f| f.eq_ignore_ascii_case(named.as_os_str()));
        }
        let absolute = |p: &Path| {
            std::path::absolute(p)
                .unwrap_or_else(|_| p.to_path_buf())
                .to_string_lossy()
                .to_ascii_lowercase()
        };
        absolute(named) == absolute(path)
    }

    /// Loads every member of library `lib` (`/WHOLEARCHIVE`), in order,
    /// as its members are when the search takes them.
    fn load_whole(&mut self, lib: usize) {
        let library = &self.libraries[lib];
        let path = library.path.display().to_string();
        let archive = library.archive;
        let members: Vec<(u64, String, turbonop_archive::Member<'static>)> = archive
            .files()
            .filter(|m| !library.loaded.contains(&m.header_offset))
            .map(|m| {
                let name = format!("{path}({})", String::from_utf8_lossy(&m.name));
                (m.header_offset, name, m)
            })
            .collect();
        let start = std::time::Instant::now();
        let parsed = turbonop_par::map(&members, 8, |(_, name, m)| {
            member_bytes(&archive, &path, m).and_then(|data| load(data, name))
        });
        self.t_members += start.elapsed();
        for ((offset, name, _), r) in members.into_iter().zip(parsed) {
            // (An import is left to the search: link.exe loads only those
            // something refers to.)
            if matches!(r, Ok(LoadedKind::Import(_))) {
                continue;
            }
            self.libraries[lib].loaded.insert(offset);
            match r {
                Ok(kind) => {
                    self.loading_from = Some(crate::n32(lib));
                    self.loading_member = Some(offset);
                    self.add(name, kind);
                    self.loading_from = None;
                }
                Err(e) => self.errors.push(e),
            }
        }
    }

    /// A `/GL` object, loaded: opened by the link's [`Ltcg`], its stand-in
    /// added in its place.
    fn add_il(&mut self, name: String, data: &'static [u8], path: Option<PathBuf>) {
        let place = crate::n32(self.files.len());
        let (file, offset) = match (self.loading_from, self.loading_member) {
            (Some(lib), Some(member)) => {
                // (The member's file: the library's, or a thin library's
                // member's own.)
                let library = &self.libraries[lib as usize];
                let at = library.path.display().to_string();
                library
                    .archive
                    .member_at_offset(member)
                    .map_or((library.path.clone(), 0), |m| {
                        member_file(&library.archive, &at, &m)
                    })
            }
            _ => (path.unwrap_or_else(|| PathBuf::from(&name)), 0),
        };
        let Some(ltcg) = self.ltcg.as_mut() else {
            let why = if self.generated {
                "found after the code was generated"
            } else {
                "but link-time code generation isn't available here"
            };
            self.errors.push(
                Diagnostic::error(
                    Code::CODE_GENERATION_FAILED,
                    format!("an LTCG (/GL) object, {why}"),
                )
                .about(&name),
            );
            return;
        };
        let machine = data
            .get(6..8)
            .map_or(0, |m| u16::from_le_bytes([m[0], m[1]]));
        if ![0, turbonop_coff::Machine::AMD64.0].contains(&machine) {
            self.errors.push(
                Diagnostic::error(Code::CODE_GENERATION_FAILED,
                    format!(
                        "an LTCG (/GL) object for {}: link-time code generation is only for x64 yet",
                        crate::config::machine_name(turbonop_coff::Machine(machine))
                    ),
                )
                .about(&name),
            );
            return;
        }
        let stand_in = ltcg
            .open(&self.config, place, &file, offset, data)
            .and_then(|b| {
                Object::parse(b).map_err(|e| format!("{name}: its stand-in: {}", e.message))
            });
        match stand_in {
            Ok(object) => {
                // (The options it would change the code of, said once.)
                for option in std::mem::take(&mut self.config.unsaid.ltcg) {
                    self.errors.push(Diagnostic::warning(None,
                        format!(
                            "'{option}' is not supported yet, so it has no effect on the /GL objects' code"
                        ),
                    ));
                }
                if self.stand_ins.is_empty() && !self.config.ltcg {
                    // As link.exe restarts such a link with /LTCG, and
                    // says so (on its output, with no number).
                    crate::say(&format!(
                        "{name} : compiled with /GL, so the link starts over with /LTCG; give /LTCG to save that time"
                    ));
                }
                self.stand_ins.push(place);
                self.config
                    .machine
                    .get_or_insert(crate::config::Machine::X64);
                self.add_file(name, LoadedKind::Object(object));
            }
            Err(m) => self
                .errors
                .push(Diagnostic::error(Code::CODE_GENERATION_FAILED, m)),
        }
    }

    /// For an entry point nothing defines by its name (`g`), once the
    /// libraries were searched for it: the one symbol an object defines whose
    /// undecorated name is the name given (`/ENTRY:f` takes `_f@4`, `@f@4`,
    /// `?f@@YAXXZ` or `f@4`), as link.exe matches it, wanted in its place.
    /// More than one is LNK4022, with an LNK4002 for each, and LNK1152 ends
    /// the link.
    fn match_entry(&mut self, g: u32) -> Result<Option<u32>, Vec<Diagnostic>> {
        if self.globals[g as usize].def != Def::Undefined {
            return Ok(None);
        }
        let x86 = self.config.target_machine().is_x86();
        let name = self.globals[g as usize].name;
        // (The name as given: x86's without the `_` the link added.)
        let given = match name.strip_prefix(b"_") {
            Some(given) if x86 => given,
            _ => name,
        };
        let found = self.definitions(|symbol| is_entry_match(symbol, given, x86));
        match &found[..] {
            [] => Ok(None),
            [one] => {
                let one = self.intern(one.symbol);
                // (A file that refers to the name as given gets the image's
                // base, as link.exe gives it; an export's is unresolved.)
                if self.globals[g as usize].referenced_by == COMMAND_LINE {
                    self.globals[g as usize].referenced_by = NONE;
                } else {
                    self.globals[g as usize].def = Def::Synthetic(Synthetic::ImageBase);
                }
                if self.globals[one as usize].referenced_by == NONE {
                    self.globals[one as usize].referenced_by = COMMAND_LINE;
                }
                Ok(Some(one))
            }
            _ => {
                let given = String::from_utf8_lossy(given).into_owned();
                let mut errors: Vec<Diagnostic> =
                    wanted::ambiguous(&given, &found).into_iter().collect();
                errors.push(Diagnostic::error(
                    Code::NAME_NOT_UNIQUE,
                    "an undecorated name must match just one symbol",
                ));
                Err(errors)
            }
        }
    }

    /// Whether the link ends at a symbol nothing defines, before any code is
    /// generated: what the objects refer to, `/GL` or not, as link.exe looks
    /// at it then. (Not what the linker itself defines later.)
    fn ends_before_code(&self, entry: Option<u32>) -> bool {
        let undefined = |g: &Global| {
            g.def == Def::Undefined
                && g.referenced_by != NONE
                && !g.optional
                && !g.alias_only
                && g.weak.is_none()
        };
        let defined_later = |g: &Global| {
            SYNTHETIC
                .iter()
                .any(|name| self.config.symbol(name)[..] == *g.name)
                || g.name
                    .strip_prefix(b"__imp_")
                    .and_then(|x| self.names.get(x))
                    .is_some_and(|x| {
                        let x = &self.globals[x as usize];
                        x.def != Def::Undefined || x.weak.is_some()
                    })
        };
        let entry_undefined = entry.is_some_and(|entry| undefined(&self.globals[entry as usize]));
        entry_undefined
            || (!self.config.force_unresolved
                && self
                    .globals
                    .iter()
                    .any(|g| undefined(g) && !defined_later(g)))
    }

    /// Code generation, once the search is over: the stand-ins leave the
    /// link, the generated object joins it first (where link.exe lays it
    /// out), and the libraries are searched for what it refers to.
    fn generate_code(&mut self, entry: Option<u32>) {
        let Some(mut ltcg) = self.ltcg.take() else {
            return;
        };
        self.generated = true;
        if self.errors.iter().any(Diagnostic::is_error) {
            return;
        }
        crate::link_is_long();
        let view = LtcgView {
            files: &self.files,
            globals: &self.globals,
            names: &self.names,
            entry,
            config: &self.config,
        };
        let code = ltcg.generate(&view);
        // (The back end is done with: released.)
        drop(ltcg);
        let object = match code.and_then(|code| {
            Object::parse(code.coff).map(|o| (o, code)).map_err(|e| {
                vec![Diagnostic::error(
                    Code::CODE_GENERATION_FAILED,
                    format!("the generated code: {}", e.message),
                )]
            })
        }) {
            Ok((o, code)) => {
                self.ltcg_address_taken = code.address_taken;
                // (What the map names each generated symbol's object by, and
                // whose module each section is in the PDB's.)
                let mut of_file = vec![None; self.files.len()];
                for (k, &f) in self.stand_ins.iter().enumerate() {
                    of_file[f as usize] = Some(crate::n32(k));
                }
                self.ltcg_origins = code
                    .places
                    .iter()
                    .map(|&p| of_file.get(p as usize).copied().flatten())
                    .collect();
                o
            }
            Err(mut e) => {
                self.errors.append(&mut e);
                return;
            }
        };
        // What the stand-ins defined is dropped until the generated object
        // defines it (what it leaves out isn't looked for again, as
        // link.exe doesn't), and what only they referred to is no longer
        // wanted.
        let mut stand_in = vec![false; self.files.len()];
        for &f in &self.stand_ins {
            stand_in[f as usize] = true;
        }
        let gone = |f: u32| stand_in.get(f as usize).copied().unwrap_or(false);
        for g in &mut self.globals {
            match g.def {
                Def::Section { file, .. } | Def::Common { file, .. } if gone(file) => {
                    g.def = Def::Dropped;
                }
                _ => {}
            }
            if g.referenced_by != NONE && gone(g.referenced_by) {
                g.referenced_by = NONE;
            }
            if g.weak.is_some_and(|(f, _, _)| gone(f)) {
                g.weak = None;
            }
        }
        // The generated object, then the files in their order, without the
        // stand-ins.
        let generated = self.files.len();
        self.loading_from = None;
        self.loading_member = None;
        self.add(LTCG_FILE.to_owned(), LoadedKind::Object(object));
        let mut new_place = vec![NONE; self.files.len()];
        new_place[generated] = 0;
        let mut next = 1;
        for (f, place) in new_place.iter_mut().enumerate().take(generated) {
            if !stand_in[f] {
                *place = next;
                next += 1;
            }
        }
        self.ltcg_objects = self
            .stand_ins
            .iter()
            .map(|&f| GlObject {
                name: self.files[f as usize].name.clone(),
                library: self.files[f as usize].library,
                member: self.files[f as usize].member,
                // (The kept files before it are numbered 1 to `after`.)
                after: new_place[..f as usize]
                    .iter()
                    .rev()
                    .find(|&&p| p != NONE)
                    .map_or(0, |&p| p),
            })
            .collect();
        // (The export object's place: as many of the files left before it.)
        self.export_object_at = 1 + crate::n32(
            stand_in
                .iter()
                .take(self.export_object_at as usize)
                .filter(|&&s| !s)
                .count(),
        );
        self.renumber_files(&new_place);
        self.ltcg_join = crate::n32(self.files.len());
        self.stand_ins.clear();
        // What the files left refer to is wanted (by the first of them to
        // name it), as are the command line's names.
        for (place, file) in self.files.iter().enumerate() {
            if let FileKind::Object { globals, .. } = &file.kind {
                for &g in globals {
                    if g != NONE && self.globals[g as usize].referenced_by >= COMMAND_LINE {
                        self.globals[g as usize].referenced_by = crate::n32(place);
                    }
                }
            }
        }
        self.want_named(entry);
        self.pending = (0..crate::n32(self.globals.len())).collect();
        self.forget_lookups();
        self.search_libraries();
    }

    /// Moves each file `f` to `new_place[f]` (`NONE`: it leaves the link),
    /// and what refers to it with it.
    fn renumber_files(&mut self, new_place: &[u32]) {
        let at = |f: u32| new_place.get(f as usize).copied().unwrap_or(NONE);
        for g in &mut self.globals {
            match &mut g.def {
                Def::Section { file, .. }
                | Def::Common { file, .. }
                | Def::ImportAddress(file)
                | Def::ImportThunk(file) => *file = at(*file),
                _ => {}
            }
            if g.referenced_by < COMMAND_LINE {
                g.referenced_by = at(g.referenced_by);
            }
            if let Some((f, _, _)) = &mut g.weak {
                *f = at(*f);
            }
        }
        let mut files: Vec<Option<File>> = std::mem::take(&mut self.files)
            .into_iter()
            .map(Some)
            .collect();
        let mut order: Vec<(u32, usize)> = new_place
            .iter()
            .enumerate()
            .filter(|&(_, &p)| p != NONE)
            .map(|(f, &p)| (p, f))
            .collect();
        order.sort_unstable();
        self.files = order
            .into_iter()
            .filter_map(|(_, f)| files[f].take())
            .collect();
    }

    /// Whether `g` still wants a definition a library could give.
    fn wanted(g: &Global) -> bool {
        match g.def {
            Def::Undefined => match g.weak {
                // A weak external that searches no library takes its
                // default instead: `IMAGE_WEAK_EXTERN_SEARCH_NOLIBRARY`
                // (1), and `IMAGE_WEAK_EXTERN_SEARCH_ALIAS` (3), which
                // link.exe doesn't search for either, even for a name
                // other objects refer to plainly (clang-cl's `??_E`
                // destructors alias `??_G` so; Chromium's chrome.dll).
                Some((_, _, 1 | 3)) => false,
                _ => g.referenced_by != NONE || g.optional,
            },
            // (An /ALTERNATENAME's source is still looked for.)
            Def::Alias(_) => g.alternate,
            _ => false,
        }
    }

    /// Forgets what the libraries' walks looked up: for names pending
    /// again (not only those pending then and new ones).
    fn forget_lookups(&mut self) {
        for library in &mut self.libraries {
            library.looked_upto = 0;
            library.found.clear();
        }
    }

    /// Searches the libraries as `link.exe` does (see the module's
    /// documentation).
    fn search_libraries(&mut self) {
        let prefetch = Prefetch {
            state: std::sync::Mutex::new(PrefetchState::default()),
            work: std::sync::Condvar::new(),
            ready: std::sync::Condvar::new(),
        };
        let prefetch = &prefetch;
        std::thread::scope(|scope| {
            let mut helpers = Vec::new();
            self.search_with(prefetch, &mut || {
                if helpers.is_empty() {
                    // (Three at most: parsing a member is mostly its pages'
                    // first touches, and a process's faults are taken one
                    // at a time; more helpers spin in the kernel waiting
                    // for each other. chrome.dll on 32 threads: 31 helpers
                    // took 178.3 s of CPU in 14.48 s; 5, 174.6 in 14.26;
                    // 3, 171.8 in 14.18; 2, 172.3 in 14.27; 1, 171.0 in
                    // 15.03.)
                    const MOST_HELPERS: usize = 3;
                    let n = turbonop_par::threads().saturating_sub(1).min(MOST_HELPERS);
                    helpers.extend((0..n).map(|_| scope.spawn(move || prefetch.work())));
                }
            });
            prefetch.shut_down();
            for h in helpers {
                h.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
            }
        });
    }

    /// The search, its members parsed by `prefetch`'s helpers (started by
    /// `start` when a walk first needs them).
    fn search_with(&mut self, prefetch: &Prefetch, start: &mut dyn FnMut()) {
        loop {
            let mut loaded_any = false;
            // The command line's libraries in their order, then the default
            // libraries in the order objects named them (a library named
            // during the search joins the end).
            let mut position = 0;
            // (Sorted again only when a library is added: each addition, and
            // nothing else, changes the order, and counts.)
            let mut order: (u32, Vec<Searched>) = (u32::MAX, Vec::new());
            // (The files there were when the pending names were last cut to
            // those still wanted: only a file added since (or an alias, or
            // the load configuration, between rounds) makes one unwanted.)
            let mut cut_at_files = usize::MAX;
            loop {
                if order.0 != self.next_library_order {
                    order = (self.next_library_order, self.search_order());
                }
                let Some(&searched) = order.1.get(position) else {
                    break;
                };
                position += 1;
                let lib = match searched {
                    Searched::Library(lib) => lib,
                    // (Not opened if nothing is undefined any more; else
                    // the link ends there.)
                    Searched::Unopened(i) => {
                        if self.anything_undefined() {
                            self.errors.push(self.unopened[i].error.clone());
                            return;
                        }
                        continue;
                    }
                };
                if self.libraries[lib].unread.is_some() && self.anything_undefined() {
                    let library = &mut self.libraries[lib];
                    if let (Some(given), Some(reads)) =
                        (library.unread.take(), &self.config.found.reads)
                    {
                        reads.note(crate::reads::Read::DefaultLib {
                            given,
                            path: library.path.clone(),
                        });
                    }
                }
                // link.exe's walk: the undefined symbols in order, a member
                // loaded as soon as one is found (what it leaves undefined
                // joins the end of the list, and is reached in this walk).
                // Members are parsed ahead, on the other threads, while the
                // walk goes on: all the list needs now, then what each
                // parsed member's undefined symbols lead to in the library.
                if cut_at_files != self.files.len() {
                    cut_at_files = self.files.len();
                    let mut pending = std::mem::take(&mut self.pending);
                    pending.retain(|&g| Self::wanted(&self.globals[g as usize]));
                    self.pending = pending;
                }
                // (Searched for the first time, a name wanted (not only
                // one the link looks for itself, `_load_config_used`): its
                // machine, its first member's. Of another than the target's, it
                // isn't searched: LNK4272.)
                if self.libraries[lib].foreign.is_none()
                    && self
                        .pending
                        .iter()
                        .any(|&g| !self.globals[g as usize].optional)
                {
                    let library = &self.libraries[lib];
                    let at = library.path.display().to_string();
                    let m = library.archive.files().find_map(|m| {
                        member_bytes(&library.archive, &at, &m)
                            .ok()
                            .and_then(member_machine)
                    });
                    let foreign = match (self.config.machine, m) {
                        (Some(t), Some(m)) if !t.searches(m) => {
                            self.wrong_machine.push((crate::n32(lib), m));
                            true
                        }
                        _ => false,
                    };
                    self.libraries[lib].foreign = Some(foreign);
                }
                if self.libraries[lib].foreign == Some(true) {
                    continue;
                }
                // (Nothing named since its last walk, which left nothing to
                // load: this one would find what that one did, all loaded.)
                let library = &self.libraries[lib];
                if library.looked_upto != 0
                    && library.looked_upto as usize == self.globals.len()
                    && library.found.is_empty()
                {
                    self.walks_skipped += 1;
                    continue;
                }
                let waited = std::time::Instant::now();
                self.libraries[lib].index.get();
                self.t_index += waited.elapsed();
                self.walks += 1;
                // (A small library's first walk: its names found among the
                // link's, rather than every pending name looked for in it:
                // what it has of them is the same.)
                if self.libraries[lib].looked_upto == 0
                    && self.libraries[lib].index.built.len() * 4 < self.pending.len()
                {
                    let mut found: Vec<(u32, u64)> = self.libraries[lib]
                        .index
                        .built
                        .iter_hashed()
                        .filter_map(|(h, name, &m)| self.names.get_hashed(h, name).map(|g| (g, m)))
                        .collect();
                    self.walk_lookups += self.libraries[lib].index.built.len();
                    found.sort_unstable();
                    let library = &mut self.libraries[lib];
                    library.found = found;
                    library.looked_upto = crate::n32(self.globals.len());
                }
                // Each pending name's member, if the library has it: looked
                // up once (the walk takes them from here); not again for a
                // name its last walk looked up. (Not on other cores: a
                // library's walk is short, and threads started for each one
                // cost more than the lookups.)
                // (The pending names' members, where the library has them:
                // (position, member), by position. Those looked up by its
                // last walk are among `found`: when the names are in order,
                // as names joining the list are new ones, found there, not
                // each name looked for in it.)
                let members: Members = {
                    let library = &self.libraries[lib];
                    let (index, upto, found) =
                        (&library.index.built, library.looked_upto, &library.found);
                    let pending = &self.pending;
                    let mut hits: Vec<(u32, u64)> = Vec::new();
                    let cut = if pending.is_sorted_by(|a, b| a < b) {
                        let cut = pending.partition_point(|&g| g < upto);
                        let old = &pending[..cut];
                        hits.extend(found.iter().filter_map(|&(g, m)| {
                            old.binary_search(&g).ok().map(|p| (crate::n32(p), m))
                        }));
                        cut
                    } else {
                        hits.extend(pending.iter().enumerate().filter_map(|(p, &g)| {
                            (g < upto)
                                .then(|| found.binary_search_by_key(&g, |e| e.0).ok())
                                .flatten()
                                .map(|k| (crate::n32(p), found[k].1))
                        }));
                        0
                    };
                    let mut lookups = 0usize;
                    for (p, &g) in pending.iter().enumerate().skip(cut) {
                        if g < upto {
                            continue;
                        }
                        lookups += 1;
                        if let Some(&m) =
                            index.get_hashed(self.hashes[g as usize], self.globals[g as usize].name)
                        {
                            hits.push((crate::n32(p), m));
                        }
                    }
                    if cut == 0 {
                        hits.sort_unstable_by_key(|h| h.0);
                    }
                    self.walk_lookups += lookups;
                    Members {
                        hits,
                        upto: pending.len(),
                    }
                };
                let first: Vec<u64> = {
                    let library = &self.libraries[lib];
                    let mut seen = Set::default();
                    members
                        .hits
                        .iter()
                        .map(|h| h.1)
                        .filter(|m| !library.loaded.contains(m) && seen.insert(*m))
                        .collect()
                };
                if first.is_empty() {
                    // (Every pending name looked up, none of a member not
                    // loaded: none for the next walk.)
                    let library = &mut self.libraries[lib];
                    library.found.clear();
                    library.looked_upto = crate::n32(self.globals.len());
                    continue;
                }
                start();
                let library = &mut self.libraries[lib];
                let done = std::mem::take(&mut library.parsed);
                prefetch.begin(Session {
                    index: library.index.built.clone(),
                    archive: library.archive,
                    path: library.path.display().to_string().into(),
                    queue: first
                        .iter()
                        .filter(|m| !done.contains_key(m))
                        .copied()
                        .collect(),
                    requested: library
                        .loaded
                        .iter()
                        .chain(done.keys())
                        .chain(&first)
                        .copied()
                        .collect(),
                    started: done.keys().copied().collect(),
                    done,
                });
                let index = library.index.built.clone();
                let hits = self.walk(lib, &index, &members, prefetch, &mut loaded_any);
                self.libraries[lib].parsed = prefetch.end();
                // (What the walk found and didn't load, for the next one;
                // every name now looked up.)
                let library = &mut self.libraries[lib];
                let mut found: Vec<(u32, u64)> = hits
                    .into_iter()
                    .filter(|(_, m)| !library.loaded.contains(m))
                    .collect();
                found.sort_unstable();
                found.dedup_by_key(|e| e.0);
                library.found = found;
                library.looked_upto = crate::n32(self.globals.len());
            }
            if !loaded_any && !self.want_exports() && !self.resolve_aliases() {
                // Once nothing more is needed, link.exe looks for the load
                // configuration (a last round, if a library has it); with
                // /GL objects, once their code is generated. Only for an
                // image with a security cookie (`__security_cookie`
                // defined) or `/GUARD`, as link.exe looks: a DLL of
                // plain C code with /NOENTRY has none, from LIBCMT or not,
                // on x86 and x64.
                let cookie = self
                    .names
                    .get(&self.config.symbol(b"__security_cookie")[..])
                    .is_some_and(|g| self.globals[g as usize].def != Def::Undefined);
                if !self.load_config_wanted
                    && self.stand_ins.is_empty()
                    && (cookie || self.config.guarded())
                {
                    self.load_config_wanted = true;
                    let g = self.intern_symbol(b"_load_config_used");
                    let global = &mut self.globals[g as usize];
                    global.optional = true;
                    if global.def == Def::Undefined {
                        self.pending.push(g);
                        self.forget_lookups();
                        continue;
                    }
                }
                break;
            }
        }
    }

    /// One walk of library `lib` (its index `index`, taken out of it for
    /// the walk), its members parsed by `prefetch`. (`members`: the first
    /// pending names' members, looked up already.) Returns each name found
    /// in it, with its member (every pending name looked up).
    fn walk(
        &mut self,
        lib: usize,
        index: &turbonop_hash::Names<'static, u64>,
        members: &Members,
        prefetch: &Prefetch,
        loaded_any: &mut bool,
    ) -> Vec<(u32, u64)> {
        let mut logged = false;
        let mut hits = Vec::new();
        let mut next = 0;
        let mut i = 0;
        while i < self.pending.len() {
            // (Those looked up already: from one with a member to the next.
            // Then those the walk adds, looked up as it reaches them.)
            let found = if i < members.upto {
                match members.hits.get(next) {
                    Some(&(p, m)) => {
                        next += 1;
                        i = p as usize;
                        Some(m)
                    }
                    None => {
                        i = members.upto;
                        continue;
                    }
                }
            } else {
                let g = self.pending[i];
                self.walk_lookups += 1;
                index
                    .get_hashed(self.hashes[g as usize], self.globals[g as usize].name)
                    .copied()
            };
            let g = self.pending[i];
            i += 1;
            // (Looked up, wanted or not: the next walk knows it.)
            let Some(member) = found else {
                continue;
            };
            hits.push((g, member));
            if !Self::wanted(&self.globals[g as usize]) {
                continue;
            }
            if self.libraries[lib].loaded.contains(&member) {
                continue;
            }
            let start = std::time::Instant::now();
            let parsed = prefetch.get(member);
            self.t_members += start.elapsed();
            if self.config.verbose {
                if !logged {
                    self.log.push(format!(
                        "    Searching {}:",
                        self.libraries[lib].path.display()
                    ));
                    logged = true;
                }
                self.log.push(format!(
                    "      Found {}",
                    String::from_utf8_lossy(self.globals[g as usize].name)
                ));
            }
            self.libraries[lib].loaded.insert(member);
            self.libraries[lib].found_by.push((g, member));
            match parsed {
                Ok((name, kind)) => {
                    self.loading_from = Some(crate::n32(lib));
                    self.loading_member = Some(member);
                    self.add(name, kind);
                    self.loading_from = None;
                }
                Err(e) => self.errors.push(e),
            }
            *loaded_any = true;
        }
        hits
    }

    /// Makes the aliases that lead back to themselves undefined, as link.exe
    /// reports them: every alias left ends at something else.
    fn end_alias_cycles(&mut self) {
        let aliases = globals_where(&self.globals, |_, g| matches!(g.def, Def::Alias(_)));
        // (The aliases known to end.)
        let mut ends: Set<u32> = Set::default();
        for &start in &aliases {
            let mut path = Vec::new();
            let mut g = start;
            while let Def::Alias(target) = self.globals[g as usize].def {
                if ends.contains(&g) {
                    break;
                }
                if path.contains(&g) {
                    for g in path.drain(..) {
                        self.globals[g as usize].def = Def::Undefined;
                    }
                    break;
                }
                path.push(g);
                g = target;
            }
            ends.extend(path);
        }
    }

    /// Weak externals take their defaults; `/ALTERNATENAME`s their
    /// targets (for names still undefined, after the libraries were
    /// searched for them). A target becomes wanted itself (the libraries
    /// are searched for it next). Returns whether anything changed.
    fn resolve_aliases(&mut self) -> bool {
        let mut changed = false;
        for g in 0..self.globals.len() {
            if self.globals[g].def != Def::Undefined || self.globals[g].referenced_by == NONE {
                continue;
            }
            if let Some((file, default, _)) = self.globals[g].weak
                && let FileKind::Object {
                    globals, object, ..
                } = &self.files[file as usize].kind
            {
                let target = globals.get(default as usize).copied().unwrap_or(NONE);
                // (Not a default that is itself only an anti-dependency's
                // alias: link.exe doesn't follow such a chain, and the
                // name stays undefined.)
                let anti_chain = target != NONE && {
                    let t = &self.globals[target as usize];
                    matches!(t.def, Def::Undefined | Def::Alias(_))
                        && matches!(t.weak, Some((_, _, 4)))
                };
                if anti_chain {
                    continue;
                }
                if target != NONE && target != crate::n32(g) {
                    self.globals[g].def = Def::Alias(target);
                    changed = true;
                    if self.globals[target as usize].referenced_by == NONE {
                        self.globals[target as usize].referenced_by = file;
                    }
                } else if let Some(s) = object.symbols.get(default as usize)
                    && let SymbolKind::Local { section, value } = s.kind
                {
                    // A weak external whose default is a static symbol.
                    self.globals[g].def = Def::Section {
                        file,
                        section,
                        value,
                    };
                    changed = true;
                }
            }
        }
        // (Taken while read, not copied; given back after.)
        let alternates = std::mem::take(&mut self.config.alternate_names);
        loop {
            // Each undefined name an /ALTERNATENAME names (the first that
            // names it), logged in the directives' order, as link.exe logs
            // them.
            let mut taken: Vec<(u32, &str)> = Vec::new();
            let mut seen: Set<u32> = Set::default();
            for (from, to) in &alternates {
                let Some(g) = self.names.get(from.as_bytes()) else {
                    continue;
                };
                let global = &self.globals[g as usize];
                if global.def != Def::Undefined
                    || global.referenced_by == NONE
                    || from == to
                    || !seen.insert(g)
                {
                    continue;
                }
                // (Not to an anti-dependency's alias: link.exe leaves the
                // name undefined.)
                if let Some(t) = self.names.get(to.as_bytes()) {
                    let t = &self.globals[t as usize];
                    if matches!(t.def, Def::Undefined | Def::Alias(_))
                        && matches!(t.weak, Some((_, _, 4)))
                    {
                        continue;
                    }
                }
                if self.config.verbose {
                    self.log
                        .push(format!("    {from} -> {to} (/ALTERNATENAME)"));
                }
                taken.push((g, to));
            }
            if taken.is_empty() {
                break;
            }
            // The targets join the symbols in the order of the names they
            // stand for, not the directives': link.exe searches the
            // libraries for them in that order. (C++/WinRT names its
            // imports `WINRT_IMPL_X=X` in every object, all in one order,
            // and each object refers to some of them.)
            taken.sort_by_key(|&(g, _)| g);
            for (g, to) in taken {
                let by = self.globals[g as usize].referenced_by;
                let t = self.intern(Box::leak(to.as_bytes().to_vec().into_boxed_slice()));
                self.globals[g as usize].def = Def::Alias(t);
                self.globals[g as usize].alternate = true;
                if self.globals[t as usize].referenced_by == NONE {
                    self.globals[t as usize].referenced_by = by;
                    self.globals[t as usize].alias_only = true;
                }
            }
            changed = true;
        }
        self.config.alternate_names = alternates;
        changed
    }
}

/// A command-line input, read.
// (Nearly every input is an object: the others' room is nothing, and a box
// for each object would be an allocation.)
#[allow(clippy::large_enum_variant)]
enum Input {
    /// An object or import object, and its full path as shown (for
    /// LNK4042).
    Loaded(LoadedKind, String),
    /// A library (searched later), found here.
    Library(PathBuf),
    /// A compiled resource file.
    Resources(&'static [u8]),
}

/// What a loaded input is.
#[derive(Debug)]
pub enum LoadedKind {
    /// A COFF object.
    Object(Object),
    /// An import object.
    Import(ImportObject<'static>),
    /// A `/GL` object (the file it's in, if it is a command-line input).
    Il {
        /// Its bytes.
        data: &'static [u8],
        /// Its file, as found (a member's is its library's).
        path: Option<PathBuf>,
    },
}

/// The link's link-time code generation (`ltcg.rs`'s), which resolution
/// drives: each `/GL` object as it loads, then the code for them all.
pub trait Ltcg {
    /// Opens the `/GL` object `data`, at `offset` in `path` (a library's
    /// member is opened in its library), to be the link's file `place`:
    /// returns a COFF object to stand in for it while symbols are resolved.
    ///
    /// # Errors
    ///
    /// When the back end can't be loaded or can't read the object.
    fn open(
        &mut self,
        config: &Config,
        place: u32,
        path: &Path,
        offset: u64,
        data: &'static [u8],
    ) -> Result<&'static [u8], String>;

    /// Generates code for the `/GL` objects, from the link as resolved.
    ///
    /// # Errors
    ///
    /// When code generation fails.
    fn generate(&mut self, link: &LtcgView<'_>) -> Result<GeneratedCode, Vec<Diagnostic>>;
}

/// The code generated for the `/GL` objects ([`Ltcg::generate`]).
#[derive(Clone, Debug, Default)]
pub struct GeneratedCode {
    /// The COFF object.
    pub coff: &'static [u8],
    /// For each of its symbol records, the place (in `link.files`) of the
    /// `/GL` object its definition came from, or [`NONE`] (an empty list:
    /// none known).
    pub places: Vec<u32>,
    /// Its sections (by index, 0-based) whose address the back end says
    /// is taken: the data `/OPT:ICF` must keep apart. The rest of its
    /// read-only data may fold (an empty list: none known, none folds).
    pub address_taken: Vec<bool>,
}

/// The link as resolved before code generation, for [`Ltcg::generate`].
pub struct LtcgView<'a> {
    /// The files (the stand-ins are those [`Ltcg::open`] made).
    pub files: &'a [File],
    /// The globals.
    pub globals: &'a [Global],
    /// Each name's global.
    pub names: &'a crate::global_names::GlobalNames,
    /// The entry point's global.
    pub entry: Option<u32>,
    /// The configuration, the objects' directives in it.
    pub config: &'a Config,
}

/// The generated code's file name, as link.exe names it.
pub const LTCG_FILE: &str = "* CIL library *(* CIL module *)";

/// Library members parsed ahead of a walk, by helper threads that last the
/// whole search: those the walk will ask for, then what each one's
/// undefined symbols lead to in the library (most of which the walk then
/// loads). A walk never waits for the helpers but for a member one is
/// parsing.
struct Prefetch {
    state: std::sync::Mutex<PrefetchState>,
    /// Signalled when there's a member to parse, or the search is over.
    work: std::sync::Condvar,
    /// Signalled when a member is parsed.
    ready: std::sync::Condvar,
}

/// How many library members were parsed (for `/TIME`).
static PARSED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A parsed member (its name for messages, and what it is), or the error.
type Parsed = Result<(String, LoadedKind), Diagnostic>;

/// What [`Prefetch`]'s threads share.
#[derive(Default)]
struct PrefetchState {
    /// The walk going on, if any.
    session: Option<Session>,
    /// Which walk it is (a member parsed for an earlier one is dropped).
    generation: u64,
    /// Whether the search is over.
    over: bool,
}

/// One walk of a library, as [`Prefetch`] parses its members.
struct Session {
    index: std::sync::Arc<turbonop_hash::Names<'static, u64>>,
    archive: Archive<'static>,
    path: std::sync::Arc<str>,
    /// The members to parse, the walk's first.
    queue: std::collections::VecDeque<u64>,
    /// Every member queued, parsed or loaded.
    requested: Set<u64>,
    /// Every member a thread has started parsing (or that was parsed).
    started: Set<u64>,
    /// The members parsed and not yet taken.
    done: Map<u64, Parsed>,
}

impl Prefetch {
    fn lock(&self) -> std::sync::MutexGuard<'_, PrefetchState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Starts a walk.
    fn begin(&self, session: Session) {
        let mut st = self.lock();
        st.generation += 1;
        st.session = Some(session);
        drop(st);
        self.work.notify_all();
    }

    /// Ends the walk: what was parsed and not taken.
    fn end(&self) -> Map<u64, Parsed> {
        self.lock()
            .session
            .take()
            .map(|s| s.done)
            .unwrap_or_default()
    }

    /// Ends the search: the helpers stop.
    fn shut_down(&self) {
        self.lock().over = true;
        self.work.notify_all();
    }

    /// Parses the member at `offset` for walk `generation` (its library's
    /// `archive`, `path` and `index`), and queues the members its undefined
    /// symbols lead to.
    fn parse(
        &self,
        offset: u64,
        generation: u64,
        archive: Archive<'static>,
        path: &str,
        index: &turbonop_hash::Names<'static, u64>,
    ) {
        PARSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let parsed = match archive.member_at_offset(offset) {
            None => Err(Diagnostic::error(
                Code::UNKNOWN_FILE_KIND,
                format!("no member at offset {offset:#x}"),
            )
            .about(path)),
            Some(m) => {
                let name = format!("{path}({})", String::from_utf8_lossy(&m.name));
                member_bytes(&archive, path, &m)
                    .and_then(|data| load(data, &name))
                    .map(|k| (name, k))
            }
        };
        let mut next = Vec::new();
        if let Ok((_, LoadedKind::Object(object))) = &parsed {
            let externals = object.symbols.iter().filter(|s| s.is_external());
            for (sym, &hash) in externals.zip(&object.hashes) {
                // (Not for a weak external that searches no library.)
                if matches!(
                    sym.kind,
                    SymbolKind::Undefined | SymbolKind::Weak { search: 2 | 4, .. }
                ) && let Some(&m) = index.get_hashed(hash, sym.name(object))
                {
                    next.push(m);
                }
            }
        }
        let mut st = self.lock();
        if st.generation != generation {
            return;
        }
        let Some(session) = st.session.as_mut() else {
            return;
        };
        let mut queued = false;
        for m in next {
            if session.requested.insert(m) {
                session.queue.push_back(m);
                queued = true;
            }
        }
        session.done.insert(offset, parsed);
        drop(st);
        self.ready.notify_all();
        if queued {
            self.work.notify_all();
        }
    }

    /// A helper thread: parses what's queued until the search is over.
    fn work(&self) {
        loop {
            let mut st = self.lock();
            let job = loop {
                if st.over {
                    return;
                }
                let generation = st.generation;
                if let Some(session) = st.session.as_mut() {
                    let mut job = None;
                    while let Some(m) = session.queue.pop_front() {
                        if session.started.insert(m) {
                            job = Some((
                                m,
                                generation,
                                session.archive,
                                session.path.clone(),
                                session.index.clone(),
                            ));
                            break;
                        }
                    }
                    if let Some(job) = job {
                        break job;
                    }
                }
                st = self
                    .work
                    .wait(st)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            };
            drop(st);
            let (offset, generation, archive, path, index) = job;
            self.parse(offset, generation, archive, &path, &index);
        }
    }

    /// The member at `offset`, parsed: taken from what's done, parsed here
    /// if no thread has started it, or waited for.
    fn get(&self, offset: u64) -> Parsed {
        let mut st = self.lock();
        loop {
            let generation = st.generation;
            let Some(session) = st.session.as_mut() else {
                return Err(Diagnostic::error(
                    Code::UNKNOWN_FILE_KIND,
                    format!("no walk going on for the member at {offset:#x}"),
                ));
            };
            if let Some(p) = session.done.remove(&offset) {
                return p;
            }
            session.requested.insert(offset);
            if session.started.insert(offset) {
                let (archive, path, index) =
                    (session.archive, session.path.clone(), session.index.clone());
                drop(st);
                self.parse(offset, generation, archive, &path, &index);
                st = self.lock();
                continue;
            }
            st = self
                .ready
                .wait(st)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// Whether section `section` of `object` is kept, and the sections it is
/// associated with, as `kept` has them so far.
fn parents_kept(object: &Object, kept: &[bool], section: u32) -> bool {
    let mut s = section as usize;
    // (As many steps as there are sections: associations may go in circles.)
    for _ in 0..object.sections.len() {
        if !kept[s] {
            return false;
        }
        match object.sections[s].comdat {
            Some(Selection::Associative(parent)) => s = parent as usize,
            _ => return true,
        }
    }
    true
}

/// Which of `object`'s sections are in the link, given `kept`, which of them
/// resolution kept: that says nothing of those associated with a COMDAT
/// another object's copy won over, which went with it.
pub fn sections_kept(object: &Object, kept: &[bool]) -> Vec<bool> {
    (0..crate::n32(kept.len()))
        .map(|s| parents_kept(object, kept, s))
        .collect()
}

/// How many of an object's names [`GlobalNames::warm`] touches at a time
/// (in the cache, still, when they're looked up).
///
/// [`GlobalNames::warm`]: crate::global_names::GlobalNames::warm
const WARM_RUN: usize = 128;

/// Reads an object or import object.
fn load(data: &'static [u8], name: &str) -> Result<LoadedKind, Diagnostic> {
    let corrupt = |m: String| Diagnostic::error(Code::UNKNOWN_FILE_KIND, m).about(name);
    match identify(data) {
        InputKind::Import => ImportObject::parse(data)
            .map(LoadedKind::Import)
            .map_err(|e| corrupt(format!("invalid import object: {e}"))),
        InputKind::Object => Object::parse(data)
            .map(LoadedKind::Object)
            .map_err(|e| Diagnostic::error(e.code, e.message).about(name)),
        InputKind::Ltcg => Ok(LoadedKind::Il { data, path: None }),
        _ => Err(corrupt(
            "not a file of a known kind, or a damaged one".to_owned(),
        )),
    }
}

/// A library name's stem: lower case, without `.lib`.
fn lib_stem(name: &str) -> String {
    let key = name.to_ascii_lowercase();
    key.strip_suffix(".lib").unwrap_or(&key).to_owned()
}

/// A library `name` as link.exe shows it: with `.lib`, if it has no
/// extension.
fn with_lib(name: &str) -> String {
    if Path::new(name).extension().is_some() {
        name.to_owned()
    } else {
        format!("{name}.lib")
    }
}

/// Whether `errors` has a fatal one (link.exe's LNK1xxx), at which the link
/// ends: nothing after the first of them is said.
fn end_at_fatal(errors: &mut Vec<Diagnostic>) -> bool {
    let first = errors.iter().position(Diagnostic::is_fatal);
    if let Some(at) = first {
        errors.truncate(at + 1);
    }
    first.is_some()
}

/// A library an object's `/DISALLOWLIB` says the link shouldn't use.
struct Disallowed {
    /// Its name's stem ([`lib_stem`]).
    stem: String,
    /// Its name as written.
    given: String,
    /// The object that says so.
    by: String,
    /// Whether the library was named (as a default library) only after the
    /// object said so: the warning is then about the object.
    named_after: bool,
}

/// The symbols the linker defines, for objects that refer to them.
const SYNTHETIC: &[&[u8]] = &[
    b"__guard_fids_count",
    b"__guard_fids_table",
    b"__guard_flags",
    b"__guard_iat_count",
    b"__guard_iat_table",
    b"__guard_longjmp_count",
    b"__guard_longjmp_table",
    b"__guard_eh_cont_count",
    b"__guard_eh_cont_table",
    b"__enclave_config",
    b"__dynamic_value_reloc_table",
    b"__CHPEMetadata",
];

/// Loads the inputs and resolves their symbols.
pub fn resolve(config: Config, errors: &mut Vec<Diagnostic>) -> Option<Resolved> {
    resolve_with(config, None, errors)
}

/// Loads the inputs and resolves their symbols, `/GL` objects' code
/// generated by `ltcg` (without it, a `/GL` object is an error).
pub fn resolve_with(
    config: Config,
    ltcg: Option<Box<dyn Ltcg>>,
    errors: &mut Vec<Diagnostic>,
) -> Option<Resolved> {
    let lib_env = library_directories();
    let mut l = Linker {
        config,
        directives: crate::directives::Directives::default(),
        command_line_wants: Vec::new(),
        exports: wanted::ExportSearch::default(),
        section_attributes: Map::default(),
        files: Vec::new(),
        globals: Vec::new(),
        commons: Vec::new(),
        names: crate::global_names::GlobalNames::default(),
        hashes: Vec::new(),
        libraries: Vec::new(),
        library_paths: Set::default(),
        next_library_order: 0,
        unopened: Vec::new(),
        whole_taken: Vec::new(),
        default_libs_seen: Set::default(),
        default_lib_names: Map::default(),
        errors: Vec::new(),
        lib_env,
        log: Vec::new(),
        pending: Vec::new(),
        load_config_wanted: false,
        loading_from: None,
        loading_member: None,
        warm: None,
        delay_helper_wanted: false,
        resources: Vec::new(),
        ltcg,
        stand_ins: Vec::new(),
        generated: false,
        ltcg_objects: Vec::new(),
        ltcg_join: 0,
        export_object_at: 0,
        ltcg_origins: Vec::new(),
        ltcg_address_taken: Vec::new(),
        t_index: std::time::Duration::ZERO,
        t_members: std::time::Duration::ZERO,
        walks: 0,
        walks_skipped: 0,
        walk_lookups: 0,
        t_add: std::time::Duration::ZERO,
        mismatch_keys: Map::default(),
        disallowed: Vec::new(),
        mismatches: 0,
        forced: false,
        wrong_machine: Vec::new(),
    };
    // (A PDB's: its objects' type and symbol records touched as they load,
    // while resolution leaves most processors idle. On 2 threads: faults
    // on more contend in the kernel, with resolution's own too; chrome.dll
    // took 246 s of CPU with 8, 240 with 4, 234 with 2, 242 with 1.)
    if l.config.debug != crate::config::Debug::None {
        l.warm = Some(crate::warm::Warm::start(2));
    }
    let mut times = Vec::new();
    let mut lap = std::time::Instant::now();
    // The command line's inputs: objects are read in parallel, then added
    // in order; libraries are searched later, in their order.
    let inputs = l.config.inputs.clone();
    let (lib_paths, lib_env) = (&l.config.lib_paths, &l.lib_env);
    let read = turbonop_par::map_balanced(&inputs, 1, |path| {
        let p = find_input(path, lib_paths, lib_env);
        let data = map(&p).map_err(|_| {
            Diagnostic::error(
                Code::CANNOT_OPEN_INPUT,
                format!("cannot open input file '{path}'"),
            )
        })?;
        let opened = p.clone();
        let input = match identify(data) {
            InputKind::Library => Input::Library(p),
            InputKind::Resources => Input::Resources(data),
            _ => {
                // (Its full path here, on every core: a call to the
                // file system each.)
                let full = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                let shown = full.display().to_string();
                let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown).to_owned();
                Input::Loaded(
                    match load(data, path)? {
                        LoadedKind::Il { data, .. } => LoadedKind::Il {
                            data,
                            path: Some(p),
                        },
                        kind => kind,
                    },
                    shown,
                )
            }
        };
        Ok((opened, input))
    });
    let objects_read = lap.elapsed();
    // (Room for the objects' names at once, rather than growing to it: a
    // bound, from their external symbols, that touches no memory.)
    let externals: usize = read
        .iter()
        .map(|r| match r {
            Ok((_, Input::Loaded(LoadedKind::Object(o), _))) => o.hashes.len(),
            _ => 0,
        })
        .sum();
    l.globals.reserve(externals);
    l.hashes.reserve(externals);
    l.names.reserve(externals);
    l.pending.reserve(externals);
    // The target machine, if /MACHINE doesn't give it: the first object's
    // (or import's), which decides how the linker's own names are
    // decorated (x86's `___ImageBase`).
    if l.config.machine.is_none() {
        l.config.machine = read
            .iter()
            .find_map(|r| match r {
                Ok((_, Input::Loaded(LoadedKind::Object(o), _))) => Some(o.machine),
                Ok((_, Input::Loaded(LoadedKind::Import(i), _))) => Some(i.machine),
                _ => None,
            })
            // (ARM64EC's alone is an error, said when it's added.)
            .filter(|&m| {
                m != turbonop_coff::Machine::UNKNOWN && m != turbonop_coff::Machine::ARM64EC
            })
            .and_then(crate::config::Machine::of_coff);
    }
    // `/SUBSYSTEM`'s version too low for that machine: LNK4010, the default
    // assumed, whatever else is wrong.
    if let Some(m) = l.config.settle_subsystem_version() {
        l.errors
            .push(Diagnostic::warning(Code::BAD_SUBSYSTEM_VERSION, m));
    }
    // (Where link.exe refuses an option the machine rules out: once the
    // first object says the machine, before the inputs after it.)
    let first_object = read
        .iter()
        .find(|r| !matches!(r, Ok((_, Input::Library(_) | Input::Resources(_)))));
    if matches!(first_object, Some(Ok(_)))
        && let Some(refused) = crate::loading::refused_option(&l.config)
    {
        errors.append(&mut l.errors);
        errors.push(refused);
        return None;
    }
    let image_base = l.intern_symbol(b"__ImageBase");
    l.globals[image_base as usize].def = Def::Synthetic(Synthetic::ImageBase);
    let volatile = l.intern_symbol(b"__volatile_metadata");
    l.globals[volatile as usize].def = Def::Synthetic(Synthetic::VolatileMetadata);
    // What the linker defines when nothing else does (after the libraries
    // were searched: a library's definition wins, as the CRT's of
    // __guard_xfg_check_icall_fptr).
    for &name in SYNTHETIC {
        let g = l.intern_symbol(name);
        l.globals[g as usize].optional = true;
    }
    // x86's SafeSEH table and its count (the load configuration's), which
    // the layout makes (named alike on every machine: `___safe_se_...`).
    if l.config.target_machine().is_x86() {
        for (name, what) in [
            (&b"___safe_se_handler_table"[..], Synthetic::SafeSehTable),
            (b"___safe_se_handler_count", Synthetic::SafeSehCount),
        ] {
            let g = l.intern(name);
            l.globals[g as usize].def = Def::Synthetic(what);
        }
    }
    // The command line's default libraries, searched before those the objects
    // name.
    for lib in l.config.default_libs.clone() {
        l.add_default_lib(&lib);
    }
    l.name_command_line_wants();
    let options_whole_archive = l.config.whole_archive.len();
    // An object named twice is taken once (link.exe's LNK4042).
    let mut objects_seen: Set<String> = Set::default();
    for (path, r) in inputs.iter().zip(read) {
        // (Noted for a repro case, in the command line's order, as found.)
        let r = r.map(|(opened, input)| {
            let found = opened.display().to_string();
            if let Some(reads) = &l.config.found.reads {
                reads.note(crate::reads::Read::Input { path: opened });
            }
            (found, input)
        });
        match r {
            Ok((found, Input::Loaded(kind, shown))) => {
                if !objects_seen.insert(shown.to_ascii_lowercase()) {
                    l.errors.push(
                        Diagnostic::warning(Code::OBJECT_TWICE, "given more than once; taken once")
                            .about_as_given(&found),
                    );
                    continue;
                }
                l.add(path.clone(), kind);
            }
            Ok((_, Input::Library(p))) => {
                if let Some(lib) = l.add_library(p)
                    && l.whole(path, lib)
                {
                    l.load_whole(lib);
                }
            }
            Ok((_, Input::Resources(data))) => l.resources.push((path.clone(), data)),
            Err(e) => l.errors.push(e),
        }
    }
    // A `/WHOLEARCHIVE` an object's directive gave: all of the libraries
    // given, those read before it too.
    let whole_archive = l.config.whole_archive.clone();
    if whole_archive[options_whole_archive..].contains(&None) {
        for lib in 0..l.libraries.len() {
            if l.libraries[lib].default.is_none() {
                l.load_whole(lib);
            }
        }
    }
    // A `/WHOLEARCHIVE:lib` no input is: one, after them.
    l.whole_taken.resize(whole_archive.len(), None);
    for (k, w) in whole_archive.into_iter().enumerate() {
        let Some(w) = w else { continue };
        if l.whole_taken[k].is_some() {
            continue;
        }
        match l.find_library(&w) {
            Some(p) => {
                if let Some(reads) = &l.config.found.reads {
                    reads.note(crate::reads::Read::WholeArchive {
                        given: w.clone(),
                        path: p.clone(),
                    });
                }
                if let Some(lib) = l.add_library(p) {
                    l.load_whole(lib);
                }
            }
            // (link.exe's LNK1356, the name with `.lib` if it has no
            // extension.)
            None => {
                l.errors.push(Diagnostic::error(
                    Code::WHOLE_ARCHIVE_NOT_FOUND,
                    format!(
                        "/WHOLEARCHIVE names `{}', which isn't among the libraries",
                        with_lib(&w)
                    ),
                ));
            }
        }
    }
    // An input that can't be read stops the link there (link.exe's errors
    // LNK1xxx are fatal).
    if end_at_fatal(&mut l.errors) {
        errors.append(&mut l.errors);
        return None;
    }
    times.push(("  inputs (objects read, added)", lap.elapsed()));
    times.push(("    of which: objects read", objects_read));
    lap = std::time::Instant::now();
    if let Some(refused) =
        crate::hot_patch::refused(&l.config).or_else(|| crate::loading::refused_exports(&l.config))
    {
        errors.append(&mut l.errors);
        errors.push(refused);
        return None;
    }
    // (A WDM driver is a native image, whatever it defines.)
    if l.config.driver.is_some_and(|d| d.wdm) {
        let native = crate::config::Subsystem::Native;
        l.config.subsystem.get_or_insert(native);
    }
    // The entry point and the /INCLUDEs are wanted before the libraries
    // are searched.
    let mut mains = Mains::named(&l, false);
    let mut entry_name = match entry_point(&mut l, mains) {
        Ok(name) => name,
        Err(e) => {
            l.errors.push(e);
            errors.append(&mut l.errors);
            return None;
        }
    };
    let mut entry = entry_name
        .clone()
        .map(|n| l.intern(Box::leak(n.into_bytes().into_boxed_slice())));
    l.want_named(entry);

    times.push(("  libraries' indexes", lap.elapsed()));
    lap = std::time::Instant::now();
    l.search_libraries();
    // (Nothing the objects name says what starts the program: what the
    // libraries' members name may. A DLL's is for Windows then.)
    if l.config.subsystem.is_none() && !l.config.dll && mains.subsystem().is_none() {
        mains = Mains::named(&l, true);
        // (Never an error: only a subsystem that's given has one.)
        let found = entry_point(&mut l, mains).unwrap_or_default();
        if entry_name.is_none()
            && let Some(name) = found
        {
            let g = l.intern(Box::leak(name.clone().into_bytes().into_boxed_slice()));
            entry_name = Some(name);
            entry = Some(g);
            l.want_for_command_line(g);
            l.command_line_wants.push(g);
            l.search_libraries();
        }
    }
    let no_code_generation = l.stand_ins.is_empty() && l.config.ltcg;
    if !l.stand_ins.is_empty() && !end_at_fatal(&mut l.errors) {
        times.push(("  library search (before code generation)", lap.elapsed()));
        lap = std::time::Instant::now();
        // (Matched first: what only it refers to is generated. One that is
        // ambiguous is said after, as without code generation.)
        if let Some(Ok(Some(matched))) = entry.map(|g| l.match_entry(g)) {
            entry = Some(matched);
        }
        if !l.ends_before_code(entry) {
            l.generate_code(entry);
        }
        times.push(("  code generation, and the search after it", lap.elapsed()));
        lap = std::time::Instant::now();
    }
    // A member that can't be read (corrupt, or a thin library's file gone)
    // stops the link there, as an input does: link.exe's LNK1xxx are fatal,
    // so no LNK2019 follows for what it would have defined.
    if end_at_fatal(&mut l.errors) {
        errors.append(&mut l.errors);
        return None;
    }
    match entry.map_or(Ok(None), |g| l.match_entry(g)) {
        Ok(None) => {}
        Ok(matched) => entry = matched,
        Err(mut ambiguous) => {
            l.errors.append(&mut ambiguous);
            errors.append(&mut l.errors);
            return None;
        }
    }
    l.drop_late_exports();
    for &name in SYNTHETIC {
        if let Some(g) = l.names.get(&l.config.symbol(name)[..])
            && l.globals[g as usize].def == Def::Undefined
        {
            // (With /GUARD's kinds, the flags, and the tables the layout
            // builds.)
            let guard = GuardSymbol::of(name).filter(|symbol| {
                l.config.guard_tables() || (l.config.guarded() && *symbol == GuardSymbol::Flags)
            });
            l.globals[g as usize].def =
                Def::Synthetic(guard.map_or(Synthetic::Zero, Synthetic::Guard));
        }
    }
    // __guard_flags without /GUARD: "instrumented" (0x100) if an
    // object was compiled for it, as link.exe sets it.
    if !l.config.guarded()
        && let Some(g) = l.names.get(&l.config.symbol(b"__guard_flags")[..])
        && l.globals[g as usize].def == Def::Synthetic(Synthetic::Zero)
        && crate::resolve::instrumented(&l.config, &l.files)
    {
        l.globals[g as usize].def = Def::Synthetic(Synthetic::Instrumented);
    }
    times.push(("  library search", lap.elapsed()));
    times.push(("    of which: indexes", l.t_index));
    times.push(("    of which: members parsed", l.t_members));
    if l.config.time {
        crate::tell(&format!(
            "turbonop-link:     library members: {} parsed, {} loaded; {} libraries, {} walks ({} skipped), {} names looked up",
            PARSED.load(std::sync::atomic::Ordering::Relaxed),
            l.libraries.iter().map(|b| b.loaded.len()).sum::<usize>(),
            l.libraries.len(),
            l.walks,
            l.walks_skipped,
            l.walk_lookups
        ));
    }
    times.push(("  (all files' symbols added)", l.t_add));

    // `__imp_x` still undefined while `x` is defined: link.exe points it
    // at `x` (a pointer it adds), with a warning (LNK4217 if a function
    // refers to it, LNK4286 if not). (An `x` that is a weak external no
    // one else refers to takes its default for this.)
    let undefined = |l: &Linker| {
        globals_where(&l.globals, |_, g| {
            g.def == Def::Undefined && g.referenced_by != NONE
        })
    };
    let mut still_undefined = undefined(&l);
    let mut wanted_weak = false;
    for &g in &still_undefined {
        let global = &l.globals[g as usize];
        let by = global.referenced_by;
        if let Some(x) = global.name.strip_prefix(b"__imp_")
            && let Some(t) = l.names.get(x)
        {
            let t = &mut l.globals[t as usize];
            if t.def == Def::Undefined && t.weak.is_some() && t.referenced_by == NONE {
                t.referenced_by = by;
                wanted_weak = true;
            }
        }
    }
    if wanted_weak {
        l.resolve_aliases();
        still_undefined = undefined(&l);
    }
    for g in still_undefined {
        let global = &l.globals[g as usize];
        let Some(x) = global.name.strip_prefix(b"__imp_") else {
            continue;
        };
        let Some(t) = l.names.get(x) else {
            continue;
        };
        // (Through aliases, to what defines it.)
        let d = definition(&l.globals, t);
        if matches!(l.globals[d as usize].def, Def::Undefined | Def::Alias(_)) {
            continue;
        }
        let by = global.referenced_by;
        l.globals[g as usize].def = Def::LocalImport(t);
        let definer = match l.globals[d as usize].def {
            Def::Section { file, .. } | Def::Common { file, .. } => {
                l.files.get(file as usize).map(|f| shown_name(&f.name))
            }
            _ => None,
        };
        let user_name = l
            .files
            .get(by as usize)
            .map(|f| f.name.clone())
            .unwrap_or_default();
        let user = shown_name(&user_name);
        let x = String::from_utf8_lossy(x).into_owned();
        let defined = definer.map_or_else(String::new, |d| format!(" defined in '{d}'"));
        let warning = match referring_function(&l, by, g) {
            Some(f) => Diagnostic::warning(
                Code::LOCAL_SYMBOL_IMPORTED_IN_FUNCTION,
                format!(
                    "'{x}'{defined} is in this image, yet '{user}' imports it, in function '{f}'"
                ),
            ),
            None => Diagnostic::warning(
                Code::LOCAL_SYMBOL_IMPORTED,
                format!("'{x}'{defined} is in this image, yet imported by '{user}'"),
            ),
        };
        // (About the link, as link.exe says it; not in an incremental
        // link, whose imports go through its table anyway.)
        if !l.config.link_exe_incremental() {
            l.errors.push(warning);
        }
    }

    // A /DELAYLOAD DLL nothing imports from: link.exe's warning (by the
    // name an import is delay-loaded by: its archive member's).
    for dll in &l.config.delay_load {
        let imported = l.files.iter().any(|f| match &f.kind {
            FileKind::Import { import, .. } => {
                let by = match f.library.and_then(|_| member_name(&f.name)) {
                    Some(member) => member.as_bytes(),
                    None => import.dll,
                };
                by.eq_ignore_ascii_case(dll.as_bytes())
            }
            FileKind::Object { .. } => false,
        });
        if !imported {
            l.errors.push(Diagnostic::warning(
                Code::DELAY_LOAD_UNUSED,
                format!("/DELAYLOAD:{dll} has no effect: nothing is imported from {dll}"),
            ));
        }
    }

    // (A file of another machine ends the link there, as link.exe's.)
    if l.errors.iter().any(|e| e.code == Some(Code::OTHER_MACHINE)) {
        errors.append(&mut l.errors);
        return None;
    }
    // link.exe's exports pass, after the inputs are loaded: the command
    // line's exports' messages, then each object's directives', to the
    // first fatal one (which ends the link); then, once no export's
    // symbol is unresolved (below), LNK4216 for an export named for the
    // entry point.
    for e in std::mem::take(&mut l.config.unsaid.exports) {
        let fatal = e.is_fatal();
        l.errors.push(e);
        if fatal {
            errors.append(&mut l.errors);
            return None;
        }
    }
    let mut no_subsystem = None;
    let exported_entry = entry_name
        .as_ref()
        .filter(|entry| l.config.exports.iter().any(|e| e.name == **entry));
    // Without /SUBSYSTEM, link.exe's inference: what the link names
    // (main or wmain: the console; WinMain or wWinMain: Windows), then a
    // DLL's (Windows, entry point or not); an EXE's can't be inferred.
    if l.config.subsystem.is_none() {
        let windows_dll = (l.config.dll).then_some(crate::config::Subsystem::Windows);
        l.config.subsystem = mains.subsystem().or(windows_dll);
        // (Without /ENTRY, it's the entry point that isn't known.)
        if l.config.subsystem.is_none() {
            no_subsystem = Some(if l.config.entry == Entry::Inferred {
                no_entry_point()
            } else {
                Diagnostic::error(
                    Code::UNKNOWN_SUBSYSTEM,
                    "can't tell the subsystem: give /SUBSYSTEM",
                )
            });
        }
    }

    // What is still undefined, an alias of something undefined included: a
    // weak external is said besides its default, and an /ALTERNATENAME's
    // source instead of its target (unless something refers to that too).
    l.end_alias_cycles();
    let mut forced = l.forced;
    let mut unresolved = Vec::new();
    // (Where each export came from, by its symbol: an option's or the
    // .def file's, unresolved, ends the link before the objects' symbols
    // are said (about the link, or the .def file; LNK1120 about the import
    // library), as link.exe builds its exports first; a directive's is
    // about the export object, `<out>.exp`.)
    #[derive(Clone, Copy, PartialEq)]
    enum ExportFrom {
        Options,
        Def,
        Directive,
    }
    let output = crate::output_paths::output_path(&l.config);
    // (The .def file as given, as link.exe names it.)
    let def_name = l.config.def.as_ref().map(|d| d.display().to_string());
    // (The .def file's and the options' exports said first, one line for
    // each export whose symbol is undefined, by the exports' names, as
    // link.exe, even with /FORCE.)
    let mut export_from: Map<&[u8], ExportFrom> = Map::default();
    let mut early: Vec<(&str, Diagnostic)> = Vec::new();
    let mut late: Vec<&str> = Vec::new();
    let options_end = l.config.def_file.exports + l.config.found.option_exports;
    for (k, e) in l.config.exports.iter().enumerate() {
        let target = crate::exports::given(e);
        // (A decorated name, `f@4`, `?f@@YAXXZ`, unresolved, is about the
        // export object, as a directive's: `late`, below.)
        let from = if k < l.config.def_file.exports {
            ExportFrom::Def
        } else if k < options_end {
            ExportFrom::Options
        } else {
            ExportFrom::Directive
        };
        // (Not the name of one found as another: if an object refers to that
        // too, it's the object's.)
        if e.symbol.as_deref().is_none_or(|s| s == target) {
            export_from.entry(target.as_bytes()).or_insert(from);
        }
        if from == ExportFrom::Directive {
            continue;
        }
        // (A forwarder was only looked up: nothing defines its name here.)
        let forwarded = crate::exports::forwarded_symbol(e);
        // (By the symbol it was found as, if any: x86's `_f` for `f`.)
        let symbol = forwarded.unwrap_or(crate::exports::target(e));
        let undefined = l.exports.is_missing(k)
            || forwarded.is_none()
                && l.names
                    .get(symbol.as_bytes())
                    .is_none_or(|g| ends_undefined(&l.globals, &l.globals[g as usize]));
        // (A name with an `@` (decorated, as link.exe takes it) is left to
        // the export object, which refers to it: said with the objects'
        // unresolved symbols, below.)
        // (Only these does /FORCE:UNRESOLVED let through, as link.exe:
        // exported with no address.)
        if undefined && crate::exports::decorated(symbol) {
            late.push(symbol);
            continue;
        }
        if undefined {
            let error = Diagnostic::error(
                Code::UNDEFINED_SYMBOL,
                format!("undefined symbol {}", shown_symbol(symbol)),
            );
            early.push((
                &e.name,
                match (&def_name, from) {
                    (Some(d), ExportFrom::Def) => error.about(d),
                    _ => error,
                },
            ));
        }
    }
    early.sort_by(|a, b| a.0.cmp(b.0));
    let mut early: Vec<Diagnostic> = early.into_iter().map(|(_, e)| e).collect();
    let exp_name = output
        .as_ref()
        .and_then(|o| o.file_stem())
        .map(|s| format!("{}.exp", s.to_string_lossy()));
    let reported = globals_where(&l.globals, |_, g| {
        g.referenced_by != NONE && !g.optional && !g.alias_only && ends_undefined(&l.globals, g)
    });
    // (An entry point that's undefined ends the link whatever /FORCE says,
    // as link.exe has it: no image could start.)
    if entry.is_some_and(|entry| reported.contains(&entry)) {
        l.config.force_unresolved = false;
    }
    // (Each other object that refers to an unresolved symbol, in the
    // objects' order: LNK2001 about it, after the symbol's first line, as
    // link.exe's. Found in one pass, only when something is unresolved.)
    // (What the command line wants first, in its order: each object that
    // refers to it LNK2001, or the link if none does; then the rest.)
    let wanted: Set<u32> = l.command_line_wants.iter().copied().collect();
    let is_reported: Set<u32> = reported.iter().copied().collect();
    let mut order: Vec<u32> = (l.command_line_wants.iter().copied())
        .filter(|g| is_reported.contains(g))
        .chain(reported.iter().copied().filter(|g| !wanted.contains(g)))
        .collect();
    // (An entry point no option names is said last.)
    if l.config.entry == Entry::Inferred
        && let Some(at) = order.iter().position(|&g| Some(g) == entry)
    {
        order[at..].rotate_left(1);
    }
    // (Each symbol's hint, after its lines.)
    let hints = hints::Hints::of(
        &l,
        (reported.iter().map(|&g| l.globals[g as usize].name))
            .chain(late.iter().map(|symbol| symbol.as_bytes())),
    );
    let mut hint_lines = 0;
    let mut also: Map<u32, Vec<u32>> = Map::default();
    // (Those lines: LNK1120 counts symbols.)
    let mut also_lines = 0;
    if !reported.is_empty() {
        for (k, f) in l.files.iter().enumerate() {
            if let FileKind::Object { globals, .. } = &f.kind {
                for &i in globals {
                    if is_reported.contains(&i)
                        && (wanted.contains(&i)
                            || l.globals[i as usize].referenced_by != crate::n32(k))
                    {
                        let files = also.entry(i).or_default();
                        if files.last() != Some(&crate::n32(k)) {
                            files.push(crate::n32(k));
                        }
                    }
                }
            }
        }
    }
    for i in order {
        let g = &l.globals[i as usize];
        let symbol = shown_symbol(&String::from_utf8_lossy(g.name));
        // LNK2019 if a function refers to it (named as link.exe names
        // it), LNK2001 if not; about the file that refers to it, or
        // the link (an /INCLUDE, the entry point).
        // (Never with `/GL` objects whose code wasn't generated.)
        let by = l.stand_ins.is_empty().then_some(g.referenced_by);
        let (code, message) = match by.and_then(|by| referring_function(&l, by, i)) {
            Some(f) => (
                Code::UNDEFINED_SYMBOL_IN_FUNCTION,
                format!("undefined symbol {symbol}, used by function {f}"),
            ),
            None => (Code::UNDEFINED_SYMBOL, format!("undefined symbol {symbol}")),
        };
        // (With /FORCE, reported and linked to the image base, as
        // link.exe does: not fatal.)
        forced |= l.config.force_unresolved;
        let mut e = Diagnostic::error(code, message).forced_if(l.config.force_unresolved);
        let mut hint = |unresolved: &mut Vec<Diagnostic>| {
            let hint = hints.lines(g.name);
            hint_lines += hint.len();
            unresolved.extend(hint);
        };
        match export_from.get(g.name).copied() {
            // (Said above.)
            Some(ExportFrom::Options | ExportFrom::Def)
                if !l.config.force_unresolved || late.iter().any(|s| s.as_bytes() == g.name) =>
            {
                continue;
            }
            Some(ExportFrom::Directive) => {
                e.source.clone_from(&exp_name);
                unresolved.push(e);
                hint(&mut unresolved);
                continue;
            }
            _ => {}
        }
        let lnk2001 = || {
            let message = format!("undefined symbol {symbol}");
            if l.config.force_unresolved {
                Diagnostic::warning(Code::UNDEFINED_SYMBOL, message)
            } else {
                Diagnostic::error(Code::UNDEFINED_SYMBOL, message)
            }
        };
        let referrers = also.get(&i).map_or(&[][..], Vec::as_slice);
        if wanted.contains(&i) {
            // (What the command line wants: each object's line, or, if
            // none refers to it, the object's whose directive wants it,
            // or the link's.)
            if g.name.starts_with(PRECOMPILED_HEADER) {
                unresolved.push(precompiled_not_linked(&l, g.name));
            } else if referrers.is_empty() {
                unresolved.push(match l.files.get(g.referenced_by as usize) {
                    Some(object) => lnk2001().about(&object.name),
                    None => lnk2001(),
                });
            } else {
                for &k in referrers {
                    unresolved.push(lnk2001().about(&l.files[k as usize].name));
                }
                also_lines += referrers.len() - 1;
            }
            hint(&mut unresolved);
            continue;
        }
        if let Some(f) = l.files.get(g.referenced_by as usize)
            && match &f.kind {
                FileKind::Object { globals, .. } => globals.contains(&i),
                FileKind::Import { .. } => true,
            }
        {
            e = e.about(&f.name);
        }
        unresolved.push(e);
        for &k in referrers {
            unresolved.push(lnk2001().about(&l.files[k as usize].name));
            also_lines += 1;
        }
        hint(&mut unresolved);
    }
    // (The exports' first, alone: the link ends there.)
    if !early.is_empty() {
        let library = l
            .config
            .implib
            .clone()
            .or_else(|| output.as_ref().map(|o| o.with_extension("lib")));
        let n = early.len();
        errors.append(&mut l.errors);
        errors.append(&mut early);
        let e = Diagnostic::error(Code::UNDEFINED_SYMBOLS, format!("{n} undefined symbols"));
        errors.push(e.about_maybe(library.map(|p| p.display().to_string())));
        return None;
    }
    // (Fatal: the link goes no further, as link.exe's.)
    if let Some(error) = no_subsystem {
        l.errors.push(error);
        errors.append(&mut l.errors);
        return None;
    }
    if let Some(entry) = exported_entry {
        l.errors.push(Diagnostic::warning(
            Code::ENTRY_POINT_EXPORTED,
            format!("the entry point is exported too: {entry}"),
        ));
    }
    // An x86 DLL's entry point that isn't `__stdcall` of three arguments
    // (`_f@12`): LNK4086, about the image, before any unresolved symbol.
    if l.config.target_machine().is_x86()
        && l.config.is_entered_as_a_dll()
        && let Some(g) = entry
        && !ends_undefined(&l.globals, &l.globals[g as usize])
    {
        let name = l.globals[g as usize].name;
        if !name.ends_with(b"@12") {
            let mut w = Diagnostic::warning(
                Code::ENTRY_POINT_NOT_STDCALL,
                format!(
                    "the entry point '{}' should be __stdcall and take three arguments, as a DLL's does; loading the image may fail",
                    String::from_utf8_lossy(name)
                ),
            );
            w.source = output.as_ref().map(|p| p.display().to_string());
            l.errors.push(w);
        }
    }
    // An ordinal given twice ends the link as the export table is built,
    // LNK1121 about the .def file if there is one, else the link's.
    if let Some(ordinal) = crate::exports::repeated_ordinal(&l.config.exports) {
        errors.append(&mut l.errors);
        let mut e = Diagnostic::error(
            Code::ORDINAL_TWICE,
            format!("two exports have ordinal {ordinal}"),
        );
        e.source.clone_from(&def_name);
        errors.push(e);
        return None;
    }
    // (The import library is written here, its line said here: before
    // the unresolved symbols' lines.)
    let creating_library_at = l.errors.len();
    if l.config.subsystem == Some(crate::config::Subsystem::Native) && l.config.driver.is_none() {
        let said = win32_imports(&l.files);
        l.errors.extend(said);
    }
    // The export object's references, after the objects' (as link.exe
    // loads it after them), by name: each about it, by its file's name,
    // with link.exe's hint of what is defined and could be meant.
    late.sort_unstable();
    late.dedup();
    let exp_file = l
        .config
        .implib
        .clone()
        .or_else(|| output.as_ref().map(|o| o.with_extension("lib")))
        .and_then(|p| {
            p.file_stem()
                .map(|s| format!("{}.exp", s.to_string_lossy()))
        });
    for symbol in late {
        let message = format!("undefined symbol {}", shown_symbol(symbol));
        let mut e = if l.config.force_unresolved {
            forced = true;
            Diagnostic::warning(Code::UNDEFINED_SYMBOL, message)
        } else {
            Diagnostic::error(Code::UNDEFINED_SYMBOL, message)
        };
        e.source.clone_from(&exp_file);
        unresolved.push(e);
        let hint = hints.lines(symbol.as_bytes());
        hint_lines += hint.len();
        unresolved.extend(hint);
    }
    let unresolved_count = unresolved.len() - also_lines - hint_lines;
    l.errors.append(&mut unresolved);
    // A default library that is disallowed: LNK4098, about the object that
    // says so if it came first, else the link's.
    for d in &l.disallowed {
        if !l.default_libs_seen.contains(&d.stem) {
            continue;
        }
        // (The library as the default library was named: 'MSVCRT'.)
        let named = match l.default_lib_names.get(&d.stem) {
            Some(named) if !d.named_after => named,
            _ => &d.given,
        };
        let warning = Diagnostic::warning(
            Code::DEFAULT_LIBRARY_CLASH,
            format!(
                "default library '{named}' clashes with another C runtime in the link; /NODEFAULTLIB can leave one out"
            ),
        );
        l.errors.push(if d.named_after {
            warning.about(&d.by)
        } else {
            warning
        });
    }
    // A library whose members were of another machine (skipped):
    // LNK4272, after the unresolved symbols, as link.exe says it.
    let target = l.config.machine.unwrap_or(crate::config::Machine::X64);
    for &(lib, m) in &l.wrong_machine {
        l.errors.push(
            Diagnostic::warning(
                Code::LIBRARY_FOR_OTHER_MACHINE,
                format!(
                    "a library for {}, in a link for {}",
                    crate::config::machine_name(m),
                    crate::config::machine_name(target.coff())
                ),
            )
            .about_as_given(&l.libraries[lib as usize].path.display().to_string()),
        );
    }
    // Mismatches end the link (LNK1319), unless unresolved symbols end it
    // first (LNK1120, as link.exe reports it: the LNK1319 only with
    // /FORCE:UNRESOLVED).
    // (The link's own summaries are about its output, as link.exe names
    // them: `a.exe : fatal error LNK1120: 2 undefined symbols`.)
    let output = crate::output_paths::output_path(&l.config).map(|p| p.display().to_string());
    // (As the command line names it: `out\x.exe`, its directory too.)
    let about_output = |mut e: Diagnostic| {
        e.source.clone_from(&output);
        e
    };
    if l.mismatches > 0 && (l.config.force_unresolved || unresolved_count == 0) {
        l.errors.push(about_output(Diagnostic::error(
            Code::MISMATCHES,
            format!(
                "{} disagreements between objects (/FAILIFMISMATCH)",
                l.mismatches
            ),
        )));
    }
    if unresolved_count > 0 && !l.config.force_unresolved {
        l.errors.push(about_output(Diagnostic::error(
            Code::UNDEFINED_SYMBOLS,
            format!("{unresolved_count} undefined symbols"),
        )));
    }
    // (Not after LNK1120: link.exe stops at that.)
    let ended_unresolved = unresolved_count > 0 && !l.config.force_unresolved;
    if !ended_unresolved
        && l.errors
            .iter()
            .chain(errors.iter())
            .any(|e| e.code == Some(Code::DUPLICATE_SYMBOL) && e.is_error())
    {
        l.errors.push(about_output(Diagnostic::error(
            Code::DUPLICATE_SYMBOLS,
            "no image made, because of the duplicate symbols above",
        )));
    }
    // (Only when the image is still made: no error ends the link.)
    if forced
        && !l
            .errors
            .iter()
            .chain(errors.iter())
            .any(Diagnostic::is_error)
    {
        l.errors.push(about_output(Diagnostic::warning(
            Code::FORCED_IMAGE,
            "the image is made in spite of the errors, as /FORCE asks; it may not work",
        )));
    }
    let creating_library_at = errors.len() + creating_library_at;
    errors.append(&mut l.errors);
    // (No file is left by a link that fails: not the import library that
    // link.exe writes for one that ends at its unresolved symbols.)
    if errors.iter().any(Diagnostic::is_error) {
        return None;
    }
    if !l.stand_ins.is_empty() {
        // (Skipped for an undefined symbol or another error, which ended the
        // link above: never an image without that code.)
        errors.push(Diagnostic::error(
            Code::INTERNAL_ERROR,
            "internal error: the /GL objects' code wasn't generated",
        ));
        return None;
    }
    if no_code_generation {
        // (link.exe's note, on its output, once the symbols are resolved.)
        crate::say("LINK : /LTCG isn't needed: no object was compiled with /GL");
    }
    // (A directive's `/BASE:@file`: the command line's was read before.)
    if !crate::base_address::read_file(&mut l.config, errors) {
        return None;
    }
    let library_order = l
        .search_order()
        .into_iter()
        .filter_map(|searched| match searched {
            Searched::Library(lib) => Some(crate::n32(lib)),
            Searched::Unopened(_) => None,
        })
        .collect();
    let library_paths = l.libraries.iter().map(|lib| lib.path.clone()).collect();
    let library_found_by = l
        .libraries
        .iter_mut()
        .map(|lib| std::mem::take(&mut lib.found_by))
        .collect();
    Some(Resolved {
        library_paths,
        library_found_by,
        ltcg: l.generated,
        ltcg_objects: std::mem::take(&mut l.ltcg_objects),
        ltcg_join: l.ltcg_join,
        export_object_at: l.export_object_at,
        ltcg_origins: std::mem::take(&mut l.ltcg_origins),
        ltcg_address_taken: std::mem::take(&mut l.ltcg_address_taken),
        library_order,
        creating_library_at,
        files: l.files,
        globals: l.globals,
        commons: l.commons,
        names: l.names,
        entry,
        config: crate::config::Settled::new(l.config),
        log: l.log,
        resources: l.resources,
        times,
        header_hashes: l
            .warm
            .as_ref()
            .map(crate::warm::Warm::headers)
            .unwrap_or_default(),
    })
}

/// The function of file `file` whose code first refers to global `g`
/// (its name), if a function does.
fn referring_function(l: &Linker, file: u32, g: u32) -> Option<String> {
    let FileKind::Object {
        object, globals, ..
    } = &l.files.get(file as usize)?.kind
    else {
        return None;
    };
    for (s, section) in object.sections.iter().enumerate() {
        for rel in section.relocations(object) {
            let i = rel.symbol_table_index.get() as usize;
            if globals.get(i) != Some(&g) {
                continue;
            }
            let at = rel.virtual_address.get();
            let s = crate::n32(s);
            // The function symbol at or before the reference, in its
            // section.
            let f = object
                .symbols
                .iter()
                .filter(|sym| turbonop_coff::symbol_type::is_function(sym.ty))
                .filter_map(|sym| match sym.kind {
                    SymbolKind::Defined { section, value }
                    | SymbolKind::Local { section, value }
                        if section == s && value <= at =>
                    {
                        Some((value, sym.name(object)))
                    }
                    _ => None,
                })
                .max_by_key(|&(v, _)| v);
            // (The first reference decides, in the sections' order: one
            // from data (a table of functions) is LNK2001's, though a
            // function refers to it later.)
            return f.map(|(_, name)| shown_symbol(&String::from_utf8_lossy(name)));
        }
    }
    None
}

/// The symbol `/ENTRY:name` names: x86's `name` with the `_` before it
/// that a C function's has, as link.exe adds it, whatever `name` is but a
/// C++ function's decorated name (`?f@@YAXXZ`).
fn entry_symbol(name: &str, x86: bool) -> String {
    if x86 && !name.starts_with('?') {
        format!("_{name}")
    } else {
        name.to_owned()
    }
}

/// Whether a symbol is the one `/ENTRY:given` means, nothing being named
/// `given` itself: `given` is its undecorated name ([`undecorated`]), or,
/// for x86, its name but for the `@` before it (`f@8` for a `__fastcall`
/// function's `@f@8`) or a `__vectorcall` one's whole name (`f@@8`). (Not
/// another's: `_f` isn't `f`'s.)
fn is_entry_match(symbol: &[u8], given: &[u8], x86: bool) -> bool {
    let is_vectorcall = || symbol.windows(2).any(|w| w == b"@@") && !symbol.starts_with(b"?");
    undecorated(symbol, x86) == given
        || (x86
            && (symbol.strip_prefix(b"@") == Some(given) || (symbol == given && is_vectorcall())))
}

/// The entry point's name: `/ENTRY`, or what `link.exe` picks for the
/// subsystem (and, without `/SUBSYSTEM`, the subsystem from which of
/// `main`, `wmain`, `WinMain`, `wWinMain` the objects name), if the image
/// has one (or, without `/SUBSYSTEM`, none of those is named: the libraries
/// may name one). Its warnings join the link's; an image that needs `/ENTRY` is
/// LNK1561.
fn entry_point(l: &mut Linker, mains: Mains) -> Result<Option<String>, Diagnostic> {
    use crate::config::Subsystem;
    let x86 = l.config.target_machine().is_x86();
    let subsystem = l.config.subsystem;
    let dll = l.config.dll;
    // (Whether or not the entry point is given, or wanted.)
    if subsystem.is_none() && mains.is_console() && mains.is_windows() {
        l.errors.push(Diagnostic::warning(
            Code::CONSOLE_ASSUMED,
            "no /SUBSYSTEM given; using CONSOLE",
        ));
    }
    match &l.config.entry {
        Entry::None => return Ok(None),
        Entry::Named(name) => return Ok(Some(entry_symbol(name, x86))),
        Entry::Inferred => {}
    }
    match subsystem {
        // (A DLL of these has none unless it's given.)
        Some(Subsystem::Native | Subsystem::Posix | Subsystem::BootApplication) if dll => {
            return Ok(None);
        }
        Some(
            Subsystem::BootApplication
            | Subsystem::EfiApplication
            | Subsystem::EfiBootServiceDriver
            | Subsystem::EfiRom
            | Subsystem::EfiRuntimeDriver,
        ) => {
            return Err(no_entry_point());
        }
        _ => {}
    }
    if dll {
        // (x86's a `__stdcall` function of three arguments.)
        return Ok(Some(
            if x86 {
                "__DllMainCRTStartup@12"
            } else {
                "_DllMainCRTStartup"
            }
            .to_owned(),
        ));
    }
    let Some(subsystem) = subsystem.or(mains.subsystem()) else {
        return Ok(None);
    };
    let (narrow, wide, names) = match subsystem {
        Subsystem::Native => (true, false, ["NtProcessStartup"; 2]),
        Subsystem::Posix => (true, false, ["__PosixProcessStartup"; 2]),
        Subsystem::Windows => (
            mains.win_main,
            mains.w_win_main,
            ["WinMainCRTStartup", "wWinMainCRTStartup"],
        ),
        _ => (
            mains.main,
            mains.wmain,
            ["mainCRTStartup", "wmainCRTStartup"],
        ),
    };
    let name = names[usize::from(wide && !narrow)];
    let ambiguous = narrow && wide;
    if ambiguous {
        l.errors.push(Diagnostic::warning(
            Code::SEVERAL_ENTRY_POINTS,
            format!("several entry points are possible; using '{name}'"),
        ));
    }
    Ok(Some(if x86 { format!("_{name}") } else { name.into() }))
}

/// LNK1561: nothing says where the program starts.
fn no_entry_point() -> Diagnostic {
    Diagnostic::error(Code::NO_ENTRY_POINT, "no entry point: give /ENTRY")
}

/// Which of the functions a C program starts in the link names, defined or
/// not: link.exe tells the subsystem and the entry point by the names alone.
#[derive(Clone, Copy)]
struct Mains {
    main: bool,
    wmain: bool,
    win_main: bool,
    w_win_main: bool,
}

impl Mains {
    /// Those the files name so far; `searched`, once the libraries were
    /// searched, those the directives export too.
    fn named(l: &Linker, searched: bool) -> Self {
        let x86 = l.config.target_machine().is_x86();
        let directives = l.config.def_file.exports + l.config.found.option_exports;
        let is_named = |symbol: &str| {
            l.names.get(symbol.as_bytes()).is_some()
                || (searched
                    && l.config.exports.iter().skip(directives).any(|e| {
                        crate::exports::given(e) == symbol
                            && crate::exports::forwarded_symbol(e).is_none()
                    }))
        };
        // (x86's WinMain and wWinMain are `__stdcall`, of four arguments.)
        let [main, wmain, win_main, w_win_main] = if x86 {
            ["_main", "_wmain", "_WinMain@16", "_wWinMain@16"]
        } else {
            ["main", "wmain", "WinMain", "wWinMain"]
        }
        .map(is_named);
        Self {
            main,
            wmain,
            win_main,
            w_win_main,
        }
    }

    fn is_console(self) -> bool {
        self.main || self.wmain
    }

    fn is_windows(self) -> bool {
        self.win_main || self.w_win_main
    }

    /// The subsystem they say, if any is named.
    fn subsystem(self) -> Option<crate::config::Subsystem> {
        if self.is_console() {
            Some(crate::config::Subsystem::Console)
        } else if self.is_windows() {
            Some(crate::config::Subsystem::Windows)
        } else {
            None
        }
    }
}

/// A symbol's undecorated name, as link.exe matches a name given without
/// decoration (`/ENTRY`, an export): one leading `_` (x86's only), `@` or
/// `?` dropped, then everything from the next `@` (`_f@8`, `@f@8`, `?f@@YAXXZ`
/// and `f@4` are all `f`).
pub fn undecorated(name: &[u8], x86: bool) -> &[u8] {
    let rest = match name.first() {
        Some(b'@' | b'?') => &name[1..],
        Some(b'_') if x86 => &name[1..],
        _ => name,
    };
    rest.split(|&b| b == b'@').next().unwrap_or(rest)
}

/// The globals `is` holds for, in order: found by every thread, for the
/// passes over all of a large link's.
fn globals_where(globals: &[Global], is: impl Fn(u32, &Global) -> bool + Sync) -> Vec<u32> {
    const PIECE: usize = 1 << 14;
    turbonop_par::map_range(globals.len().div_ceil(PIECE), 1, |piece| {
        let start = piece * PIECE;
        globals[start..]
            .iter()
            .take(PIECE)
            .zip(crate::n32(start)..)
            .filter(|&(g, i)| is(i, g))
            .map(|(_, i)| i)
            .collect::<Vec<u32>>()
    })
    .concat()
}

/// Whether a symbol is undefined, or an alias that ends at one that is
/// (once no alias leads back to itself).
fn ends_undefined(globals: &[Global], g: &Global) -> bool {
    match g.def {
        Def::Alias(to) => globals[definition(globals, to) as usize].def == Def::Undefined,
        def => def == Def::Undefined,
    }
}

/// A symbol as link.exe's messages name it: a C++ (Microsoft-decorated)
/// name as undname shows it (without `__ptr64`), quoted, then as decorated (`"int __cdecl
/// f(int)" (?f@@YAHH@Z)`), one imported with `__declspec(dllimport)`
/// before it; any other as it is.
pub fn shown_symbol(name: &str) -> String {
    let (import, decorated) = match name.strip_prefix("__imp_") {
        Some(imported) => ("__declspec(dllimport) ", imported),
        None => ("", name),
    };
    if decorated.starts_with('?') {
        thread_local! {
            static DEMANGLER: std::cell::RefCell<turbonop_demangle::Demangler> =
                std::cell::RefCell::new(turbonop_demangle::Demangler::new());
        }
        if let Some(d) = DEMANGLER.with(|d| {
            d.borrow_mut()
                .demangle(decorated, turbonop_demangle::msvc::flags::NO_PTR64)
        }) {
            return format!("\"{import}{d}\" ({name})");
        }
    }
    name.to_owned()
}

/// How the names begin that a precompiled header's object (`/Yc`) defines
/// and those that use it (`/Yu`) want by an `/INCLUDE` directive.
const PRECOMPILED_HEADER: &[u8] = b"__@@_PchSym_";

/// link.exe's error for precompiled header symbol `name`, which nothing
/// defines: about the first object that wants it. (With /FORCE, the link
/// goes on.)
fn precompiled_not_linked(l: &Linker, name: &[u8]) -> Diagnostic {
    let e = Diagnostic::error(
        Code::PRECOMPILED_HEADER_NOT_LINKED,
        "its precompiled header's object isn't in the link; the image may not work",
    )
    .forced_if(l.config.force_unresolved);
    let wants = |f: &&File| match &f.kind {
        FileKind::Object { object, .. } => object.directives.iter().any(|d| {
            matches!(d, crate::args::Arg::Option { name: option, value: Some(v), .. }
                if *option == crate::options::LinkOption::Include && v.as_bytes() == name)
        }),
        FileKind::Import { .. } => false,
    };
    match l.files.iter().find(wants) {
        Some(f) => e.about(&f.name),
        None => e,
    }
}

/// What the `__guard_*` symbols link.exe defines are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardSymbol {
    /// A table's address (0 functions, 1 imports, 2 long jumps, 3 EH
    /// continuations; 0 if it is empty).
    Table(u8),
    /// A table's count of entries.
    Count(u8),
    /// `__guard_flags`.
    Flags,
}

impl GuardSymbol {
    /// The symbol a name is, with `/GUARD`'s tables.
    pub fn of(name: &[u8]) -> Option<GuardSymbol> {
        Some(match name {
            b"__guard_fids_table" => GuardSymbol::Table(0),
            b"__guard_fids_count" => GuardSymbol::Count(0),
            b"__guard_iat_table" => GuardSymbol::Table(1),
            b"__guard_iat_count" => GuardSymbol::Count(1),
            b"__guard_longjmp_table" => GuardSymbol::Table(2),
            b"__guard_longjmp_count" => GuardSymbol::Count(2),
            b"__guard_eh_cont_table" => GuardSymbol::Table(3),
            b"__guard_eh_cont_count" => GuardSymbol::Count(3),
            b"__guard_flags" => GuardSymbol::Flags,
            _ => return None,
        })
    }
}

/// Whether the image is "instrumented": an object was compiled with
/// `/guard:cf`, or the image has exports (link.exe's own object of them,
/// the `.exp`, says it was).
pub fn instrumented(config: &crate::config::Config, files: &[crate::resolve::File]) -> bool {
    !config.exports.is_empty()
        || config.def.is_some()
        || files
            .iter()
            .any(|f| matches!(&f.kind, FileKind::Object { object, .. } if object.is_guarded()))
}

/// Each member of `archive` (by its header's offset): its place among its
/// members of its name, in the archive's order (see
/// [`crate::resolve::File::member_ordinal`]).
pub fn member_ordinals(archive: &turbonop_archive::Archive<'_>) -> Map<u64, u32> {
    let mut seen: Map<std::borrow::Cow<'_, [u8]>, u32> = Map::default();
    archive
        .files()
        .map(|m| {
            let n = seen.entry(m.name).or_insert(0);
            let ordinal = *n;
            *n += 1;
            (m.header_offset, ordinal)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_definition_is_where_aliases_lead() {
        let globals = |defs: &[Def]| -> Vec<Global> {
            let of = |&def| Global {
                name: b"f",
                def,
                weak: None,
                referenced_by: NONE,
                optional: false,
                alternate: false,
                alias_only: false,
                follows_leader: false,
            };
            defs.iter().map(of).collect()
        };
        for length in [0, 1, 2, 3, 64, 65, 1000] {
            let mut defs: Vec<Def> = (1..=length).map(Def::Alias).collect();
            defs.push(Def::Absolute(1));
            let globals = globals(&defs);
            for g in [0, length / 2, length] {
                assert_eq!(definition(&globals, g), length);
            }
        }
        // (Aliases of each other, and one that leads to them: one of them.)
        for cycle in 1..6 {
            let mut defs: Vec<Def> = (0..cycle).map(|g| Def::Alias((g + 1) % cycle)).collect();
            defs.push(Def::Alias(0));
            let globals = globals(&defs);
            for g in 0..=cycle {
                assert!(definition(&globals, g) < cycle);
            }
        }
    }
}
