//! What an executable or library loads: the libraries it names, found as
//! its platform's loader finds them, the libraries they load in turn, and
//! the imports none of them provide.
//!
//! [`analyze`] builds a [`Graph`] from a root image (PE, ELF, or Mach-O),
//! reading files only: nothing is loaded or run. Each platform's search is
//! the loader's, over a system root ([`Options::sysroot`]: a Windows
//! directory, or the root of a Unix file system; by default this host's,
//! for its own format) and directories given:
//!
//! - PE: API sets by the API set schema; the files of the side-by-side
//!   assemblies its manifest names (in `WinSxS`, or beside it); known DLLs;
//!   `<program>.local`; the program's directory, the system directory
//!   (`System32`, or `SysWOW64`/`SysArm32` for 32-bit images), `System`, the
//!   Windows directory, then the directories given, and `PATH`'s on
//!   Windows; or those a module's `/DEPENDENTLOADFLAG` names; forwarded
//!   exports followed. What the kernel loads (a driver, and the libraries of
//!   drivers) is looked for in `System32\drivers` and `System32` alone.
//! - ELF: as the program's C library looks (glibc, musl): `DT_RPATH` (the
//!   loading object's, then its loaders'), the directories given (as
//!   `LD_LIBRARY_PATH`), `DT_RUNPATH`, `ld.so.cache`, then the directories
//!   built into the loader; `$ORIGIN`, `$LIB`, and `$PLATFORM` expanded;
//!   the interpreter; filters; preloaded libraries.
//! - Mach-O: install names, `@executable_path`, `@loader_path`, and
//!   `@rpath` (the loading image's run paths, then its loaders'); a
//!   universal file's slice for the root's architecture; system libraries
//!   that live only in the dyld shared cache.
//!
//! Imports are checked against exports: a PE image's functions (by name or
//! ordinal, following forwarders), an ELF object's undefined symbols (with
//! their versions) against the objects loaded (in load order), a Mach-O
//! image's binds against the export tries of the libraries they name.
//!
//! What modules load by name as they run (`LoadLibrary`, `dlopen`) is added
//! by [`analyze_running`], given what finds the names ([`run_time`]).
//!
//! Names come from the files, so they are hostile: only local regular
//! files are opened, and names that are paths where a name belongs are
//! not searched for.

#[cfg(test)]
use turbonop_global_alloc as _;

mod assemblies;
mod elf;
mod facts;
mod macho;
mod manifest;
pub mod order;
mod pe;
pub mod process;
pub mod run_time;
mod search;
mod shape;
mod system;
mod used;
mod wasm;

pub use facts::{Built, Checksum, Facts};
pub use run_time::RunTime;
pub use shape::Need;
pub use system::System;
pub use used::{Exported, Exports};

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use order::{Searched, Step, Taken};
use turbonop_image::Format;
use turbonop_mmap::Mmap;

/// How far the analysis goes.
#[derive(Clone, Debug)]
pub struct Options {
    /// The system root: a Windows directory (for PE: its `System32` and
    /// the rest), or the root of a Unix file system (for ELF and Mach-O:
    /// its `lib` directories, `etc/ld.so.conf`, `/usr/lib`, frameworks).
    /// `None`: this host's, for its own format, and none for the others
    /// (their system libraries aren't searched).
    pub sysroot: Option<PathBuf>,
    /// The program that loads the image, where that is a library: whose
    /// directory and manifest (PE), or run paths (Mach-O), count.
    pub program: Option<PathBuf>,
    /// More directories to search: for PE, after the system's (as the
    /// current directory and `PATH` are); for ELF, as `LD_LIBRARY_PATH` is; for Mach-O, after all else.
    pub dirs: Vec<PathBuf>,
    /// dyld's environment variables, for a Mach-O image: each one's name (one
    /// of [`is_environment`]) and value.
    pub environment: Vec<(String, String)>,
    /// A search order in place of the loader's (`None`: the loader's).
    pub order: Option<order::Order>,
    /// The processor level (`x86-64-v3`) whose `glibc-hwcaps` directories
    /// are searched; `None`: the machine's baseline, which has none.
    pub cpu: Option<String>,
    /// The API set schema (`apisetschema.dll`); default: the sysroot's.
    pub apiset: Option<PathBuf>,
    /// Whether to check imports against exports.
    pub symbols: bool,
    /// Whether to read what each module's file says of it ([`Facts`]: its
    /// checksum is of the whole file).
    pub facts: bool,
    /// The module (its name or path) whose exports are listed, with what
    /// uses each ([`Graph::exports`]).
    pub exports_of: Option<String>,
    /// The most modules read.
    pub max_modules: usize,
    /// Whether to read what system libraries load too (and report their
    /// problems). Without, a system library is a leaf, checked only for
    /// what it exports; but an ELF one's are read all the same (they are
    /// few, and one alone can change the whole process).
    pub system: bool,
    /// Whether what modules load by name as they run is read too, what it
    /// loads in turn, and that by name as well (see [`analyze_running`]).
    pub follow_run_time: bool,
    /// A universal file's image to read (the root's, and its libraries'
    /// when the root isn't a Mach-O image).
    pub slice: turbonop_macho::SliceChoice,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            sysroot: None,
            program: None,
            dirs: Vec::new(),
            environment: Vec::new(),
            order: None,
            cpu: None,
            apiset: None,
            symbols: true,
            facts: false,
            exports_of: None,
            max_modules: 4096,
            system: false,
            follow_run_time: false,
            slice: turbonop_macho::SliceChoice::Host,
        }
    }
}

/// Where a module was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Found {
    /// The file analyzed.
    Root,
    /// By the path it is named by (an ELF name with a slash, a Mach-O
    /// install name).
    Path,
    /// A known DLL (the system's own copy, whatever else is found).
    KnownDll,
    /// The application's directory.
    AppDir,
    /// The system directory (`System32`, `SysWOW64`, `SysArm32`).
    SystemDir,
    /// The drivers' directory (`System32\drivers`).
    DriversDir,
    /// `System`, or the Windows directory.
    WindowsDir,
    /// A side-by-side assembly's directory (in `WinSxS`, or its own).
    Assembly,
    /// `<program>.local`.
    Local,
    /// The loading DLL's own directory (as its `/DEPENDENTLOADFLAG` says).
    LoaderDir,
    /// A directory given.
    SearchDir,
    /// A directory of the search order given ([`Options::order`]).
    OrderDir,
    /// A directory `DYLD_FRAMEWORK_PATH` or `DYLD_LIBRARY_PATH` names.
    Environment,
    /// A directory `PATH` names.
    PathDir,
    /// `DT_RPATH`, or a Mach-O run path.
    Rpath,
    /// `DT_RUNPATH`.
    Runpath,
    /// The library `ld.so.cache` has.
    Cache,
    /// A directory `ld.so.conf` names (the system has no `ld.so.cache`).
    LdSoConf,
    /// A default directory (`/lib`, `/usr/lib`, ...).
    DefaultDir,
    /// `@loader_path`.
    LoaderPath,
    /// `@executable_path`.
    ExecutablePath,
}

impl Found {
    const ALL: [Found; 21] = [
        Found::Root,
        Found::Path,
        Found::KnownDll,
        Found::AppDir,
        Found::SystemDir,
        Found::DriversDir,
        Found::WindowsDir,
        Found::Assembly,
        Found::Local,
        Found::LoaderDir,
        Found::SearchDir,
        Found::OrderDir,
        Found::Environment,
        Found::PathDir,
        Found::Rpath,
        Found::Runpath,
        Found::Cache,
        Found::LdSoConf,
        Found::DefaultDir,
        Found::LoaderPath,
        Found::ExecutablePath,
    ];

    /// The one that `text` describes ([`Found::describe`]).
    pub fn described(text: &str) -> Option<Found> {
        Found::ALL.into_iter().find(|f| f.describe() == text)
    }

    /// Whether a module found so is the system's: a known DLL, one in the
    /// system or Windows directory, or in a default library directory.
    pub fn is_system(self) -> bool {
        matches!(
            self,
            Found::KnownDll
                | Found::SystemDir
                | Found::DriversDir
                | Found::WindowsDir
                | Found::Cache
                | Found::LdSoConf
                | Found::DefaultDir
        )
    }

    pub fn describe(self) -> &'static str {
        match self {
            Found::Root => "the file given",
            Found::Path => "by its path",
            Found::KnownDll => "known DLL",
            Found::AppDir => "application directory",
            Found::SystemDir => "system directory",
            Found::DriversDir => "drivers' directory",
            Found::WindowsDir => "Windows directory",
            Found::Assembly => "side-by-side assembly",
            Found::Local => "the program's .local directory",
            Found::LoaderDir => "the loading DLL's directory",
            Found::SearchDir => "directory given",
            Found::OrderDir => "the search order's directory",
            Found::Environment => "DYLD_FRAMEWORK_PATH or DYLD_LIBRARY_PATH",
            Found::PathDir => "PATH",
            Found::Rpath => "rpath",
            Found::Runpath => "runpath",
            Found::Cache => "ld.so.cache",
            Found::LdSoConf => "ld.so.conf",
            Found::DefaultDir => "default directory",
            Found::LoaderPath => "@loader_path",
            Found::ExecutablePath => "@executable_path",
        }
    }
}

/// What became of a module the graph names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// Found there, so.
    Found { path: PathBuf, how: Found },
    /// Not found: the paths tried.
    Missing { tried: Vec<PathBuf> },
    /// Only files for another architecture are where it would be.
    WrongArch { path: PathBuf, arch: String },
    /// Found, but not a module this one can load (or not readable).
    Unreadable { path: PathBuf, why: String },
    /// An API set: its host (`None`: none on this system); or the schema
    /// wasn't found to say (`known` false).
    ApiSet { host: Option<String>, known: bool },
    /// An API set whose host (named) isn't found: the paths tried.
    ApiSetHostMissing { host: String, tried: Vec<PathBuf> },
    /// A system library only the dyld shared cache holds (macOS 11 and
    /// later).
    SharedCache,
    /// A system library, not searched for: no system root for its format
    /// on this host (see [`Options::sysroot`]).
    Unsearched,
    /// A side-by-side assembly a manifest names, found: its directory.
    Assembly { dir: PathBuf },
    /// Which it is can't be told, and why.
    Unknown { why: String },
    /// A WebAssembly import's module that its host provides (its runtime,
    /// or JavaScript: `env`, `wasi_snapshot_preview1`), not a file.
    Host,
}

impl Status {
    /// Whether the module is missing (or unusable).
    pub fn is_problem(&self) -> bool {
        matches!(
            self,
            Status::Missing { .. }
                | Status::WrongArch { .. }
                | Status::Unreadable { .. }
                | Status::ApiSetHostMissing { .. }
        )
    }

    /// Whether nothing says if the process has it: it wasn't looked for, or
    /// can't be told.
    pub fn is_untold(&self) -> bool {
        matches!(
            self,
            Status::Unsearched | Status::Unknown { .. } | Status::ApiSet { known: false, .. }
        )
    }

    /// Its file, if one was found.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Status::Found { path, .. } => Some(path),
            _ => None,
        }
    }
}

/// How one module comes to load another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DepKind {
    /// A PE import.
    Import,
    /// A PE delay-load import (loaded on its first call).
    DelayLoad,
    /// A forwarded PE export's target.
    Forwarder,
    /// The same, where only a delay-loaded import comes to it.
    DelayForwarder,
    /// An API set's host.
    ApiSetHost,
    /// A side-by-side assembly.
    Assembly,
    /// One its manifest says is optional.
    OptionalAssembly,
    /// `DT_NEEDED`.
    Needed,
    /// The ELF interpreter (`PT_INTERP`).
    Interpreter,
    /// A library `/etc/ld.so.preload` names (loaded into every program;
    /// missing is no failure), or `DYLD_INSERT_LIBRARIES`.
    Preload,
    /// `DT_FILTER`: the library it stands for, whose symbols are its own.
    Filter,
    /// `DT_AUXILIARY`: a library whose symbols come before its own, if it
    /// is there.
    Auxiliary,
    /// `DT_AUDIT`, `DT_DEPAUDIT`: a library that watches the loader, apart
    /// from the program (missing is no failure).
    Audit,
    /// `LC_LOAD_DYLIB`.
    Dylib,
    /// `LC_LOAD_WEAK_DYLIB` (missing is no failure).
    WeakDylib,
    /// `LC_REEXPORT_DYLIB`.
    ReexportDylib,
    /// `LC_LAZY_LOAD_DYLIB`.
    LazyDylib,
    /// `LC_LOAD_UPWARD_DYLIB`.
    UpwardDylib,
    /// Loaded by name as the program runs (`LoadLibrary`, `dlopen`; see
    /// [`run_time`]), or found so.
    RunTime,
}

impl DepKind {
    const ALL: [DepKind; 19] = [
        DepKind::Import,
        DepKind::DelayLoad,
        DepKind::Forwarder,
        DepKind::DelayForwarder,
        DepKind::ApiSetHost,
        DepKind::Assembly,
        DepKind::OptionalAssembly,
        DepKind::Needed,
        DepKind::Interpreter,
        DepKind::Preload,
        DepKind::Filter,
        DepKind::Auxiliary,
        DepKind::Audit,
        DepKind::Dylib,
        DepKind::WeakDylib,
        DepKind::ReexportDylib,
        DepKind::LazyDylib,
        DepKind::UpwardDylib,
        DepKind::RunTime,
    ];

    /// The kind that `name` is ([`DepKind::name`]).
    pub fn named(name: &str) -> Option<DepKind> {
        DepKind::ALL.into_iter().find(|k| k.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            DepKind::Import => "import",
            DepKind::DelayLoad => "delay-load",
            DepKind::Forwarder => "forwarder",
            DepKind::DelayForwarder => "delay-forwarder",
            DepKind::ApiSetHost => "api-set-host",
            DepKind::Assembly => "assembly",
            DepKind::OptionalAssembly => "optional-assembly",
            DepKind::Needed => "needed",
            DepKind::Interpreter => "interpreter",
            DepKind::Preload => "preload",
            DepKind::Filter => "filter",
            DepKind::Auxiliary => "auxiliary",
            DepKind::Audit => "audit",
            DepKind::Dylib => "dylib",
            DepKind::WeakDylib => "weak-dylib",
            DepKind::ReexportDylib => "reexport-dylib",
            DepKind::LazyDylib => "lazy-dylib",
            DepKind::UpwardDylib => "upward-dylib",
            DepKind::RunTime => "run-time",
        }
    }

    /// Whether the module loads without it (missing, it fails only later,
    /// or not at all).
    pub fn optional(self) -> bool {
        matches!(
            self,
            DepKind::DelayLoad
                | DepKind::DelayForwarder
                | DepKind::OptionalAssembly
                | DepKind::WeakDylib
                | DepKind::LazyDylib
                | DepKind::Preload
                | DepKind::Auxiliary
                | DepKind::Audit
                | DepKind::RunTime
        )
    }

    /// Whether it is loaded only when first used, or asked for by name, not
    /// when the program starts.
    pub fn later(self) -> bool {
        matches!(
            self,
            DepKind::DelayLoad | DepKind::DelayForwarder | DepKind::LazyDylib | DepKind::RunTime
        )
    }
}

/// What became of an import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportStatus {
    /// Not checked (its module wasn't found, or checks are off).
    Unchecked,
    /// Exported there.
    Found,
    /// Exported there as a forwarder, to this (`DLL.Name`), which exists.
    Forwarded(String),
    /// Not exported.
    Missing,
    /// Exported as a forwarder, to this (`DLL.Name`), which isn't there.
    Broken(String),
    /// Exported as a forwarder, to this (`DLL.Name`), which leads back to
    /// itself (Windows' loader refuses it).
    Circular(String),
    /// Exported as a forwarder, to this (`DLL.Name`), which wasn't checked.
    Unfollowed(String),
}

impl ImportStatus {
    /// Whether the import isn't there (missing, or a forwarder that comes to
    /// nothing).
    pub fn is_missing(&self) -> bool {
        matches!(
            self,
            ImportStatus::Missing | ImportStatus::Broken(_) | ImportStatus::Circular(_)
        )
    }
}

/// One symbol a module imports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    /// Its name (none: by ordinal).
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    /// An ELF version it needs.
    pub version: Option<String>,
    /// Whether missing is no failure (weak).
    pub weak: bool,
    pub status: ImportStatus,
}

impl Import {
    /// Its name, or `#ordinal` (and, a broken forwarder, where to).
    pub fn label(&self) -> String {
        match &self.status {
            ImportStatus::Broken(to) => format!("{} (forwarded to {to})", self.symbol()),
            ImportStatus::Circular(to) => {
                format!(
                    "{} (forwarded to {to}, and so back to itself)",
                    self.symbol()
                )
            }
            _ => self.symbol(),
        }
    }

    /// Its name (and its version), or `#ordinal`.
    pub fn symbol(&self) -> String {
        match (&self.name, self.ordinal) {
            (Some(n), _) => match &self.version {
                Some(v) => format!("{n}@{v}"),
                None => n.clone(),
            },
            (None, Some(o)) => format!("#{o}"),
            (None, None) => "?".to_string(),
        }
    }
}

/// One module loading another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dep {
    /// The name it's loaded by.
    pub name: String,
    pub kind: DepKind,
    /// The module loaded (an index into [`Graph::modules`]).
    pub module: usize,
    /// What it imports from it.
    pub imports: Vec<Import>,
}

/// A module of the graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    /// Its name: the file's, or the name it was first loaded by.
    pub name: String,
    pub status: Status,
    /// Its format (PE, ELF, Mach-O, or WebAssembly), if it was read.
    pub format: Option<Format>,
    /// Its architecture's name.
    pub arch: Option<String>,
    /// What it loads, in order.
    pub deps: Vec<Dep>,
    /// Symbols it imports that no module loaded defines (ELF, and a
    /// Mach-O image's flat-namespace binds).
    pub unresolved: Vec<Import>,
    /// How many symbols it exports.
    pub exports: usize,
    /// The files a processor of a higher level loads in its place (glibc's
    /// `glibc-hwcaps`): the level, and the file.
    pub by_processor: Vec<(String, PathBuf)>,
    /// How deep it is (the root is 0; its first loader's depth plus one).
    pub depth: usize,
    /// Whether what it loads was read. (Not, of a system library, unless
    /// asked for, or an ELF one: see [`Options::system`].)
    pub followed: bool,
    /// Whether it is the system's (see [`Found::is_system`]; a Mach-O
    /// library in `/usr/lib` or `/System`, or the shared cache).
    pub system: bool,
    /// What its file says of it, if that was asked for, and it was read.
    pub facts: Option<Facts>,
    /// What it loads by name as it runs, if that was looked for.
    pub run_time: Option<RunTime>,
}

impl Module {
    /// A module, nothing known of it but where it is.
    fn new(name: String, status: Status, depth: usize) -> Self {
        Self {
            name,
            status,
            format: None,
            arch: None,
            deps: Vec::new(),
            unresolved: Vec::new(),
            exports: 0,
            by_processor: Vec::new(),
            depth,
            followed: false,
            system: false,
            facts: None,
            run_time: None,
        }
    }
}

/// How bad a problem is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// The module won't load.
    Error,
    /// It loads, but something may fail later (a delay-loaded DLL, an
    /// API set without a host).
    Warning,
}

/// A problem the graph shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub severity: Severity,
    /// The module it's of.
    pub module: usize,
    pub message: String,
}

/// What a root image loads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Graph {
    /// The modules, the root first, then in the order they are found
    /// (breadth first: load order).
    pub modules: Vec<Module>,
    pub problems: Vec<Problem>,
    /// What wasn't looked at (system directories without a system root;
    /// the module limit).
    pub notes: Vec<String>,
    /// The system root searched, if any.
    pub sysroot: Option<PathBuf>,
    /// What that system is.
    pub system: System,
    /// Where the image's own libraries were looked for, in order.
    pub searched: Vec<order::Searched>,
    /// What its process gets and needs, by all its modules' marks.
    pub process: process::Process,
    /// The exports of the module asked for ([`Options::exports_of`]), if it
    /// is one, and was read.
    pub exports: Option<Exports>,
}

/// An image read: its file (for a universal Mach-O file, the slice's place
/// in it), its architecture (see [`search::identify`]), and what the search
/// reads of it, each read when first asked for, and kept.
pub(crate) struct Loaded {
    pub map: Mmap,
    pub range: std::ops::Range<usize>,
    pub arch: Option<search::Arch>,
    pub file: ModuleFile,
}

impl Loaded {
    /// The image identified as of `format` and `arch`, at `range` in `map`,
    /// nothing of it read yet.
    pub fn new(
        map: Mmap,
        range: std::ops::Range<usize>,
        format: Format,
        arch: Option<search::Arch>,
    ) -> Self {
        let file = match format {
            Format::Pe | Format::Coff => ModuleFile::Pe,
            Format::Elf => ModuleFile::Elf(Box::default()),
            Format::MachO => ModuleFile::MachO(Box::default()),
            // (Nothing asks for the modules of a file of bytecode.)
            Format::Wasm | Format::Dex | Format::Class | Format::Jar => ModuleFile::Wasm,
        };
        Self {
            map,
            range,
            arch,
            file,
        }
    }

    /// Its bytes.
    pub fn data(&self) -> &[u8] {
        self.map.get(self.range.clone()).unwrap_or(&[])
    }

    /// Its image (its headers read again: what is read of it is kept by
    /// its [`ModuleFile`]); `None` for a universal file's slice that isn't
    /// one.
    pub fn image(&self) -> Option<turbonop_image::AnyImage<'_>> {
        turbonop_image::AnyImage::parse(self.data()).ok()
    }
}

/// What the search keeps of a module, by its format, of what it asks for
/// more than once (boxed: kept for every module, filled for some). (What it
/// asks for once, a PE image's or a WebAssembly module's imports, it reads
/// when it asks.)
pub(crate) enum ModuleFile {
    Pe,
    Elf(Box<elf::File>),
    MachO(Box<macho::File>),
    Wasm,
}

/// The analysis under way.
pub(crate) struct Ctx<'o> {
    pub options: &'o Options,
    pub format: Format,
    pub root_dir: PathBuf,
    pub sysroot: Option<PathBuf>,
    pub graph: Graph,
    pub loaded: Vec<Option<Loaded>>,
    /// Modules by the file found, links followed (a file by two names is
    /// one module), and by name for those without one.
    by_path: HashMap<PathBuf, usize>,
    by_name: HashMap<String, usize>,
    /// Each module's first loader.
    pub parent: Vec<Option<usize>>,
    /// The modules the process has once it has started, when what is loaded
    /// later is looked for.
    pub started: std::collections::HashSet<usize>,
    /// The flags of the call whose library is looked for.
    pub flags: Option<u32>,
    pub search: search::Search,
    pub pe: pe::State,
    pub elf: elf::State,
    pub macho: macho::State,
}

/// What a module names, to be found: its name, how it's loaded, and what
/// it imports.
#[derive(Clone)]
pub(crate) struct Wanted {
    pub name: String,
    pub kind: DepKind,
    pub imports: Vec<Import>,
}

/// Where a wanted module is, as found.
pub(crate) enum Resolved {
    File {
        path: PathBuf,
        how: Found,
        loaded: Loaded,
    },
    /// One of the graph's.
    Module(usize),
    Other(Status),
}

/// Why an image can't be analyzed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// It couldn't be read.
    Io {
        /// The file.
        path: PathBuf,
        /// Why.
        error: std::io::Error,
    },
    /// It isn't a PE, ELF, Mach-O, or WebAssembly image.
    NotAnImage {
        /// The file.
        path: PathBuf,
    },
    /// The search order given has a step that searches for images of this
    /// format don't take: why, as text.
    Order(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io { path, error } => write!(f, "{}: {error}", path.display()),
            Error::NotAnImage { path } => write!(
                f,
                "{}: not a PE, ELF, Mach-O, or WebAssembly image",
                path.display()
            ),
            Error::Order(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { error, .. } => Some(error),
            Error::NotAnImage { .. } | Error::Order(_) => None,
        }
    }
}

/// Analyzes the image at `root`.
///
/// # Errors
///
/// If it can't be read, or isn't a PE, ELF, Mach-O, or WebAssembly
/// image; or the search order given isn't one for its format.
pub fn analyze(root: &Path, options: &Options) -> Result<Graph, Error> {
    build(root, options, None)
}

/// The same, with what its modules load by name as they run: `names` finds
/// the names in each module that isn't the system's (all, with
/// [`Options::system`]).
///
/// # Errors
///
/// As [`analyze`]'s.
pub fn analyze_running(
    root: &Path,
    options: &Options,
    names: run_time::Names<'_>,
) -> Result<Graph, Error> {
    build(root, options, Some(names))
}

fn build(
    root: &Path,
    options: &Options,
    names: Option<run_time::Names<'_>>,
) -> Result<Graph, Error> {
    let map = Mmap::open(root).map_err(|error| Error::Io {
        path: root.to_path_buf(),
        error,
    })?;
    let identified =
        search::identify(&map, None, options.slice).ok_or_else(|| Error::NotAnImage {
            path: root.to_path_buf(),
        })?;
    let (format, arch, range) = (identified.format, identified.arch, identified.range);
    if let Some(step) = options.order.as_ref().and_then(|o| o.foreign(format)) {
        return Err(Error::Order(format!(
            "the search order has '{}', which is no step of a search for {} libraries ({})",
            step.name(),
            format.name(),
            order::Step::of(format)
                .iter()
                .map(|s| s.name())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    let loaded = Loaded::new(map, range, format, arch.clone());
    let root_dir = search::directory_of(options.program.as_deref().unwrap_or(root));
    let sysroot = options
        .sysroot
        .clone()
        .or_else(|| search::host_sysroot(format));
    // (The process's: a .NET program for any processor is the system's.)
    let arch = match (&sysroot, format) {
        (Some(windows), Format::Pe) => pe::process_arch(&loaded, windows).or(arch),
        _ => arch,
    };
    let mut ctx = Ctx {
        options,
        format,
        root_dir,
        sysroot: sysroot.clone(),
        graph: Graph {
            // (As its modules' paths are written.)
            sysroot: sysroot.as_deref().map(search::normalize),
            ..Graph::default()
        },
        loaded: Vec::new(),
        by_path: HashMap::new(),
        by_name: HashMap::new(),
        parent: Vec::new(),
        started: std::collections::HashSet::new(),
        flags: None,
        search: search::Search::new(format, arch, options.slice),
        pe: pe::State::default(),
        elf: elf::State::default(),
        macho: macho::State::default(),
    };
    match format {
        Format::Pe => ctx.pe = pe::State::new(&mut ctx, root),
        Format::Elf => ctx.elf = elf::State::new(&mut ctx),
        Format::MachO => ctx.macho = macho::State::new(&mut ctx),
        Format::Wasm | Format::Coff | Format::Dex | Format::Class | Format::Jar => {}
    }
    let name = root.file_name().map_or_else(
        || root.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let first = ctx.add(
        name,
        Resolved::File {
            path: root.to_path_buf(),
            how: Found::Root,
            loaded,
        },
        None,
    );
    ctx.follow(vec![first]);
    if options.symbols {
        match format {
            Format::Pe => pe::check(&mut ctx),
            Format::Elf => elf::check(&mut ctx),
            Format::MachO => macho::check(&mut ctx),
            // (What a host provides isn't a module to check; nothing loads
            // a COFF object.)
            Format::Wasm | Format::Coff | Format::Dex | Format::Class | Format::Jar => {}
        }
    }
    ctx.graph.searched = ctx.searched();
    ctx.graph.system = system::read(&ctx);
    if let Some(order) = &options.order {
        ctx.note(format!(
            "searched in the order given, not the loader's: {}",
            order.lines().join("; ")
        ));
    }
    ctx.problems(0);
    process::judge(&mut ctx);
    let missing = |m: &Module| matches!(m.status, Status::Missing { .. });
    if options.program.is_none()
        && !ctx.graph.process.program
        && format != Format::Wasm
        && ctx.graph.modules.iter().any(missing)
    {
        ctx.note(
            "the program that loads this library isn't given (--program): what isn't found here \
             may be found by its directory, its manifest, or its run paths, or be loaded by it \
             already"
                .into(),
        );
    }
    if let Some(names) = names {
        run_time::extend(&mut ctx, names);
    }
    ctx.graph.problems.sort_by_key(|p| (p.severity, p.module));
    if options.facts {
        let files: Vec<Option<&[u8]>> = ctx
            .loaded
            .iter()
            .map(|l| l.as_ref().map(Loaded::data))
            .collect();
        let facts = turbonop_par::map(&files, 1, |data| data.and_then(facts::read));
        for (m, f) in ctx.graph.modules.iter_mut().zip(facts) {
            m.facts = f;
        }
    }
    if let Some(name) = &options.exports_of {
        ctx.graph.exports = used::exports(&ctx, name);
    }
    Ok(ctx.graph)
}

impl Ctx<'_> {
    /// Module `m`'s wanted modules (none if it wasn't read).
    fn wanted(&mut self, m: usize) -> Vec<Wanted> {
        if self.loaded.get(m).is_none_or(Option::is_none) {
            return Vec::new();
        }
        match self.format {
            Format::Pe => pe::wanted(self, m),
            Format::Elf => elf::wanted(self, m),
            Format::MachO => macho::wanted(self, m),
            Format::Wasm => wasm::wanted(self, m),
            // (Nothing loads a COFF object: a root is an image.)
            Format::Coff | Format::Dex | Format::Class | Format::Jar => Vec::new(),
        }
    }

    /// Reads what `modules` load, and what that loads in turn: the modules
    /// new to the graph whose own was read too.
    fn follow(&mut self, modules: Vec<usize>) -> Vec<usize> {
        let follow = self.options.system || self.format == Format::Elf;
        let mut queue = VecDeque::from(modules);
        let mut out = Vec::new();
        while let Some(m) = queue.pop_front() {
            self.graph.modules[m].followed = true;
            for w in self.wanted(m) {
                let (target, new) = self.find(m, &w.name, w.kind);
                self.graph.modules[m].deps.push(Dep {
                    name: w.name,
                    kind: w.kind,
                    module: target,
                    imports: w.imports,
                });
                if new && (follow || !self.graph.modules[target].system) {
                    queue.push_back(target);
                    out.push(target);
                }
            }
        }
        out
    }

    /// The steps a search takes whose own are `own`: those, or as the order
    /// given has them.
    pub(crate) fn steps(&self, own: &[Step]) -> Vec<Taken> {
        match &self.options.order {
            Some(order) => order.arrange(own, &self.root_dir, self.sysroot.as_deref()),
            None => own.iter().copied().map(Taken::Own).collect(),
        }
    }

    /// Whether a library loaded already is taken before any is looked for.
    /// (Else its step is where the order has it.)
    fn loaded_first(&self) -> bool {
        self.options.order.is_none()
            || self.steps(&[Step::Loaded, Step::Rpath]).first() == Some(&Taken::Own(Step::Loaded))
    }

    /// Where the image's own libraries were looked for.
    fn searched(&mut self) -> Vec<Searched> {
        match self.format {
            Format::Pe => pe::searched(self),
            Format::Elf => elf::searched(self),
            Format::MachO => macho::searched(self),
            Format::Wasm => wasm::searched(self),
            Format::Coff | Format::Dex | Format::Class | Format::Jar => Vec::new(),
        }
    }

    /// Notes `text`, once.
    pub(crate) fn note(&mut self, text: String) {
        if !self.graph.notes.contains(&text) {
            self.graph.notes.push(text);
        }
    }

    /// `path`, its symbolic links followed as the system of the root would
    /// follow them (an absolute one from that root).
    pub(crate) fn linked(&self, path: &Path) -> PathBuf {
        match &self.sysroot {
            Some(root) if root.as_path() != Path::new("/") => search::follow_links(path, root),
            _ => path.to_path_buf(),
        }
    }

    /// Where `name` is, as `loader` loads it.
    fn resolve(&mut self, loader: usize, name: &str, kind: DepKind) -> Resolved {
        match self.format {
            Format::Pe => pe::resolve(self, loader, name, kind),
            Format::Elf => elf::resolve(self, loader, name, kind),
            Format::MachO => macho::resolve(self, loader, name, kind),
            Format::Wasm => wasm::resolve(self, loader, name, kind),
            Format::Coff | Format::Dex | Format::Class | Format::Jar => {
                Resolved::Other(Status::Missing { tried: Vec::new() })
            }
        }
    }

    /// The module of the graph that `name` is, as `loader` names it as it
    /// runs; none, if it would have to be loaded.
    fn found_already(&mut self, loader: usize, name: &str) -> Option<usize> {
        if self.format == Format::Elf
            && let Some(m) = elf::already(self, loader, name, DepKind::RunTime)
        {
            return Some(m);
        }
        match self.resolve(loader, name, DepKind::RunTime) {
            Resolved::Module(m) => Some(m),
            Resolved::File { path, .. } => self.by_path.get(&self.path_key(&path)).copied(),
            Resolved::Other(_) => None,
        }
    }

    /// The module `name` is, as `loader` loads it: one already in the
    /// graph, or a new one (and whether it is new: to read its own).
    fn find(&mut self, loader: usize, name: &str, kind: DepKind) -> (usize, bool) {
        if self.format == Format::Elf
            && self.loaded_first()
            && let Some(m) = elf::already(self, loader, name, kind)
        {
            return (m, false);
        }
        let resolved = self.resolve(loader, name, kind);
        if let Resolved::Module(m) = resolved {
            return (m, false);
        }
        // The same file (or the same unfound name) is one module.
        let key = match &resolved {
            Resolved::File { path, .. } => Some(self.path_key(path)),
            Resolved::Module(_) | Resolved::Other(_) => None,
        };
        let name_key = self.name_key(name);
        if let Some(k) = &key
            && let Some(&i) = self.by_path.get(k)
        {
            if self.format == Format::Elf {
                elf::loaded(self, i, name, kind);
            }
            return (i, false);
        }
        if key.is_none()
            && let Some(&i) = self.by_name.get(&name_key)
        {
            return (i, false);
        }
        if self.graph.modules.len() >= self.options.max_modules {
            if !self
                .graph
                .notes
                .iter()
                .any(|n| n.starts_with("only the first"))
            {
                self.graph.notes.push(format!(
                    "only the first {} modules were read",
                    self.options.max_modules
                ));
            }
            let i = self.add(
                name.to_string(),
                Resolved::Other(Status::Unsearched),
                Some(loader),
            );
            return (i, false);
        }
        let new = matches!(resolved, Resolved::File { .. });
        let i = self.add(name.to_string(), resolved, Some(loader));
        if new && self.format == Format::Elf {
            elf::loaded(self, i, name, kind);
            self.graph.modules[i].by_processor = elf::for_other_processors(self, i);
        }
        (i, new)
    }

    /// The file `path` is, whatever its name.
    fn path_key(&self, path: &Path) -> PathBuf {
        let path = self.linked(&search::normalize(path));
        std::fs::canonicalize(&path).unwrap_or(path)
    }

    fn name_key(&self, name: &str) -> String {
        if self.format == Format::Pe {
            name.to_lowercase()
        } else {
            name.to_string()
        }
    }

    /// Adds a module.
    fn add(&mut self, name: String, resolved: Resolved, loader: Option<usize>) -> usize {
        let i = self.graph.modules.len();
        let depth = loader.map_or(0, |l| self.graph.modules[l].depth + 1);
        let resolved = match resolved {
            Resolved::File { path, how, loaded } => Resolved::File {
                path: search::normalize(&path),
                how,
                loaded,
            },
            Resolved::Other(Status::Missing { tried }) => Resolved::Other(Status::Missing {
                tried: tried.iter().map(|p| search::normalize(p)).collect(),
            }),
            Resolved::Other(Status::Assembly { dir }) => Resolved::Other(Status::Assembly {
                dir: search::normalize(&dir),
            }),
            other => other,
        };
        let (status, loaded) = match resolved {
            Resolved::File { path, how, loaded } => {
                self.by_path.insert(self.path_key(&path), i);
                (Status::Found { path, how }, Some(loaded))
            }
            Resolved::Other(status) => {
                self.by_name.insert(self.name_key(&name), i);
                (status, None)
            }
            // (Not one to add: a module already.)
            Resolved::Module(m) => return m,
        };
        let (format, arch) = match &loaded {
            Some(l) => (Some(self.format), l.arch.as_ref().map(|a| a.name.clone())),
            None => (None, None),
        };
        // (A found module is named by its file.)
        let name = match &status {
            Status::Found { path, .. } => path
                .file_name()
                .map_or(name.clone(), |n| n.to_string_lossy().into_owned()),
            _ => name,
        };
        let system = match &status {
            Status::Found { how, .. } => {
                how.is_system() || (self.format == Format::MachO && macho::is_system(&name))
            }
            Status::SharedCache | Status::Host => true,
            _ => false,
        };
        if self.format == Format::Pe
            && let Status::Found { path, how } = &status
        {
            pe::loaded(self, i, path, *how != Found::Assembly);
        }
        self.graph.modules.push(Module {
            format,
            arch,
            system,
            ..Module::new(name, status, depth)
        });
        self.loaded.push(loaded);
        self.parent.push(loader);
        i
    }

    /// The problems of module `first` and those after it: modules missing,
    /// imports missing.
    fn problems(&mut self, first: usize) {
        let mut problems = Vec::new();
        // (What only something loaded later needs doesn't stop the program.)
        let mut starts = vec![false; self.graph.modules.len()];
        for m in process::startup(&self.graph) {
            starts[m] = true;
        }
        let modules = &self.graph.modules;
        for (i, m) in modules.iter().enumerate().skip(first) {
            // (An ELF system library's are read, and what one lacks stops the
            // program too.)
            if m.system && !self.options.system && self.format != Format::Elf {
                continue;
            }
            // (What is loaded by name as it runs may not be there, and the
            // program say what it does then.)
            for d in m.deps.iter().filter(|d| d.kind != DepKind::RunTime) {
                let t = &modules[d.module];
                let severity = if d.kind.optional() || !starts[i] {
                    Severity::Warning
                } else {
                    Severity::Error
                };
                let what = match &t.status {
                    Status::Missing { tried } if tried.is_empty() && self.format == Format::Pe => {
                        "not looked for: a path, where a name should be".to_string()
                    }
                    Status::Missing { .. } => "not found".to_string(),
                    Status::ApiSetHostMissing { host, .. } => {
                        format!("an API set whose host, {host}, isn't on this system")
                    }
                    Status::WrongArch { arch, .. } => format!("only found for {arch}"),
                    Status::Unreadable { why, .. } => why.clone(),
                    Status::ApiSet {
                        host: None,
                        known: true,
                    } => {
                        // (An optional one: a driver asks whether it is
                        // there. Drivers with such imports were seen running.)
                        if self.pe.place == process::Place::Kernel
                            && d.name.to_ascii_lowercase().starts_with("ext-")
                        {
                            continue;
                        }
                        problems.push(Problem {
                            severity,
                            module: i,
                            message: format!(
                                "{} imports API set {}, which has no host here",
                                m.name, d.name
                            ),
                        });
                        continue;
                    }
                    _ => {
                        let missing: Vec<String> = d
                            .imports
                            .iter()
                            .filter(|x| x.status.is_missing() && !x.weak)
                            .map(Import::label)
                            .collect();
                        if !missing.is_empty() {
                            problems.push(Problem {
                                severity,
                                module: i,
                                message: format!(
                                    "{} imports {} from {} that it doesn't export: {}",
                                    m.name,
                                    plural(missing.len(), "symbol"),
                                    d.name,
                                    list(&missing)
                                ),
                            });
                        }
                        continue;
                    }
                };
                // (Once a module, not once a loader: the first's.)
                if self
                    .graph
                    .problems
                    .iter()
                    .chain(&problems)
                    .any(|p: &Problem| p.module == d.module && p.severity <= severity)
                {
                    continue;
                }
                problems.push(Problem {
                    severity,
                    module: d.module,
                    message: format!(
                        "{} ({} {}): {what}",
                        d.name,
                        match d.kind {
                            DepKind::DelayLoad => "delay-loaded by",
                            DepKind::Preload if self.format == Format::MachO => {
                                "inserted (DYLD_INSERT_LIBRARIES) into"
                            }
                            DepKind::Preload => "preloaded by /etc/ld.so.preload into",
                            DepKind::Filter => "stood for by",
                            DepKind::Auxiliary => "taken before its own symbols by",
                            DepKind::Audit => "auditing",
                            DepKind::WeakDylib => "weakly linked by",
                            DepKind::LazyDylib => "lazily loaded by",
                            DepKind::Import
                            | DepKind::Forwarder
                            | DepKind::DelayForwarder
                            | DepKind::ApiSetHost
                            | DepKind::Assembly
                            | DepKind::OptionalAssembly
                            | DepKind::Needed
                            | DepKind::Interpreter
                            | DepKind::Dylib
                            | DepKind::ReexportDylib
                            | DepKind::UpwardDylib
                            | DepKind::RunTime => "loaded by",
                        },
                        m.name
                    ),
                });
            }
            let missing: Vec<String> = m
                .unresolved
                .iter()
                .filter(|x| x.status == ImportStatus::Missing && !x.weak)
                .map(Import::label)
                .collect();
            if !missing.is_empty() {
                // (A library's may come from the program that loads it.)
                let severity = if !starts[i] || (i == 0 && !elf::is_executable(self, 0)) {
                    Severity::Warning
                } else {
                    Severity::Error
                };
                problems.push(Problem {
                    severity,
                    module: i,
                    message: format!(
                        "{} uses {} that nothing loaded defines: {}",
                        m.name,
                        plural(missing.len(), "symbol"),
                        list(&missing)
                    ),
                });
            }
        }
        self.graph.problems.extend(problems);
        // (What is loaded by name adds no other: it is of the same system.)
        if first == 0
            && modules.iter().any(|m| m.status == Status::Unsearched)
            && !self
                .graph
                .notes
                .iter()
                .any(|n| n.starts_with("only the first"))
        {
            self.graph.notes.push(format!(
                "system libraries weren't searched: no system root for {} on this host (give -sysroot)",
                self.format.name()
            ));
        }
    }
}

fn plural(n: usize, what: &str) -> String {
    if n == 1 {
        format!("1 {what}")
    } else {
        format!("{n} {what}s")
    }
}

/// A list's first items, and how many more.
fn list(items: &[String]) -> String {
    const SHOWN: usize = 8;
    let mut s = items[..items.len().min(SHOWN)].join(", ");
    if items.len() > SHOWN {
        s.push_str(&format!(
            ", and {} more (--json lists all)",
            items.len() - SHOWN
        ));
    }
    s
}

/// Whether `name` is a variable of [`Options::environment`].
pub fn is_environment(name: &str) -> bool {
    macho::VARIABLES.contains(&name)
}

/// The variables of [`Options::environment`].
pub fn environment_names() -> impl Iterator<Item = &'static str> {
    macho::VARIABLES.into_iter()
}

/// Whether `level` names a processor level whose libraries glibc keeps
/// apart (see [`Options::cpu`]).
pub fn is_processor_level(level: &str) -> bool {
    elf::is_level(level)
}

/// The processor levels' names.
pub fn processor_levels() -> impl Iterator<Item = &'static str> {
    elf::level_names()
}
