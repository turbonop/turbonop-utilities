//! What the search comes to: the modules, how each was found, and what each
//! loads by which kind of name.

use std::path::{Path, PathBuf};

use turbonop_image::Format;

use crate::{Exports, Facts, RunTime, System, order, process};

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
    /// A directory of the search order given ([`crate::Options::order`]).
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
    /// A directory dyld looks in last, for an image built with an old SDK.
    Fallback,
    /// `@loader_path`.
    LoaderPath,
    /// `@executable_path`.
    ExecutablePath,
    /// A .NET shared framework's directory.
    SharedFramework,
    /// .NET Framework's global assembly cache.
    GlobalAssemblyCache,
    /// The directory of .NET's host resolver, or of .NET Framework's runtime.
    RuntimeDir,
    /// The directory of the .NET assembly that names it.
    AssemblyDir,
    /// A directory of packages that a .NET program's configuration names
    /// (`additionalProbingPaths`).
    PackageDir,
    /// A directory below the program's that its .NET Framework configuration
    /// names (`privatePath`).
    ProbingPath,
    /// Where a .NET Framework program's configuration says (`codeBase`).
    CodeBase,
    /// In the program's own file (a .NET application published as one file).
    Bundle,
    /// The directory of a Java runtime's own native libraries.
    JavaRuntimeDir,
    /// In the package (an APK, an app bundle, a module) that loads it.
    Package,
}

impl Found {
    const ALL: [Found; 32] = [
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
        Found::Fallback,
        Found::LoaderPath,
        Found::ExecutablePath,
        Found::SharedFramework,
        Found::GlobalAssemblyCache,
        Found::RuntimeDir,
        Found::AssemblyDir,
        Found::PackageDir,
        Found::ProbingPath,
        Found::CodeBase,
        Found::Bundle,
        Found::JavaRuntimeDir,
        Found::Package,
    ];

    /// The one that `text` describes ([`Found::describe`]).
    pub fn described(text: &str) -> Option<Found> {
        Found::ALL.into_iter().find(|f| f.describe() == text)
    }

    /// Whether a module found so is the system's: a known DLL, one in the
    /// system or Windows directory, or in a default library directory; or
    /// .NET's own.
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
                | Found::SharedFramework
                | Found::GlobalAssemblyCache
                | Found::RuntimeDir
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
            Found::Fallback => "dyld's fallback directory",
            Found::LoaderPath => "@loader_path",
            Found::ExecutablePath => "@executable_path",
            Found::SharedFramework => "shared framework",
            Found::GlobalAssemblyCache => "global assembly cache",
            Found::RuntimeDir => ".NET's directory",
            Found::AssemblyDir => "the assembly's directory",
            Found::PackageDir => "additional probing path",
            Found::ProbingPath => "the program's private path",
            Found::CodeBase => "the program's codeBase",
            Found::Bundle => "in the program's file",
            Found::JavaRuntimeDir => "the Java runtime's directory",
            Found::Package => "in the package",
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
    /// A .NET assembly of the name is there, but not one that will do: its
    /// version, and that wanted (each with its key, where that is what
    /// differs).
    WrongVersion {
        path: PathBuf,
        version: String,
        wanted: String,
    },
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
    /// on this host (see [`crate::Options::sysroot`]).
    Unsearched,
    /// A side-by-side assembly a manifest names, found: its directory.
    Assembly { dir: PathBuf },
    /// .NET's shared framework, or .NET Framework: its directory.
    Framework { dir: PathBuf },
    /// Which it is can't be told, and why.
    Unknown { why: String },
    /// A WebAssembly import's module that its host provides (its runtime,
    /// or JavaScript: `env`, `wasi_snapshot_preview1`), or a library that is
    /// .NET's runtime itself (`QCall`), not a file.
    Host,
}

impl Status {
    /// Whether the module is missing (or unusable).
    pub fn is_problem(&self) -> bool {
        matches!(
            self,
            Status::Missing { .. }
                | Status::WrongArch { .. }
                | Status::WrongVersion { .. }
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
    /// [`crate::run_time`]), or found so.
    RunTime,
    /// The .NET framework a program has.
    Framework,
    /// A file of .NET's runtime, which its host loads before the program.
    Runtime,
    /// The application that .NET's native host (`<program>.exe`) is for.
    Application,
    /// An assembly that a .NET assembly refers to (loaded when something of
    /// it is first used).
    Reference,
    /// A native library that a .NET method is declared to be in
    /// (`DllImport`; loaded when one is first called).
    PlatformInvoke,
}

impl DepKind {
    const ALL: [DepKind; 24] = [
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
        DepKind::Framework,
        DepKind::Runtime,
        DepKind::Application,
        DepKind::Reference,
        DepKind::PlatformInvoke,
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
            DepKind::Framework => "framework",
            DepKind::Runtime => "runtime",
            DepKind::Application => "application",
            DepKind::Reference => "assembly-reference",
            DepKind::PlatformInvoke => "platform-invoke",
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
                | DepKind::Reference
                | DepKind::PlatformInvoke
        )
    }

    /// Whether it is .NET's: found by its runtime, not by the system's loader.
    pub fn is_dotnet(self) -> bool {
        matches!(
            self,
            DepKind::Framework
                | DepKind::Runtime
                | DepKind::Application
                | DepKind::Reference
                | DepKind::PlatformInvoke
        )
    }

    /// Whether it is loaded only when first used, or asked for by name, not
    /// when the program starts.
    pub fn later(self) -> bool {
        matches!(
            self,
            DepKind::DelayLoad
                | DepKind::DelayForwarder
                | DepKind::LazyDylib
                | DepKind::RunTime
                | DepKind::Reference
                | DepKind::PlatformInvoke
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
    /// `glibc-hwcaps`): the level, and the file. Of a library in an Android
    /// package: the ABIs of the others it is there for, and each's file.
    pub by_processor: Vec<(String, PathBuf)>,
    /// How deep it is (the root is 0; its first loader's depth plus one).
    pub depth: usize,
    /// Whether what it loads was read. (Not, of a system library, unless
    /// asked for, or an ELF one: see [`crate::Options::system`].)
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
    pub(crate) fn new(name: String, status: Status, depth: usize) -> Self {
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
    /// The symbols the message speaks of, all of them, if it speaks of any.
    pub symbols: Vec<String>,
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
    /// The exports of the module asked for ([`crate::Options::exports_of`]), if it
    /// is one, and was read.
    pub exports: Option<Exports>,
}
