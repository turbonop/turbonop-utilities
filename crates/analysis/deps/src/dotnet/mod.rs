//! .NET assemblies: the assemblies they refer to, and the native libraries
//! their methods are declared to be in, as the runtime finds them.
//!
//! Which runtime a program has decides how: .NET's ([`host`]) or .NET
//! Framework's ([`framework`]). A program with a `.runtimeconfig.json`
//! beside it is .NET's; else its `TargetFrameworkAttribute` says; else an
//! `.exe` is .NET Framework's, which Windows itself runs; else the library
//! it takes the basic types from.
//!
//! A native library is looked for (as Microsoft's "Native library loading"
//! and "Default probing" say, and seen with programs of our own):
//!
//! - by .NET, by its name and then with `.dll` after it (but one that ends in
//!   `.dll` or `.exe`), each: in the directories of the native libraries
//!   that the program's `.deps.json` names (or the program's own, without
//!   that file) and the frameworks'; the assembly's own; then as
//!   `LoadLibrary` does;
//! - by .NET Framework, by its name: in the assembly's own directory, then
//!   as `LoadLibrary` does;
//! - `DefaultDllImportSearchPaths` leaves out the assembly's directory, or
//!   says where `LoadLibrary` looks.
//!
//! A file that isn't a library this process can load is passed over. What a
//! library found in one of those directories imports is looked for in its
//! own directory, in place of the program's.
//!
//! Not known here, and so not said: what a program loads through
//! `AssemblyLoadContext`, `AssemblyResolve`, `DllImportResolver`, and the
//! like; environment variables that change the host's search.

mod assembly;
mod bundled;
mod framework;
mod host;
mod members;
mod versions;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use turbonop_clr::bundle;
use turbonop_coff::Machine;
use turbonop_image::ImageView as _;
use turbonop_pe_image::ImageFile;

use crate::search::{Reject, directory_of, is_relative_name};
use crate::{Ctx, DepKind, Found, Import, ImportStatus, Loaded, Resolved, Status, Wanted};
use assembly::{Assembly, Identity, dotted};
use bundled::Bundled;
use framework::Framework;
use host::{Host, RUNTIME_FRAMEWORK};
use versions::FrameworkVersion;

pub(crate) use assembly::{is_for_any_processor, is_il_only};
pub(crate) use members::{exported_types, function_names, look_up_function, look_up_type};

/// `DllImportSearchPath.AssemblyDirectory`.
const ASSEMBLY_DIRECTORY: u32 = 0x2;
/// Those of its values that are `LoadLibraryEx`'s, for a name.
const LOAD_LIBRARY_FLAGS: u32 = 0x1E00;
/// The assembly .NET's runtime starts with.
const CORE_LIBRARY: &str = "System.Private.CoreLib.dll";

/// The runtime a program has.
#[derive(Default)]
enum Runtime {
    /// None: it isn't .NET's.
    #[default]
    None,
    Core(Box<Host>),
    Framework(Box<Framework>),
    /// Whichever its program has, which isn't given.
    Unknown,
}

/// What the search of a .NET program's assemblies keeps.
#[derive(Default)]
pub(crate) struct State {
    runtime: Runtime,
    /// The system .NET's runtime is for: `win`, `linux`, `osx`.
    system: &'static str,
    /// The program's directory.
    directory: PathBuf,
    /// Its files that are in its host's own.
    bundled: Option<Bundled>,
    /// Its assembly's file name, without its extension.
    name: String,
    /// The application of the native host that the root is.
    application: Option<String>,
    /// The same, of a host for another system than Windows, and why what it
    /// needs isn't followed.
    elsewhere: Option<(String, String)>,
    /// What each module read refers to, and its native libraries.
    assemblies: HashMap<usize, Assembly>,
    /// The types each has.
    types: HashMap<usize, HashMap<String, Option<Identity>>>,
    /// The runtime's own files, by their names (lower case).
    parts: HashMap<String, (PathBuf, Found)>,
    /// The native libraries found in a directory of the runtime's search:
    /// what they import is looked for beside them.
    beside: HashSet<PathBuf>,
}

/// How an image is a .NET program's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// An assembly.
    Assembly,
    /// .NET's native host for the application beside it.
    Host,
    /// The same, with its application in it: where its bundle's header is.
    Bundle(u64),
}

fn kind_of(loaded: &Loaded) -> Option<Kind> {
    let image = loaded.image()?;
    let pe = image.pe()?;
    if pe.clr().is_some() {
        return Some(Kind::Assembly);
    }
    if pe.is_dll() {
        return None;
    }
    let data = pe.sections().iter().find(|s| s.raw_name() == b".data")?;
    let start = usize::try_from(data.pointer_to_raw_data.get()).ok()?;
    let length = usize::try_from(data.size_of_raw_data.get()).ok()?;
    let bytes = loaded.data().get(start..start.checked_add(length)?)?;
    Some(match bundled::host(bytes)? {
        bundle::Host::Alone => Kind::Host,
        bundle::Host::WithBundle(header) => Kind::Bundle(header),
    })
}

/// The state of a search for `root`, an ELF or Mach-O program: .NET's host is
/// told, and the application it is for, which is looked at by its own path.
pub(crate) fn of_another_system(root: &Path, loaded: &Loaded) -> State {
    let mut state = State::default();
    let host = loaded.image().and_then(|image| {
        let mut sections = image.sections().iter();
        let data = sections.find(|s| matches!(s.name, b".data" | b"__data"))?;
        let start = usize::try_from(data.file_offset).ok()?;
        let length = usize::try_from(data.file_size).ok()?;
        bundled::host(loaded.data().get(start..start.checked_add(length)?)?)
    });
    let Some(host) = host else {
        return state;
    };
    let (name, path) = match host {
        bundle::Host::WithBundle(header) => {
            let Ok(bundled) = Bundled::new(root, loaded.data(), header) else {
                let why = "the .NET application in the program can't be read".into();
                state.elsewhere = Some((".NET application".into(), why));
                return state;
            };
            let name = format!("{}.dll", bundled.name().unwrap_or_else(|| stem(root)));
            let path = bundled.path(&name);
            (name, path)
        }
        bundle::Host::Alone => {
            // (`app`'s is `app.dll`; `my.app`'s, `my.app.dll`.)
            let name = root.file_name().unwrap_or_default().to_string_lossy();
            let name = format!("{name}.dll");
            let path = directory_of(root).join(&name);
            (name, path.is_file().then_some(path))
        }
    };
    let why = match path {
        Some(path) => format!(
            "the .NET application that this program runs: what it needs is found from its own \
             path, {}",
            path.display()
        ),
        None => "the .NET application that this program runs, which isn't with it".into(),
    };
    state.elsewhere = Some((name, why));
    state
}

fn read(loaded: &Loaded) -> Option<Assembly> {
    assembly::read(loaded.image()?.pe()?)
}

fn stem(path: &Path) -> String {
    let name = path.file_stem().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

/// Which .NET `assembly` is made for, as its references say: the version of
/// .NET (`Ok`), or whether it is .NET Framework (`Err`); `None`: either.
fn made_for(assembly: &Assembly) -> Option<Result<FrameworkVersion, ()>> {
    let version = |major, minor| FrameworkVersion {
        major,
        minor,
        patch: 0,
        before_release: String::new(),
    };
    if let Some(target) = &assembly.target {
        let (name, number) = target.split_once(",Version=v")?;
        let mut parts = number.split([',', '.']).map(str::parse::<u32>);
        let major = parts.next()?.ok()?;
        let minor = parts.next().and_then(Result::ok).unwrap_or(0);
        return match name {
            ".NETCoreApp" => Some(Ok(version(major, minor))),
            ".NETFramework" => Some(Err(())),
            _ => None,
        };
    }
    let refers = |name: &str| {
        let mut all = assembly.references.iter();
        all.find(|r| r.to.name.eq_ignore_ascii_case(name))
    };
    if refers("netstandard").is_some() {
        return None;
    }
    if refers("mscorlib").is_some() {
        return Some(Err(()));
    }
    let basic = refers("System.Private.CoreLib").or_else(|| refers("System.Runtime"))?;
    // (.NET Standard's facades end at 4.2.0; 4.2.1 is .NET Core 2.1's.)
    match basic.to.version {
        [major, minor, ..] if major >= 5 => Some(Ok(version(major, minor))),
        [4, 2, 1, _] => Some(Ok(version(2, 1))),
        [4, 2, 2, _] => Some(Ok(version(3, 1))),
        _ => None,
    }
}

/// The directory .NET is installed in on a system that isn't Windows, as its
/// packages install it.
fn usual_directory() -> Option<PathBuf> {
    let mut usual = [
        "/usr/share/dotnet",
        "/usr/lib/dotnet",
        "/usr/local/share/dotnet",
    ]
    .into_iter()
    .map(PathBuf::from);
    usual.find(|d| cfg!(unix) && d.is_dir())
}

/// The machine that the .NET of a system that isn't Windows is for, by one
/// of its runtimes: what a program for any processor runs as there.
pub(crate) fn installed_machine(options: &crate::Options) -> Option<Machine> {
    let dotnet = options.dotnet.clone().or_else(usual_directory)?;
    let data = host::runtimes(&dotnet).into_iter().find_map(|directory| {
        let core = directory.join(CORE_LIBRARY);
        turbonop_mmap::Mmap::open_named(&core).ok()
    })?;
    Some(ImageFile::parse(&data).ok()?.machine().of_dotnet().0)
}

/// The directory .NET is installed in, for programs of `arch`: the one
/// given, or by the system's own.
fn dotnet_directory(ctx: &Ctx<'_>, arch: &str) -> Option<PathBuf> {
    if let Some(given) = &ctx.options.dotnet {
        return Some(given.clone());
    }
    let Some(windows) = &ctx.sysroot else {
        return usual_directory();
    };
    let drive = windows.parent()?;
    let programs = |name: &str| drive.join(name).join("dotnet");
    Some(match (arch, ctx.pe.system_name) {
        ("x86", Some("x86")) => programs("Program Files"),
        ("x86", _) => programs("Program Files (x86)"),
        ("x64", Some("arm64")) => programs("Program Files").join("x64"),
        _ => programs("Program Files"),
    })
}

impl State {
    /// The state of a search for the .NET program `program` (the library
    /// `root` itself, where that isn't given); none's, for another image.
    pub fn new(ctx: &mut Ctx<'_>, root: &Path, loaded: &Loaded) -> Self {
        let mut state = State::default();
        let given = ctx.options.program.clone();
        let other = given
            .as_deref()
            .and_then(|p| ctx.search.open_assembly(p).ok());
        let (path, image) = match (&given, &other) {
            (Some(path), Some(image)) if kind_of(image).is_some() => (path.as_path(), image),
            _ => (root, loaded),
        };
        let Some(kind) = kind_of(image) else {
            return state;
        };
        state.directory = directory_of(path);
        state.name = stem(path);
        let mut own = read(image);
        match kind {
            // (In the file of its host: its program is that one.)
            Kind::Assembly => {
                if let Some(Ok(bundled)) = Bundled::around(path) {
                    state.directory = directory_of(bundled.program());
                    state.name = bundled.name().unwrap_or(state.name);
                    state.bundled = Some(bundled);
                }
            }
            Kind::Bundle(header) => match Bundled::new(path, image.data(), header) {
                Ok(bundled) => {
                    if let Some(why) = bundled.damage() {
                        let path = path.display();
                        ctx.note(format!(
                            "{path}: not all of the .NET application in it can be read: {why}"
                        ));
                    }
                    state.name = bundled.name().unwrap_or(state.name);
                    let name = format!("{}.dll", state.name);
                    let application = bundled.path(&name);
                    let application = application.and_then(|p| ctx.search.open_assembly(&p).ok());
                    own = application.as_ref().and_then(read);
                    if path == root {
                        state.application = Some(name);
                    }
                    state.bundled = Some(bundled);
                }
                Err(why) => {
                    let path = path.display();
                    ctx.note(format!(
                        "{path}: the .NET application in it can't be read: {why}"
                    ));
                    return state;
                }
            },
            Kind::Host => {
                let name = format!("{}.dll", state.name);
                let application = ctx.search.open_assembly(&state.directory.join(&name)).ok();
                own = application.as_ref().and_then(read);
                if path == root {
                    state.application = Some(name);
                }
            }
        }
        let own = own.unwrap_or_default();
        let config = format!("{}{}", state.name, bundled::CONFIGURATION);
        let is_configured = match &state.bundled {
            Some(b) if b.path(&config).is_some() => true,
            _ => state.directory.join(config).is_file(),
        };
        let is_exe = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
        let core = match made_for(&own) {
            _ if kind != Kind::Assembly || is_configured => {
                Some(made_for(&own).and_then(Result::ok))
            }
            Some(Ok(version)) if own.target.is_some() || !is_exe => Some(Some(version)),
            Some(Err(())) => None,
            _ if is_exe && own.starts => None,
            _ => {
                state.runtime = Runtime::Unknown;
                return state;
            }
        };
        let arch = ctx.search.arch.as_ref().map_or("", |a| a.name.as_str());
        let arch = arch.to_string();
        match core {
            Some(made_for) => state.with_host(ctx, &arch, made_for, is_configured),
            None => {
                let mut config = path.as_os_str().to_os_string();
                config.push(".config");
                let config = PathBuf::from(config);
                let config = own.starts.then_some(config.as_path());
                // (A library's runtime is its program's: .NET Framework 4's
                // runs those made for the earlier too.)
                let made_for = if own.starts {
                    &*own.runtime
                } else {
                    "v4.0.30319"
                };
                state.with_framework(ctx, &arch, config, made_for);
            }
        }
        state
    }

    fn with_host(
        &mut self,
        ctx: &mut Ctx<'_>,
        arch: &str,
        made_for: Option<FrameworkVersion>,
        configured: bool,
    ) {
        let dotnet = dotnet_directory(ctx, arch);
        // (Another system's, by what is installed.)
        let system = if ctx.sysroot.is_some() {
            "win"
        } else {
            system_of(dotnet.as_deref())
        };
        let major = made_for.as_ref().map(|v| v.major);
        let runtimes = host::runtime_identifiers(system, arch, major);
        let host = Host::new(&host::Program {
            directory: &self.directory,
            bundled: self.bundled.as_ref(),
            name: &self.name,
            runtimes: &runtimes,
            dotnet: dotnet.as_deref(),
            made_for,
        });
        if let Some(why) = &host.conflict {
            ctx.note(format!(
                "the frameworks of {} don't go together: {why}",
                self.name
            ));
        }
        if !configured && !host.self_contained {
            ctx.note(format!(
                "{0} has no {0}.runtimeconfig.json, which would name its shared framework: it is \
                 taken to have the one it was made for",
                self.name
            ));
        }
        if host.manifest.is_none() {
            ctx.note(format!(
                "{0} has no {0}.deps.json: every assembly in its directory is taken to be its, as \
                 .NET does",
                self.name
            ));
        }
        self.system = system;
        for part in self.runtime_parts() {
            // (Another system's native libraries aren't read here.)
            if (system == "win" || part == CORE_LIBRARY)
                && let Some(directory) = host.runtime_directory(&self.directory)
            {
                let bundled = self.bundled.as_ref().and_then(|b| b.path(&part));
                let place = match bundled.filter(|_| host.self_contained) {
                    Some(path) => (path, Found::Bundle),
                    None if host.self_contained => (directory.join(&part), Found::AppDir),
                    None => (directory.join(&part), Found::SharedFramework),
                };
                // (The host of an application in one file has in it what of
                // the runtime isn't there.)
                let is_linked = self.bundled.is_some()
                    && matches!(&place, (path, Found::AppDir) if !path.is_file());
                if !is_linked {
                    self.parts.insert(part.to_lowercase(), place);
                }
            }
        }
        let resolver = if host.self_contained {
            Some((self.directory.clone(), Found::AppDir))
        } else {
            let directory = dotnet.as_deref().and_then(host::resolver_directory);
            directory.map(|d| (d, Found::RuntimeDir))
        };
        let is_linked = host.self_contained && self.bundled.is_some();
        if system == "win"
            && !is_linked
            && let Some((directory, how)) = resolver
        {
            let part = self.native_part("hostfxr");
            let path = directory.join(&part);
            self.parts.insert(part, (path, how));
        }
        self.runtime = Runtime::Core(Box::new(host));
    }

    fn with_framework(&mut self, ctx: &Ctx<'_>, arch: &str, config: Option<&Path>, made_for: &str) {
        let framework = Framework::new(
            ctx.sysroot.as_deref(),
            arch,
            &self.directory,
            config,
            made_for,
        );
        for part in framework.runtime.parts() {
            if let Some(directory) = &framework.directory {
                self.parts.insert(
                    (*part).to_string(),
                    (directory.join(part), Found::RuntimeDir),
                );
            }
        }
        self.runtime = Runtime::Framework(Box::new(framework));
    }

    /// The file name of the runtime's native library `name`.
    fn native_part(&self, name: &str) -> String {
        match self.system {
            "linux" => format!("lib{name}.so"),
            "osx" => format!("lib{name}.dylib"),
            _ => format!("{name}.dll"),
        }
    }

    /// The files that are .NET's runtime, besides the one that finds it.
    fn runtime_parts(&self) -> Vec<String> {
        let native = ["hostpolicy", "coreclr", "clrjit"];
        let mut out: Vec<String> = native.iter().map(|n| self.native_part(n)).collect();
        out.push(CORE_LIBRARY.into());
        out
    }

    /// Whether the program runs in .NET's own host, which isn't the image
    /// searched.
    pub fn is_hosted(&self) -> bool {
        matches!(self.runtime, Runtime::Core(_)) && self.application.is_none()
    }

    /// The application of a host for another system, as the host names it.
    pub fn wanted_elsewhere(&self) -> Option<Wanted> {
        let (name, _) = self.elsewhere.as_ref()?;
        Some(Wanted {
            name: name.clone(),
            kind: DepKind::Application,
            imports: Vec::new(),
        })
    }

    /// Why it isn't followed.
    pub fn why_elsewhere(&self) -> Option<&str> {
        self.elsewhere.as_ref().map(|(_, why)| &**why)
    }

    /// The directory that .NET's host, the process's program, is in, where
    /// it isn't the image's own.
    pub fn host_directory(&self, ctx: &Ctx<'_>) -> Option<PathBuf> {
        if self.is_hosted() && self.bundled.is_some() {
            return Some(self.directory.clone());
        }
        let own = self.directory.join(format!("{}.exe", self.name));
        if !self.is_hosted() || own.is_file() {
            return None;
        }
        let arch = ctx.search.arch.as_ref().map_or("", |a| a.name.as_str());
        dotnet_directory(ctx, arch)
    }
}

/// The system that the .NET in `dotnet` is for, by its files.
fn system_of(dotnet: Option<&Path>) -> &'static str {
    let has = |name: &str| dotnet.is_some_and(|d| d.join(name).is_file());
    if has("dotnet.exe") {
        "win"
    } else if cfg!(target_os = "macos") {
        "osx"
    } else if has("dotnet") {
        "linux"
    } else {
        "win"
    }
}

/// What the .NET program is made of besides what module 0 names itself: its
/// runtime, and its application.
fn wanted_by_program(ctx: &Ctx<'_>) -> Vec<Wanted> {
    let state = &ctx.dotnet;
    let plain = |name: String, kind| Wanted {
        name,
        kind,
        imports: Vec::new(),
    };
    let mut out = Vec::new();
    match &state.runtime {
        Runtime::Core(host) => {
            // (A host with the runtime linked into it loads none.)
            let is_linked = host.self_contained && state.bundled.is_some();
            if !is_linked {
                out.push(plain(state.native_part("hostfxr"), DepKind::Runtime));
            }
            let frameworks = host.frameworks.iter();
            out.extend(frameworks.map(|f| plain(f.label(), DepKind::Framework)));
            if host.self_contained {
                let parts = state.runtime_parts().into_iter();
                let is_there = |p: &String| state.parts.contains_key(&p.to_lowercase());
                let parts = parts.filter(|p| !is_linked || is_there(p));
                out.extend(parts.map(|p| plain(p, DepKind::Runtime)));
            }
        }
        Runtime::Framework(f) => out.push(plain(f.runtime.label().into(), DepKind::Framework)),
        Runtime::None | Runtime::Unknown => {}
    }
    if let Some(application) = &state.application {
        out.push(plain(application.clone(), DepKind::Application));
    }
    out
}

/// What module `m` loads as a .NET assembly, or as a part of its runtime:
/// `None` if it is neither. Whether its imports count (Windows' loader reads
/// them) is the caller's to ask of [`is_loaded_by_windows`].
pub(crate) fn wanted(ctx: &mut Ctx<'_>, m: usize) -> Option<Vec<Wanted>> {
    if matches!(ctx.graph.modules[m].status, Status::Framework { .. }) {
        return Some(wanted_by_framework(ctx, m));
    }
    let mut out = if m == 0 {
        wanted_by_program(ctx)
    } else {
        Vec::new()
    };
    let assembly = ctx.loaded[m].as_ref().and_then(read);
    let Some(assembly) = assembly else {
        return (!out.is_empty()).then_some(out);
    };
    let import = |name: &str| Import {
        name: Some(name.to_string()),
        ordinal: None,
        version: None,
        weak: false,
        status: ImportStatus::Unchecked,
    };
    out.extend(assembly.references.iter().map(|r| Wanted {
        name: r.to.label(),
        kind: DepKind::Reference,
        imports: r.types.iter().map(|t| import(t)).collect(),
    }));
    out.extend(assembly.libraries.iter().map(|l| {
        Wanted {
            name: l.name.clone(),
            kind: DepKind::PlatformInvoke,
            imports: l
                .functions
                .iter()
                .map(|(name, _)| match name.strip_prefix('#').map(str::parse) {
                    Some(Ok(ordinal)) => Import {
                        name: None,
                        ordinal: Some(ordinal),
                        ..import(name)
                    },
                    _ => import(name),
                })
                .collect(),
        }
    }));
    ctx.dotnet.assemblies.insert(m, assembly);
    Some(out)
}

/// The runtime's files in the framework that module `m` is.
fn wanted_by_framework(ctx: &Ctx<'_>, m: usize) -> Vec<Wanted> {
    let parts: Vec<String> = match &ctx.dotnet.runtime {
        Runtime::Core(_) if ctx.graph.modules[m].name.starts_with(RUNTIME_FRAMEWORK) => {
            ctx.dotnet.runtime_parts()
        }
        Runtime::Framework(f) => f.runtime.parts().iter().map(|p| (*p).to_string()).collect(),
        Runtime::Core(_) | Runtime::None | Runtime::Unknown => Vec::new(),
    };
    let parts = parts.into_iter();
    parts
        .map(|p| Wanted {
            name: p,
            kind: DepKind::Runtime,
            imports: Vec::new(),
        })
        .collect()
}

/// Whether Windows' loader loads module `m`, and what it imports: not an
/// assembly of IL alone, which the runtime reads itself (but the program
/// that Windows starts).
pub(crate) fn is_loaded_by_windows(ctx: &Ctx<'_>, m: usize) -> bool {
    let image = ctx.loaded[m].as_ref().and_then(Loaded::image);
    let Some(pe) = image.as_ref().and_then(|i| i.pe()) else {
        return true;
    };
    !is_il_only(pe) || (m == 0 && !ctx.dotnet.is_hosted())
}

/// Where `name` is, that `loader` wants by one of .NET's kinds.
pub(crate) fn resolve(ctx: &mut Ctx<'_>, loader: usize, name: &str, kind: DepKind) -> Resolved {
    match kind {
        DepKind::Framework => framework(ctx, name),
        DepKind::Runtime => part(ctx, name),
        DepKind::Application => {
            let bundled = ctx.dotnet.bundled.as_ref().and_then(|b| b.path(name));
            let place = match bundled {
                Some(path) => (path, Found::Bundle),
                None => (ctx.dotnet.directory.join(name), Found::AppDir),
            };
            open(ctx, vec![place], None)
        }
        DepKind::Reference => {
            let wanted = ctx.dotnet.assemblies.get(&loader).and_then(|a| {
                let mut references = a.references.iter();
                references
                    .find(|r| r.to.label() == name)
                    .map(|r| r.to.clone())
            });
            match wanted {
                Some(wanted) => assembly(ctx, &wanted),
                None => Resolved::Other(Status::Missing { tried: Vec::new() }),
            }
        }
        _ => native(ctx, loader, name),
    }
}

fn framework(ctx: &Ctx<'_>, name: &str) -> Resolved {
    let missing = |looked_in: &Option<PathBuf>| match looked_in {
        Some(d) => Status::Missing {
            tried: vec![d.join("*")],
        },
        None => Status::Unsearched,
    };
    Resolved::Other(match &ctx.dotnet.runtime {
        Runtime::Core(host) => match host.frameworks.iter().find(|f| f.label() == name) {
            Some(f) => match &f.found {
                Some((_, dir)) => Status::Framework { dir: dir.clone() },
                None => missing(&f.looked_in),
            },
            None => Status::Missing { tried: Vec::new() },
        },
        Runtime::Framework(f) => match &f.directory {
            Some(dir) => Status::Framework { dir: dir.clone() },
            None => missing(&f.looked_in),
        },
        Runtime::None | Runtime::Unknown => Status::Missing { tried: Vec::new() },
    })
}

/// A file of the runtime's.
fn part(ctx: &mut Ctx<'_>, name: &str) -> Resolved {
    match ctx.dotnet.parts.get(&name.to_lowercase()).cloned() {
        Some(place) => open(ctx, vec![place], None),
        // (Another system's files have other names.)
        None => Resolved::Other(Status::Unsearched),
    }
}

/// Whether the first, a file's, will do for the second, what is asked for.
type IsWanted = fn(&Identity, &Identity) -> bool;

/// The first of `places` that is there: `wanted`, by what `is` says of it.
fn open(
    ctx: &Ctx<'_>,
    places: Vec<(PathBuf, Found)>,
    wanted: Option<(&Identity, IsWanted)>,
) -> Resolved {
    let mut tried = Vec::new();
    for (path, how) in places {
        let loaded = match ctx.search.open_assembly(&path) {
            Ok(loaded) => loaded,
            Err(Reject::Absent) => {
                tried.push(path);
                continue;
            }
            Err(Reject::WrongArch(arch)) => {
                return Resolved::Other(Status::WrongArch { path, arch });
            }
            Err(Reject::Unreadable(why) | Reject::NotAnImage(why)) => {
                return Resolved::Other(Status::Unreadable { path, why });
            }
        };
        if let Some((wanted, is)) = wanted {
            let image = loaded.image();
            let own = image.as_ref().and_then(|i| assembly::identity_of(i.pe()?));
            let Some(own) = own else {
                return Resolved::Other(Status::Unreadable {
                    path,
                    why: "not a .NET assembly".into(),
                });
            };
            if !own.name.eq_ignore_ascii_case(&wanted.name) || !is(&own, wanted) {
                let same_version = own.version == wanted.version;
                let text = |i: &Identity| {
                    if same_version {
                        i.version_and_key()
                    } else {
                        dotted(i.version)
                    }
                };
                return Resolved::Other(Status::WrongVersion {
                    path,
                    version: text(&own),
                    wanted: text(wanted),
                });
            }
        }
        return Resolved::File { path, how, loaded };
    }
    Resolved::Other(Status::Missing { tried })
}

/// The assembly `wanted`.
fn assembly(ctx: &mut Ctx<'_>, wanted: &Identity) -> Resolved {
    let directory = ctx.dotnet.directory.clone();
    let name = &wanted.name;
    let file = is_relative_name(name).then(|| directory.join(format!("{name}.dll")));
    match &ctx.dotnet.runtime {
        Runtime::Core(host) => {
            let unsearched = host.frameworks.iter().any(|f| f.looked_in.is_none());
            let found = host.assemblies.get(&name.to_lowercase());
            let Some(found) = found else {
                if host.manifest.is_some() && file.as_ref().is_some_and(|f| f.is_file()) {
                    let text = format!(
                        "{name}.dll is beside {0}, but {0}.deps.json doesn't name it, so .NET \
                         doesn't look there",
                        ctx.dotnet.name
                    );
                    ctx.note(text);
                }
                // (A framework that wasn't looked for may have it.)
                if unsearched {
                    return Resolved::Other(Status::Unsearched);
                }
                return Resolved::Other(Status::Missing {
                    tried: file.into_iter().collect(),
                });
            };
            let place = (found.path.clone(), found.how);
            // (A later version will do; its key isn't looked at.)
            open(
                ctx,
                vec![place],
                Some((wanted, |own, w| own.version >= w.version)),
            )
        }
        Runtime::Framework(framework) => {
            let found = framework.look_up(wanted);
            if let Some(why) = found.unknown {
                return Resolved::Other(Status::Unknown { why });
            }
            let unsearched = framework.looked_in.is_none();
            let found = open(
                ctx,
                found.places,
                Some((&found.wanted, |own, w| {
                    w.token.is_none() || (own.version == w.version && own.token == w.token)
                })),
            );
            match found {
                // (Its runtime, or the global assembly cache, may have it.)
                Resolved::Other(Status::Missing { .. }) if unsearched => {
                    Resolved::Other(Status::Unsearched)
                }
                found => found,
            }
        }
        Runtime::None | Runtime::Unknown => {
            let places = file.into_iter().map(|f| (f, Found::AppDir)).collect();
            match open(ctx, places, None) {
                Resolved::Other(Status::Missing { .. }) => Resolved::Other(Status::Unknown {
                    why: "it is .NET's or .NET Framework's, whichever the program that loads this \
                          has (--program)"
                        .into(),
                }),
                found => found,
            }
        }
    }
}

/// The native library that methods of `loader` are declared to be in, by
/// `name`.
fn native(ctx: &mut Ctx<'_>, loader: usize, name: &str) -> Resolved {
    // (The runtime's own functions.)
    if matches!(name, "QCall" | "__Internal") {
        return Resolved::Other(Status::Host);
    }
    let search = ctx.dotnet.assemblies.get(&loader).and_then(|a| {
        let mut libraries = a.libraries.iter();
        libraries.find(|l| l.name == name).and_then(|l| l.search)
    });
    let mut directories = Vec::new();
    let mut names = vec![name.to_string()];
    if let Runtime::Core(host) = &ctx.dotnet.runtime {
        directories.extend(host.native.iter().cloned());
        let lower = name.to_lowercase();
        if !lower.ends_with(".dll") && !lower.ends_with(".exe") {
            names.push(format!("{name}.dll"));
        }
    }
    if search.is_none_or(|s| s & ASSEMBLY_DIRECTORY != 0)
        && let Some(path) = ctx.graph.modules[loader].status.path()
    {
        let directory = directory_of(path);
        let bundled = ctx.dotnet.bundled.as_ref();
        let is_bundled = bundled.is_some_and(|b| directory.starts_with(b.directory()));
        let how = if is_bundled {
            Found::Bundle
        } else {
            Found::AssemblyDir
        };
        directories.push((directory, how));
    }
    let mut tried = Vec::new();
    let mut other = None;
    for name in names {
        if is_relative_name(&name) {
            for (directory, how) in &directories {
                let path = ctx.search.in_dir(directory, &crate::pe::file_name(&name));
                match ctx.search.open(&path) {
                    Ok(loaded) => {
                        ctx.dotnet.beside.insert(crate::search::normalize(&path));
                        return Resolved::File {
                            path,
                            how: *how,
                            loaded,
                        };
                    }
                    Err(Reject::Absent) => {}
                    Err(Reject::WrongArch(arch)) => {
                        let path = path.clone();
                        other.get_or_insert(Status::WrongArch { path, arch });
                    }
                    Err(Reject::Unreadable(why) | Reject::NotAnImage(why)) => {
                        let path = path.clone();
                        other.get_or_insert(Status::Unreadable { path, why });
                    }
                }
                if !tried.contains(&path) {
                    tried.push(path);
                }
            }
        }
        ctx.flags = Some(search.unwrap_or(0) & LOAD_LIBRARY_FLAGS);
        let found = crate::pe::resolve(ctx, loader, &name, DepKind::RunTime);
        ctx.flags = None;
        match found {
            Resolved::Other(Status::Missing { tried: more }) => {
                for path in more {
                    if !tried.contains(&path) {
                        tried.push(path);
                    }
                }
            }
            Resolved::Other(status @ (Status::WrongArch { .. } | Status::Unreadable { .. })) => {
                other.get_or_insert(status);
            }
            // (No system to look in.)
            Resolved::Other(status @ Status::Unsearched) => {
                other = Some(status);
            }
            found => return found,
        }
    }
    Resolved::Other(other.unwrap_or(Status::Missing { tried }))
}

/// The directory that is searched in place of the program's for what
/// `loader` imports: that of the native library the runtime loaded by its
/// path, if that is how `loader` came to be loaded.
pub(crate) fn directory_beside(ctx: &Ctx<'_>, loader: usize) -> Option<PathBuf> {
    if ctx.dotnet.beside.is_empty() {
        return None;
    }
    let mut at = Some(loader);
    while let Some(m) = at {
        let path = ctx.graph.modules[m].status.path();
        if let Some(path) = path.filter(|p| ctx.dotnet.beside.contains(*p)) {
            return Some(directory_of(path));
        }
        at = ctx.parent.get(m).copied().flatten();
    }
    None
}
