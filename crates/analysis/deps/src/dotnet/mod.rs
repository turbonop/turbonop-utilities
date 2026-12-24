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
mod framework;
mod host;
mod versions;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use turbonop_coff::Machine;
use turbonop_pe_image::ImageFile;

use crate::search::{Reject, directory_of, is_relative_name};
use crate::{Ctx, DepKind, Found, Import, ImportStatus, Loaded, Resolved, Status, Wanted};
use assembly::{Assembly, Identity, Reference, Spelling, dotted};
use framework::Framework;
use host::{Host, RUNTIME_FRAMEWORK};
use versions::FrameworkVersion;

pub(crate) use assembly::{is_for_any_processor, is_il_only};

/// `DllImportSearchPath.AssemblyDirectory`.
const ASSEMBLY_DIRECTORY: u32 = 0x2;
/// Those of its values that are `LoadLibraryEx`'s, for a name.
const LOAD_LIBRARY_FLAGS: u32 = 0x1E00;
/// The most type forwarders followed in a chain.
const MAX_FORWARDS: usize = 32;
/// The assembly .NET's runtime starts with.
const CORE_LIBRARY: &str = "System.Private.CoreLib.dll";
/// What says that a program is .NET's host for an application, in its data:
/// the marker of a bundle, whose header's place in the file is before it.
const BUNDLE_MARKER: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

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
    /// Its assembly's file name, without its extension.
    name: String,
    /// The application of the native host that the root is.
    application: Option<String>,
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
    /// The same, with its application in it.
    Bundle,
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
    let at = memchr::memmem::find(bytes, &BUNDLE_MARKER)?;
    let header = at.checked_sub(8).and_then(|start| bytes.get(start..at))?;
    Some(if header.iter().all(|&b| b == 0) {
        Kind::Host
    } else {
        Kind::Bundle
    })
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
    let machine = ImageFile::parse(&data).ok()?.machine();
    Some(turbonop_clr::r2r::target_of(machine).0)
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
            Kind::Assembly => {}
            Kind::Bundle => {
                ctx.note(format!(
                    "{} is a .NET application in one file: the assemblies in it aren't read",
                    path.display()
                ));
                return state;
            }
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
        let config = state
            .directory
            .join(format!("{}.runtimeconfig.json", state.name));
        let is_exe = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
        let core = match made_for(&own) {
            _ if kind == Kind::Host || config.is_file() => {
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
            Some(made_for) => state.with_host(ctx, &arch, made_for, config.is_file()),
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
                let how = if host.self_contained {
                    Found::AppDir
                } else {
                    Found::SharedFramework
                };
                self.parts
                    .insert(part.to_lowercase(), (directory.join(&part), how));
            }
        }
        let resolver = if host.self_contained {
            Some((self.directory.clone(), Found::AppDir))
        } else {
            let directory = dotnet.as_deref().and_then(host::resolver_directory);
            directory.map(|d| (d, Found::RuntimeDir))
        };
        if system == "win"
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

    /// The directory that .NET's host, the process's program, is in, where
    /// it isn't the image's own.
    pub fn host_directory(&self, ctx: &Ctx<'_>) -> Option<PathBuf> {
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
            out.push(plain(state.native_part("hostfxr"), DepKind::Runtime));
            let frameworks = host.frameworks.iter();
            out.extend(frameworks.map(|f| plain(f.label(), DepKind::Framework)));
            if host.self_contained {
                let parts = state.runtime_parts().into_iter();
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
            let path = ctx.dotnet.directory.join(name);
            open(ctx, vec![(path, Found::AppDir)], None)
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
        directories.push((directory_of(path), Found::AssemblyDir));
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

/// Whether the native library `m` has the function `import`, which is that
/// at `at` of those `loader` declares to be in `library`.
pub(crate) fn look_up_function(
    ctx: &mut Ctx<'_>,
    (loader, library, at): (usize, &str, usize),
    m: usize,
    import: &Import,
) -> ImportStatus {
    let forwarder = DepKind::DelayForwarder;
    let Some(name) = &import.name else {
        return crate::pe::lookup(ctx, m, import, forwarder);
    };
    let function = functions(ctx, loader, library).get(at);
    let names = function.filter(|(n, _)| n == name);
    let names = names.map_or_else(|| vec![name.clone()], |(n, spelling)| spelling.names(n));
    for name in names {
        let asked = Import {
            name: Some(name),
            ..import.clone()
        };
        let status = crate::pe::lookup(ctx, m, &asked, forwarder);
        if status != ImportStatus::Missing {
            return status;
        }
    }
    // (32-bit x86: `_Name@8`, by the size of its arguments.)
    if crate::pe::has_decorated(ctx, m, name) {
        return ImportStatus::Found;
    }
    ImportStatus::Missing
}

/// The types that the assembly `loaded` has for others, in its tables'
/// order: each one's name, and where it is, if in another. None, for
/// another image.
pub(crate) fn exported_types(loaded: &Loaded) -> Vec<(String, Option<String>)> {
    let image = loaded.image();
    let types = image.as_ref().and_then(|i| assembly::types(i.pe()?));
    let types = types.unwrap_or_default().into_iter().filter(|t| t.public);
    types
        .map(|t| {
            let to = t.forwarded_to.map(|to| format!("{}.{}", to.name, t.name));
            (t.name, to)
        })
        .collect()
}

/// The functions that `loader` declares to be in `library`.
fn functions<'c>(ctx: &'c Ctx<'_>, loader: usize, library: &str) -> &'c [(String, Spelling)] {
    let assembly = ctx.dotnet.assemblies.get(&loader);
    let library = assembly.and_then(|a| a.libraries.iter().find(|l| l.name == library));
    library.map_or(&[], |l| &l.functions)
}

/// The names that the function `name`, that `loader` declares to be in
/// `library`, is looked up by, the first first.
pub(crate) fn function_names(
    ctx: &Ctx<'_>,
    loader: usize,
    library: &str,
    name: &str,
) -> Vec<String> {
    let functions = functions(ctx, loader, library).iter();
    let mut names: Vec<String> = Vec::new();
    for name in functions
        .filter(|(n, _)| *n == name)
        .flat_map(|(n, spelling)| spelling.names(n))
    {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// Whether the assembly `m` has the type `import`, or forwards it to one
/// that has.
pub(crate) fn look_up_type(ctx: &mut Ctx<'_>, m: usize, import: &Import) -> ImportStatus {
    let Some(name) = &import.name else {
        return ImportStatus::Unchecked;
    };
    let mut at = m;
    let mut first: Option<String> = None;
    let mut seen = HashSet::from([m]);
    for _ in 0..MAX_FORWARDS {
        let Some(types) = types(ctx, at) else {
            return match first {
                Some(to) => ImportStatus::Unfollowed(to),
                None => ImportStatus::Unchecked,
            };
        };
        let forward = match (types.get(name), first.take()) {
            (Some(None), None) => return ImportStatus::Found,
            (Some(None), Some(to)) => return ImportStatus::Forwarded(to),
            (None, None) => return ImportStatus::Missing,
            (None, Some(to)) => return ImportStatus::Broken(to),
            (Some(Some(next)), to) => {
                let next = next.clone();
                first = Some(to.unwrap_or_else(|| format!("{}.{name}", next.name)));
                next
            }
        };
        let to = || first.clone().unwrap_or_default();
        // The assembly it is forwarded to, which this one refers to.
        let Some(next) = forwarded_to(ctx, at, &forward) else {
            return ImportStatus::Unfollowed(to());
        };
        if ctx.loaded[next].is_none() {
            return if ctx.graph.modules[next].status.is_problem() {
                ImportStatus::Broken(to())
            } else {
                ImportStatus::Unfollowed(to())
            };
        }
        if !seen.insert(next) {
            return ImportStatus::Circular(to());
        }
        at = next;
    }
    ImportStatus::Unchecked
}

/// The types module `m` has, read once.
fn types<'c>(ctx: &'c mut Ctx<'_>, m: usize) -> Option<&'c HashMap<String, Option<Identity>>> {
    if !ctx.dotnet.types.contains_key(&m) {
        let image = ctx.loaded[m].as_ref().and_then(Loaded::image);
        let types = image.as_ref().and_then(|i| assembly::types(i.pe()?))?;
        ctx.graph.modules[m].exports += types.iter().filter(|t| t.public).count();
        // (Of two of a name, the first.)
        let types = types.into_iter().rev().map(|t| (t.name, t.forwarded_to));
        let types: HashMap<String, Option<Identity>> = types.collect();
        ctx.dotnet.types.insert(m, types);
    }
    ctx.dotnet.types.get(&m)
}

/// The module that `m` forwards types to by `to`: a reference of its, added
/// to the graph if that of `m` weren't read.
fn forwarded_to(ctx: &mut Ctx<'_>, m: usize, to: &Identity) -> Option<usize> {
    let label = to.label();
    let deps = ctx.graph.modules[m].deps.iter();
    let known = deps
        .filter(|d| d.kind == DepKind::Reference)
        .find(|d| d.name == label);
    if let Some(dep) = known {
        return Some(dep.module);
    }
    let own = ctx.dotnet.assemblies.entry(m).or_default();
    if !own.references.iter().any(|r| r.to == *to) {
        own.references.push(Reference {
            to: to.clone(),
            types: Vec::new(),
        });
    }
    let (module, _) = ctx.find(m, &label, DepKind::Reference);
    ctx.graph.modules[m].deps.push(crate::Dep {
        name: label,
        kind: DepKind::Reference,
        module,
        imports: Vec::new(),
    });
    Some(module)
}
