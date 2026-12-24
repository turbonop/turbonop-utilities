//! PE: imports and delay-loads, the DLL search, API sets, side-by-side
//! assemblies, and exports (forwarders followed).
//!
//! The search, as Windows 11's loader was seen to do it (with small programs
//! and DLLs of our own; Microsoft documents most of it), for a name a module
//! imports, or a forwarder of its exports names:
//!
//! 1. An API set (the schema has it): its host for that module, from the
//!    system directory. A set without a host: the module doesn't load. A
//!    name like a set's that the schema doesn't have is an ordinary one.
//! 2. A file of a side-by-side assembly that the module's manifest names,
//!    then the program's, then the system's own (for every program: Common
//!    Controls 5 and GDI+): from there, or not at all.
//! 3. A DLL of that name loaded already, wherever from.
//! 4. A known DLL: the system directory's.
//! 5. `<program>.local`, if there is such a directory, and the program has
//!    no manifest.
//! 6. The directories: the program's, the system's, `System`, Windows', the
//!    current one, `PATH`'s; or, for a module linked with
//!    `/DEPENDENTLOADFLAG`, those its flags name.
//!
//! The kernel's search, for a driver (a native image that isn't a program of
//! `ntdll.dll`'s) or a library of drivers: an API set's host; a module of that
//! name loaded already; `System32\drivers`; `System32`. Seen of the 229
//! drivers running on a Windows 11 system, whose every import is in one of
//! those two directories; and Microsoft's documentation has drivers'
//! libraries in the first.
//!
//! A name without an extension gets `.dll`; one that ends in a period loses
//! it. A DLL for another machine is passed over, and the search goes on; a
//! file that isn't an image ends it. A delay-loaded DLL is found the same
//! way, but not by 5, nor by the module's flags.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use turbonop_coff::Machine;
use turbonop_image::{AnyImage, ExportTarget, Format, ImageView};
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::apiset::{ApiSetSchema, is_api_set_name};
use turbonop_pe_image::extras::{COMIMAGE_FLAGS_32BITREQUIRED, COMIMAGE_FLAGS_ILONLY};
use turbonop_pe_image::imports::ImportName;
use turbonop_pe_image::load_config::field;
use turbonop_pe_image::subsystem;

use crate::assemblies::{self, Lookup, Store};
use crate::manifest::{self, Assembly, Manifest, Redirect};
use crate::order::{Searched, Step, Taken};
use crate::process::Place;
use crate::search::{Arch, Reject, directory_of, is_relative_name};
use crate::{Ctx, DepKind, Found, Import, ImportStatus, Loaded, Resolved, Status, Wanted};

/// Known DLLs: the system's copies are loaded whatever else is found, the
/// application's directory notwithstanding. They are those Windows 11's
/// `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs` names,
/// and those that come with them (what they import, comctl32, crypt32,
/// ucrtbase, and wintrust among them), which that list doesn't have, but its
/// object directory `\KnownDlls` does.
const KNOWN_DLLS: &[&str] = &[
    "advapi32.dll",
    "bcryptprimitives.dll",
    "clbcatq.dll",
    "combase.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "coml2.dll",
    "crypt32.dll",
    "difxapi.dll",
    "gdi32.dll",
    "gdi32full.dll",
    "gdiplus.dll",
    "imagehlp.dll",
    "imm32.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "msctf.dll",
    "msvcp_win.dll",
    "msvcrt.dll",
    "normaliz.dll",
    "nsi.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "psapi.dll",
    "rpcrt4.dll",
    "sechost.dll",
    "setupapi.dll",
    "shcore.dll",
    "shell32.dll",
    "shlwapi.dll",
    "ucrtbase.dll",
    "user32.dll",
    "win32u.dll",
    "wintrust.dll",
    "wldap32.dll",
    "wow64.dll",
    "wow64base.dll",
    "wow64con.dll",
    "wow64cpu.dll",
    "wow64win.dll",
    "ws2_32.dll",
    "xtajit.dll",
    "xtajit64.dll",
];

/// The most imports of one DLL read.
const MAX_IMPORTS: usize = 1 << 16;
/// The most forwarders followed in a chain.
const MAX_FORWARDS: usize = 256;
/// The most assemblies a manifest brings, with those they depend on.
const MAX_ASSEMBLIES: usize = 256;

/// `LOAD_LIBRARY_SEARCH_*`, as `/DEPENDENTLOADFLAG` gives them.
mod load_flags {
    pub const DLL_LOAD_DIR: u64 = 0x100;
    pub const APPLICATION_DIR: u64 = 0x200;
    pub const USER_DIRS: u64 = 0x400;
    pub const SYSTEM32: u64 = 0x800;
    pub const DEFAULT_DIRS: u64 = 0x1000;
    /// All that name directories (0x400: those a program adds itself, which
    /// aren't known).
    pub const ANY: u64 = 0x1F00;
}

/// What the PE search keeps.
#[derive(Default)]
pub(crate) struct State {
    /// The system directory.
    system: Option<PathBuf>,
    /// The program's directory (the image's own, of a DLL without one).
    directory: PathBuf,
    /// The system's machine, where it doesn't run the image's.
    pub(crate) other_system: Option<&'static str>,
    /// Whether that is the system directory.
    in_system: bool,
    /// Whether the program's manifest is a control panel item's.
    item: bool,
    /// Where the image's code runs.
    pub(crate) place: Place,
    apiset: Option<ApiSetSchema>,
    /// `WinSxS`, once listed.
    store: Option<Store>,
    /// `<program>.local`, where it redirects.
    local: Option<PathBuf>,
    /// The versions the program's configuration puts in place of others.
    redirects: Vec<Redirect>,
    /// What the program's manifest brings.
    program: Context,
    /// What the system's own does, for every program: Common Controls 5 and
    /// GDI+, in `WinSxS` (by the assembly it records for that).
    system_default: Context,
    /// What each module's own does.
    contexts: HashMap<usize, Context>,
    /// The first module loaded of each file name (lower case), without
    /// those of assemblies.
    names: HashMap<String, usize>,
    /// The module of each file loaded (see [`file_key`]): not opened again.
    files: HashMap<String, usize>,
    /// Each module's exports: by name (and its forwarder), by ordinal.
    exports: HashMap<usize, Exports>,
    /// Whether this host's own Windows directory is the system root (then
    /// `PATH` is searched too).
    host: bool,
}

/// What a manifest puts between the names an image imports and their files.
#[derive(Clone, Debug, Default)]
struct Context {
    /// The assemblies it depends on, and those they do, and what became of
    /// each.
    assemblies: Vec<(Assembly, Status)>,
    /// Their files, by name (lower case).
    files: HashMap<String, PathBuf>,
}

#[derive(Default)]
struct Exports {
    names: HashMap<String, Option<String>>,
    ordinals: HashMap<u16, Option<String>>,
}

/// The image `pe`'s imports' DLLs, then its delay-load imports', each with
/// what it imports.
fn imports(pe: &ImageFile<'_>) -> Vec<Wanted> {
    let imported = |name: ImportName<'_>| match name {
        ImportName::Name { name, .. } => Import {
            name: Some(lossy(name)),
            ordinal: None,
            version: None,
            weak: false,
            status: ImportStatus::Unchecked,
        },
        ImportName::Ordinal(o) => Import {
            name: None,
            ordinal: Some(o),
            version: None,
            weak: false,
            status: ImportStatus::Unchecked,
        },
    };
    let mut imports = Vec::new();
    for dll in pe.imports().take(MAX_IMPORTS) {
        imports.push(Wanted {
            name: lossy(dll.name),
            kind: DepKind::Import,
            imports: dll
                .thunks()
                .take(MAX_IMPORTS)
                .map(|t| imported(t.import))
                .collect(),
        });
    }
    for dll in pe.delay_imports().take(MAX_IMPORTS) {
        imports.push(Wanted {
            name: lossy(dll.name),
            kind: DepKind::DelayLoad,
            imports: dll
                .thunks()
                .take(MAX_IMPORTS)
                .map(|t| imported(t.import))
                .collect(),
        });
    }
    imports
}

/// `image`'s exports: by name (and its forwarder), by ordinal.
fn exports_of(image: &AnyImage<'_>) -> Exports {
    let mut e = Exports::default();
    for x in image.exports() {
        let fwd = match x.target {
            ExportTarget::Forwarder(f) => Some(lossy(f)),
            ExportTarget::Address(_) | ExportTarget::Reexport { .. } | ExportTarget::Index(_) => {
                None
            }
        };
        if let Some(n) = &x.name {
            e.names.insert(lossy(n), fwd.clone());
        }
        if let Some(o) = x.ordinal.and_then(|o| u16::try_from(o).ok()) {
            e.ordinals.insert(o, fwd);
        }
    }
    e
}

impl State {
    /// The state of a search for `root`'s; and what is its program's is
    /// read: its manifest, its configuration, and its `.local` directory.
    pub fn new(ctx: &mut Ctx<'_>, root: &Path) -> Self {
        let program = ctx.options.program.as_deref().unwrap_or(root);
        let mut s = State {
            directory: directory_of(program),
            ..State::default()
        };
        s.place = place_of(root);
        if s.place != Place::Process {
            s.read_kernel(ctx);
            return s;
        }
        if let Some(root) = &ctx.sysroot {
            s.host = crate::search::host_sysroot(Format::Pe).as_deref() == Some(root.as_path());
            // A 32-bit image's system directory on 64-bit Windows.
            let wow = match ctx
                .search
                .arch
                .as_ref()
                .and_then(crate::search::Arch::pe_32_bit)
            {
                Some(turbonop_coff::Machine::I386) => Some("SysWOW64"),
                Some(_) => Some("SysArm32"),
                None => None,
            };
            let system = wow
                .map(|d| root.join(d))
                .filter(|d| d.is_dir())
                .unwrap_or_else(|| root.join("System32"));
            s.in_system = std::fs::canonicalize(&system)
                .is_ok_and(|a| std::fs::canonicalize(&s.directory).is_ok_and(|b| a == b));
            s.system = Some(system);
        }
        s.read_schema(ctx);
        if let (Some(windows), Some(image)) = (
            &ctx.sysroot,
            ctx.search.arch.as_ref().and_then(Arch::pe_machine),
        ) && let Some((machine, build)) = system_machine_and_build(windows)
            && runs(machine, build, image) == Some(false)
        {
            s.other_system = Some(machine.short_name());
        }
        s.read_program(ctx, program);
        if ctx.sysroot.is_some() {
            let default = Manifest {
                dependencies: vec![Assembly {
                    kind: assemblies::KIND.into(),
                    arch: "*".into(),
                    name: "Microsoft.Windows.SystemCompatible".into(),
                    version: "6.0.0.0".into(),
                    token: "6595b64144ccf1df".into(),
                    ..Assembly::default()
                }],
                ..Manifest::default()
            };
            // (Not by the program's configuration.)
            let redirects = std::mem::take(&mut s.redirects);
            s.system_default = s.context(ctx, &default, Path::new(""));
            s.redirects = redirects;
        }
        s
    }

    /// The state of a search for what isn't a process's: there are no
    /// manifests, known DLLs, nor 32-bit programs' system directory.
    fn read_kernel(&mut self, ctx: &Ctx<'_>) {
        let Some(root) = &ctx.sysroot else { return };
        self.system = Some(root.join("System32"));
        if self.place == Place::Firmware {
            return;
        }
        self.read_schema(ctx);
        let image = ctx.search.arch.as_ref().and_then(Arch::pe_machine);
        // (No kernel loads another processor's.)
        self.other_system = system_machine(root)
            .filter(|&machine| image.is_some_and(|image| image != machine))
            .map(Machine::short_name);
    }

    /// The API set schema, and the extensions of it that count.
    fn read_schema(&mut self, ctx: &Ctx<'_>) {
        let schema = ctx.options.apiset.clone().or_else(|| {
            let root = ctx.sysroot.as_ref()?;
            Some(root.join("System32").join("apisetschema.dll"))
        });
        self.apiset = schema.and_then(|p| ApiSetSchema::parse(&schema_section(&p)?));
        if let (Some(schema), None, Some(root)) =
            (&mut self.apiset, &ctx.options.apiset, &ctx.sysroot)
        {
            // (The registry is this system's, and no other's.)
            let own = is_running(root);
            let counts = |guid: &str, file: &str| !own || is_registered(guid, file);
            for path in schema_extensions(&root.join("System32"), counts) {
                let sets = schema_section(&path).and_then(|d| ApiSetSchema::parse_extension(&d));
                schema.extend(sets.unwrap_or_default());
            }
        }
    }

    fn read_program(&mut self, ctx: &mut Ctx<'_>, path: &Path) {
        let map = turbonop_mmap::Mmap::open_named(path).ok();
        let Some(pe) = map.as_ref().and_then(|m| ImageFile::parse(m).ok()) else {
            if ctx.options.program.is_some() {
                ctx.note(format!(
                    "{} isn't a program that can be read",
                    path.display()
                ));
            }
            return;
        };
        // (A DLL alone: whose program isn't known. But a control panel item
        // has its manifest for the program that opens it.)
        if pe.is_dll() {
            const CONTROL_PANEL_MANIFEST: u16 = 123;
            let is_item = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("cpl"));
            if is_item && let Some(data) = manifest_resource(&pe, Some(CONTROL_PANEL_MANIFEST)) {
                self.program = self.context(ctx, &manifest::parse(data), &directory_of(path));
                self.item = true;
            }
            return;
        }
        let beside = |suffix: &str| {
            let mut name = path.file_name().unwrap_or_default().to_os_string();
            name.push(suffix);
            path.with_file_name(name)
        };
        if let Some(c) = assemblies::read(&beside(".config")) {
            self.redirects = c.redirects;
        }
        // (Its first resource, `CREATEPROCESS_MANIFEST_RESOURCE_ID`; else one
        // beside it.)
        let manifest = manifest_resource(&pe, Some(1))
            .map(manifest::parse)
            .or_else(|| assemblies::read(&beside(".manifest")));
        if let Some(m) = manifest {
            self.program = self.context(ctx, &m, &directory_of(path));
        } else {
            let local = beside(".local");
            self.local = (turbonop_mmap::is_local_path(&local) && local.is_dir()).then_some(local);
        }
    }

    /// What `manifest`, of an image in `directory`, brings.
    fn context(&mut self, ctx: &Ctx<'_>, manifest: &Manifest, directory: &Path) -> Context {
        let mut out = Context::default();
        let mut queue = std::collections::VecDeque::from(manifest.dependencies.clone());
        let mut seen = HashSet::new();
        let arch = match ctx.search.arch.as_ref().map(|a| a.name.as_str()) {
            Some("x86") => "x86",
            Some("arm64" | "arm64ec" | "arm64x") => "arm64",
            Some("arm" | "armnt" | "thumb") => "arm",
            _ => "amd64",
        };
        while let Some(wanted) = queue.pop_front() {
            if !seen.insert(wanted.label().to_lowercase()) || seen.len() > MAX_ASSEMBLIES {
                continue;
            }
            if self.store.is_none()
                && let Some(root) = &ctx.sysroot
            {
                self.store = Some(Store::read(root, is_running(root)));
            }
            let store = self.store.as_ref();
            let status = match assemblies::find(store, &wanted, arch, directory, &self.redirects) {
                Lookup::Found(found) => {
                    // (Two assemblies with a file of one name: Windows
                    // refuses them.)
                    let twice = found.files.keys().find(|f| out.files.contains_key(*f));
                    if let Some(file) = twice {
                        Status::Unreadable {
                            path: found.directory.clone(),
                            why: format!("another assembly has a file named {file} too"),
                        }
                    } else {
                        queue.extend(found.dependencies);
                        out.files.extend(found.files);
                        Status::Assembly {
                            dir: found.directory,
                        }
                    }
                }
                Lookup::Missing if store.is_none() => Status::Unsearched,
                Lookup::Missing => Status::Missing {
                    tried: assemblies::places(store, &wanted, directory),
                },
                Lookup::Unknown(why) => Status::Unknown { why },
            };
            out.assemblies.push((wanted, status));
        }
        out
    }
}

/// Where the code of the image at `path` runs: by its subsystem, and, of a
/// native one, by whether it is a program (`smss.exe`: of `ntdll.dll`'s) or
/// the kernel's.
fn place_of(path: &Path) -> Place {
    let map = turbonop_mmap::Mmap::open_named(path).ok();
    let Some(pe) = map.as_ref().and_then(|m| ImageFile::parse(m).ok()) else {
        return Place::Process;
    };
    match pe.optional_header().subsystem() {
        subsystem::NATIVE => {}
        subsystem::EFI_APPLICATION
        | subsystem::EFI_BOOT_SERVICE_DRIVER
        | subsystem::EFI_RUNTIME_DRIVER
        | subsystem::EFI_ROM
        | subsystem::WINDOWS_BOOT_APPLICATION => return Place::Firmware,
        _ => return Place::Process,
    }
    let is_driver = |name: &str| {
        let extension = Path::new(name).extension();
        extension.is_some_and(|e| e.eq_ignore_ascii_case("sys"))
    };
    let mut kernel = path.to_str().is_some_and(is_driver);
    for dll in pe.imports().take(MAX_IMPORTS) {
        let name = lossy(dll.name).to_lowercase();
        if name == "ntdll.dll" {
            return Place::Process;
        }
        kernel |= is_driver(&name) || matches!(name.as_str(), "ntoskrnl.exe" | "hal.dll");
    }
    if kernel {
        Place::Kernel
    } else {
        Place::Process
    }
}

/// Whether `windows` is the Windows directory of the system running.
fn is_running(windows: &Path) -> bool {
    std::env::var_os("SystemRoot").is_some_and(|own| {
        let real = |p: &Path| std::fs::canonicalize(p).ok();
        real(Path::new(&own)).is_some_and(|own| real(windows) == Some(own))
    })
}

/// The machine the system in `windows` runs on: its ntdll.dll's.
pub(crate) fn system_machine(windows: &Path) -> Option<Machine> {
    system_machine_and_build(windows).map(|(machine, _)| machine)
}

/// That, and its build (`26100` of 10.0.26100.1), by the same file.
fn system_machine_and_build(windows: &Path) -> Option<(Machine, Option<u16>)> {
    let map = turbonop_mmap::Mmap::open_named(windows.join("System32").join("ntdll.dll")).ok()?;
    let pe = ImageFile::parse(&map).ok()?;
    let version = pe.version_info().and_then(|v| v.fixed);
    Some((pe.machine(), version.map(|v| v.file_version[2])))
}

/// The architecture of the process of `root`, a .NET program for any
/// processor, on the system in `windows`: that system's, though its header
/// says x86. (`None` of any other image.)
pub(crate) fn process_arch(root: &Loaded, windows: &Path) -> Option<Arch> {
    let image = root.image()?;
    let pe = image.pe()?;
    let flags = pe.clr()?.flags;
    (pe.machine() == Machine::I386
        && !pe.is_dll()
        && flags & COMIMAGE_FLAGS_ILONLY != 0
        && flags & COMIMAGE_FLAGS_32BITREQUIRED == 0)
        .then(|| system_machine(windows).map(Arch::pe))?
}

/// Whether a system of `machine` and `build` runs programs of `image`'s:
/// `None` where that depends on a build that isn't known.
fn runs(machine: Machine, build: Option<u16>, image: Machine) -> Option<bool> {
    /// Windows 11, whose ARM64 systems are the first to run x64 programs.
    const X64: u16 = 22000;
    /// Windows 11 24H2, whose ARM64 systems no longer run 32-bit Arm's.
    const NO_ARM: u16 = 26100;
    let x86 = matches!(image, Machine::I386);
    let x64 = matches!(image, Machine::AMD64 | Machine::ARM64EC);
    match machine {
        Machine::AMD64 => Some(x86 || image == Machine::AMD64),
        Machine::I386 => Some(x86),
        Machine::ARM64 if x64 => build.map(|b| b >= X64),
        Machine::ARM64 if image == Machine::ARMNT => build.map(|b| b < NO_ARM),
        Machine::ARM64 => Some(x86 || image == Machine::ARM64 || image == Machine::ARM64X),
        _ => None,
    }
}

/// The most extensions of the API set schema read.
const MAX_EXTENSIONS: usize = 256;

/// Whether this system's registry has `file`, the extension of the API set
/// schema that is `guid`'s.
fn is_registered(guid: &str, file: &str) -> bool {
    const EXTENSIONS: &str =
        r"SYSTEM\CurrentControlSet\Control\Session Manager\ApiSetSchemaExtensions";
    turbonop_windows_settings::local_machine_string(&format!(r"{EXTENSIONS}\{guid}"), "FileName")
        .is_some_and(|f| f.eq_ignore_ascii_case(file))
}

/// The files in `system` that extend the API set schema, for the optional
/// parts of Windows installed: `<GUID>_<name>.dll`, of those that `counts`
/// says do, by GUID and name. (Only those that are registered do: the names
/// in another are ordinary ones. A copy of a system's files doesn't say, so
/// all of its are taken to.)
fn schema_extensions(system: &Path, counts: impl Fn(&str, &str) -> bool) -> Vec<PathBuf> {
    let is_one = |name: &str| {
        let Some((guid, rest)) = name.split_at_checked(36) else {
            return false;
        };
        let hyphens = [8, 13, 18, 23];
        rest.starts_with('_')
            && rest.to_ascii_lowercase().ends_with(".dll")
            && guid.bytes().enumerate().all(|(i, b)| {
                if hyphens.contains(&i) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
    };
    let Ok(entries) = std::fs::read_dir(system) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| {
            let name = e.file_name();
            name.to_str()
                .is_some_and(|n| is_one(n) && counts(&n[..36], n))
        })
        .take(MAX_EXTENSIONS)
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

/// The contents of the `.apiset` section of the DLL at `path`: an API set
/// schema, or an extension of it.
fn schema_section(path: &Path) -> Option<Vec<u8>> {
    let map = turbonop_mmap::Mmap::open_named(path).ok()?;
    let pe = ImageFile::parse(&map).ok()?;
    let section = pe.sections().iter().find(|s| s.raw_name() == b".apiset")?;
    let start = usize::try_from(section.pointer_to_raw_data.get()).ok()?;
    let len = usize::try_from(section.size_of_raw_data.get()).ok()?;
    let data = map.get(start..start.checked_add(len)?.min(map.len()))?;
    Some(data.to_vec())
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Notes that module `m` is loaded, from `path`; `named`: whether another
/// module that imports its file's name gets it.
pub(crate) fn loaded(ctx: &mut Ctx<'_>, m: usize, path: &Path, named: bool) {
    ctx.pe.files.entry(file_key(path)).or_insert(m);
    if let Some(name) = path.file_name().filter(|_| named) {
        let name = name.to_string_lossy().to_lowercase();
        ctx.pe.names.entry(name).or_insert(m);
    }
}

/// `path`, however it is written (any case, either separator).
fn file_key(path: &Path) -> String {
    let path = crate::search::normalize(path);
    path.to_string_lossy().replace('/', "\\").to_lowercase()
}

/// The DLLs (and assemblies) module `m` loads.
pub(crate) fn wanted(ctx: &mut Ctx<'_>, m: usize) -> Vec<Wanted> {
    let Some(image) = ctx.loaded[m].as_ref().and_then(Loaded::image) else {
        return Vec::new();
    };
    let Some(pe) = image.pe() else {
        return Vec::new();
    };
    let mut imports = imports(pe);
    // (A DLL's own manifest is its second; a program's was read.)
    let is_dll = pe.is_dll();
    let manifest = manifest_resource(pe, Some(2))
        .filter(|_| is_dll)
        .map(manifest::parse);
    let own = match (manifest, ctx.graph.modules[m].status.path()) {
        (Some(manifest), Some(path)) => {
            let directory = directory_of(path);
            let mut state = std::mem::take(&mut ctx.pe);
            let own = state.context(ctx, &manifest, &directory);
            ctx.pe = state;
            own
        }
        _ if m == 0 && (!is_dll || ctx.pe.item) => ctx.pe.program.clone(),
        _ => Context::default(),
    };
    let mut out: Vec<Wanted> = own
        .assemblies
        .iter()
        .map(|(assembly, _)| Wanted {
            name: assembly.label(),
            kind: if assembly.optional {
                DepKind::OptionalAssembly
            } else {
                DepKind::Assembly
            },
            imports: Vec::new(),
        })
        .collect();
    // (A .NET program's runtime: Windows loads it, imported or not.)
    let managed = m == 0 && !is_dll && pe.clr().is_some();
    if managed {
        let runtime = "mscoree.dll";
        if !imports.iter().any(|w| w.name.eq_ignore_ascii_case(runtime)) {
            imports.push(Wanted {
                name: runtime.into(),
                kind: DepKind::Import,
                imports: Vec::new(),
            });
        }
    }
    out.extend(imports);
    if managed {
        ctx.note(
            "this is a .NET program: its runtime loads the assemblies it refers to, which weren't \
             looked at"
                .into(),
        );
    }
    ctx.pe.contexts.insert(m, own);
    out
}

/// The manifest `pe` has embedded as the resource `name`, or its first.
pub(crate) fn manifest_resource<'d>(pe: &ImageFile<'d>, name: Option<u16>) -> Option<&'d [u8]> {
    resource(
        pe,
        turbonop_pe_image::resources::resource_type::MANIFEST,
        name,
    )
}

/// `pe`'s resource of the type `kind` and the ID `name`, or its first, in
/// its first language.
pub(crate) fn resource<'d>(pe: &ImageFile<'d>, kind: u16, name: Option<u16>) -> Option<&'d [u8]> {
    use turbonop_pe_image::resources::{ResourceName, ResourceTarget};
    let root = pe.resource_root()?;
    let types = root
        .iter()
        .find(|e| e.name == Some(ResourceName::Id(kind)))?;
    let ResourceTarget::Directory(types) = types.target else {
        return None;
    };
    let types = pe.resource_directory(root.base(), types)?;
    let named = types
        .iter()
        .find(|e| name.is_none_or(|name| e.name == Some(ResourceName::Id(name))))?;
    let ResourceTarget::Directory(languages) = named.target else {
        return None;
    };
    let languages = pe.resource_directory(root.base(), languages)?;
    let ResourceTarget::Data(entry) = languages.iter().next()?.target else {
        return None;
    };
    let entry = pe.resource_data_entry(entry)?;
    pe.bytes_at_rva(turbonop_core::Rva(entry.data.get()), entry.size.get())
        .ok()
}

/// The flags module `m` was linked with for the DLLs it names
/// (`/DEPENDENTLOADFLAG`), where they name directories.
fn dependent_load_flags(ctx: &Ctx<'_>, m: usize) -> Option<u64> {
    let image = ctx.loaded.get(m)?.as_ref()?.image()?;
    let flags = image
        .pe()?
        .load_config()?
        .get(field::DEPENDENT_LOAD_FLAGS)?;
    (flags & load_flags::ANY != 0).then_some(flags)
}

/// Where `name` is, as `loader` loads it.
pub(crate) fn resolve(ctx: &mut Ctx<'_>, loader: usize, name: &str, kind: DepKind) -> Resolved {
    if matches!(kind, DepKind::Assembly | DepKind::OptionalAssembly) {
        // (Looked for when its manifest was read.)
        let status = ctx.pe.contexts.get(&loader).and_then(|c| {
            c.assemblies
                .iter()
                .find(|(a, _)| a.label() == name)
                .map(|(_, status)| status.clone())
        });
        return Resolved::Other(status.unwrap_or(Status::Missing { tried: Vec::new() }));
    }
    if !is_relative_name(name) {
        return match kind {
            DepKind::RunTime => by_path(ctx, name),
            _ => Resolved::Other(Status::Missing { tried: Vec::new() }),
        };
    }
    // An API set: its host, as this loader imports it.
    if is_api_set_name(name) {
        let importer = ctx.graph.modules[loader].name.clone();
        let Some(schema) = &ctx.pe.apiset else {
            return Resolved::Other(Status::ApiSet {
                host: None,
                known: false,
            });
        };
        match schema.resolve(name, &importer) {
            Some(Some(host)) => {
                let host = host.to_string();
                return match api_set_host(ctx, &host) {
                    Resolved::Other(Status::Missing { tried }) => {
                        Resolved::Other(Status::ApiSetHostMissing { host, tried })
                    }
                    other => other,
                };
            }
            Some(None) => {
                return Resolved::Other(Status::ApiSet {
                    host: None,
                    known: true,
                });
            }
            // (Not a set this system has: a name as others are.)
            None => {}
        }
    }
    let file = file_named(ctx, name);
    let lower = file.replace('/', "\\").to_lowercase();
    // An assembly's file: that one, or none.
    let contexts = [
        ctx.pe.contexts.get(&loader),
        Some(&ctx.pe.program),
        Some(&ctx.pe.system_default),
    ];
    let redirected = contexts
        .into_iter()
        .flatten()
        .find_map(|c| c.files.get(&lower).cloned());
    // (Its name is the manifest's, in any case.)
    let redirected =
        redirected.map(
            |path| match (path.parent(), path.file_name().and_then(|n| n.to_str())) {
                (Some(directory), Some(file)) => ctx.search.in_dir(directory, file),
                _ => path,
            },
        );
    let own = directories(ctx, loader, kind);
    let mut attempt = Attempt::default();
    // (They are all it would look in: not without a system root.)
    let mut searched = true;
    for taken in ctx.steps(&own_steps(ctx.pe.place, &own)) {
        let step = match taken {
            Taken::Own(step) => step,
            Taken::Directory(directory) => {
                let path = ctx.search.in_dir(&directory, &file);
                if let Some(found) = attempt.open(ctx, path, Found::OrderDir) {
                    return found;
                }
                continue;
            }
        };
        match step {
            Step::Assemblies => {
                if let Some(path) = &redirected {
                    let found = attempt.open(ctx, path.clone(), Found::Assembly);
                    return found.unwrap_or_else(|| attempt.end(true));
                }
            }
            // One of that name loaded already.
            Step::Loaded => {
                if let Some(&m) = ctx.pe.names.get(&lower)
                    && (m < loader || ctx.started.contains(&m))
                {
                    return Resolved::Module(m);
                }
            }
            Step::KnownDlls => {
                if !KNOWN_DLLS.contains(&lower.as_str()) {
                    continue;
                }
                let Some(system) = ctx.pe.system.clone() else {
                    return attempt.end(false);
                };
                let path = ctx.search.in_dir(&system, &file);
                let found = attempt.open(ctx, path, Found::KnownDll);
                return found.unwrap_or_else(|| attempt.end(true));
            }
            step => {
                searched &= step != Step::System || ctx.pe.system.is_some();
                for (_, directory, how) in own.iter().filter(|d| d.0 == step) {
                    let Some(directory) = directory else { continue };
                    let path = ctx.search.in_dir(directory, &file);
                    if let Some(found) = attempt.open(ctx, path, *how) {
                        return found;
                    }
                }
            }
        }
    }
    // (Neither documented nor seen: every driver of a Windows 11 system finds
    // its libraries in those two directories.)
    if ctx.pe.place == Place::Kernel
        && let Some(path) = ctx.graph.modules[loader].status.path()
        && ctx.search.in_dir(&directory_of(path), &file).is_file()
    {
        return Resolved::Other(Status::Unknown {
            why: "it is beside the driver, and whether Windows looks there isn't known".into(),
        });
    }
    attempt.end(searched)
}

/// The file at the path `name`, as LoadLibrary takes one: on this system, or
/// in the Windows directory of the one given.
fn by_path(ctx: &mut Ctx<'_>, name: &str) -> Resolved {
    let unknown = |why: &str| Resolved::Other(Status::Unknown { why: why.into() });
    let bytes = name.as_bytes();
    let rest = match bytes {
        [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic() => &name[3..],
        [b'\\' | b'/', b'\\' | b'/' | b'?', ..] => {
            return unknown("it is named by a path on another computer, or of a device");
        }
        _ => {
            return unknown(
                "it is named by a path from the current directory, which is the process's",
            );
        }
    };
    if !rest
        .split(['/', '\\'])
        .all(|p| p == ".." || is_relative_name(p))
    {
        return unknown("it is named by a path that isn't a file's");
    }
    let file = file_name(name);
    let windows = under(Path::new(&rest.replace('\\', "/")), Path::new("Windows"));
    let path = match (&ctx.sysroot, windows) {
        (Some(root), Some(inside)) if inside.file_name().is_some() => {
            // (A 32-bit program's System32 is its own system directory.)
            let system = under(&inside, Path::new("System32"));
            let (root, inside) = match (&ctx.pe.system, system) {
                (Some(system), Some(rest)) if rest.file_name().is_some() => (system.clone(), rest),
                _ => (root.clone(), inside),
            };
            let inside = inside.to_string_lossy().into_owned();
            ctx.search.in_dir(&root, &file_name(&inside))
        }
        _ if ctx.pe.host => PathBuf::from(&file),
        _ => return unknown("it is named by a path on the system's own disks, which aren't here"),
    };
    let mut attempt = Attempt::default();
    let found = attempt.open(ctx, path, Found::Path);
    found.unwrap_or_else(|| attempt.end(true))
}

/// The steps of a search in `directories`: what comes before any, then
/// theirs, each once, for code that runs in `place`.
fn own_steps(place: Place, directories: &[Directory]) -> Vec<Step> {
    let mut out = match place {
        Place::Process => vec![Step::Assemblies, Step::Loaded, Step::KnownDlls],
        Place::Kernel | Place::Firmware => vec![Step::Loaded],
    };
    for (step, ..) in directories {
        if !out.contains(step) {
            out.push(*step);
        }
    }
    out
}

/// Where the program's imports are looked for.
pub(crate) fn searched(ctx: &Ctx<'_>) -> Vec<Searched> {
    let own = directories(ctx, 0, DepKind::Import);
    let steps = ctx.steps(&own_steps(ctx.pe.place, &own)).into_iter();
    steps
        .map(|taken| match taken {
            Taken::Directory(directory) => Searched {
                step: None,
                directories: vec![directory],
            },
            Taken::Own(step) => Searched {
                step: Some(step),
                directories: match step {
                    Step::KnownDlls => ctx.pe.system.iter().cloned().collect(),
                    Step::Assemblies => {
                        let assemblies = ctx.pe.program.assemblies.iter();
                        assemblies
                            .filter_map(|(_, status)| match status {
                                Status::Assembly { dir } => Some(dir.clone()),
                                _ => None,
                            })
                            .collect()
                    }
                    step => own
                        .iter()
                        .filter(|d| d.0 == step)
                        .filter_map(|d| d.1.clone())
                        .collect(),
                },
            },
        })
        .collect()
}

/// The file a module's `name` is: to the kernel, without an extension (as
/// forwarders have it), one of that name loaded already, or its own.
fn file_named(ctx: &Ctx<'_>, name: &str) -> String {
    if ctx.pe.place != Place::Kernel || name.contains('.') || is_api_set_name(name) {
        return file_name(name);
    }
    let lower = name.to_lowercase();
    let loaded = ["exe", "dll", "sys"].map(|e| format!("{lower}.{e}"));
    let loaded = loaded.into_iter().find(|n| ctx.pe.names.contains_key(n));
    loaded.unwrap_or_else(|| match lower.as_str() {
        "ntoskrnl" => "ntoskrnl.exe".into(),
        "hal" => "hal.dll".into(),
        _ => format!("{name}.sys"),
    })
}

/// The file a DLL's `name` is: with `.dll`, if it has no extension; without
/// a last period.
fn file_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or(name);
    match name.strip_suffix('.') {
        Some(stem) => stem.to_string(),
        None if last.contains('.') => name.to_string(),
        None => format!("{name}.dll"),
    }
}

/// An API set's `host`: the system directory's (or the drivers', for one).
fn api_set_host(ctx: &mut Ctx<'_>, host: &str) -> Resolved {
    let system = ctx.pe.system.clone().filter(|_| is_relative_name(host));
    let how = if KNOWN_DLLS.contains(&host.to_lowercase().as_str()) {
        Found::KnownDll
    } else {
        Found::SystemDir
    };
    let Some(system) = system else {
        return Resolved::Other(Status::Unsearched);
    };
    let mut attempt = Attempt::default();
    if ctx.pe.place == Place::Kernel {
        let path = ctx.search.in_dir(&system.join("drivers"), host);
        if let Some(found) = attempt.open(ctx, path, Found::DriversDir) {
            return found;
        }
    }
    let path = ctx.search.in_dir(&system, host);
    let found = attempt.open(ctx, path, how);
    found.unwrap_or_else(|| attempt.end(true))
}

/// A directory searched, by which step, and how a file there was found.
/// (None: where it is isn't known, for want of a system root.)
type Directory = (Step, Option<PathBuf>, Found);

/// The directories searched for what `loader` names, by `kind`.
fn directories(ctx: &Ctx<'_>, loader: usize, kind: DepKind) -> Vec<Directory> {
    let mut dirs = Vec::new();
    let system = ctx.pe.system.clone();
    if ctx.pe.place != Place::Process {
        if ctx.pe.place == Place::Kernel {
            let drivers = system.as_ref().map(|s| s.join("drivers"));
            dirs.push((Step::Drivers, drivers, Found::DriversDir));
            dirs.push((Step::System, system, Found::SystemDir));
        }
        let given = ctx.options.dirs.iter();
        dirs.extend(given.map(|d| (Step::Given, Some(d.clone()), Found::SearchDir)));
        return dirs;
    }
    if matches!(kind, DepKind::Import | DepKind::RunTime)
        && let Some(local) = &ctx.pe.local
    {
        dirs.push((Step::Local, Some(local.clone()), Found::Local));
    }
    let application = (
        Step::Program,
        Some(ctx.pe.directory.clone()),
        if ctx.pe.in_system {
            Found::SystemDir
        } else {
            Found::AppDir
        },
    );
    let flags = match kind {
        // (Those LoadLibraryEx is given: a module's own are for what it
        // links.)
        DepKind::RunTime => ctx
            .flags
            .map(|f| u64::from(f) & load_flags::ANY)
            .filter(|&f| f != 0),
        DepKind::DelayLoad => None,
        _ => dependent_load_flags(ctx, loader),
    };
    if let Some(flags) = flags {
        // (LoadLibraryEx's is the directory of the path it is given.)
        if flags & load_flags::DLL_LOAD_DIR != 0
            && kind != DepKind::RunTime
            && let Some(path) = ctx.graph.modules[loader].status.path()
        {
            dirs.push((Step::LoadingDll, Some(directory_of(path)), Found::LoaderDir));
        }
        if flags & (load_flags::APPLICATION_DIR | load_flags::DEFAULT_DIRS) != 0 {
            dirs.push(application);
        }
        // (Those AddDllDirectory names are the program's to know: the ones
        // given stand for them.)
        if kind == DepKind::RunTime
            && flags & (load_flags::USER_DIRS | load_flags::DEFAULT_DIRS) != 0
        {
            let given = ctx.options.dirs.iter();
            dirs.extend(given.map(|d| (Step::Given, Some(d.clone()), Found::SearchDir)));
        }
        if flags & (load_flags::SYSTEM32 | load_flags::DEFAULT_DIRS) != 0 {
            dirs.push((Step::System, system, Found::SystemDir));
        }
        return dirs;
    }
    dirs.push(application);
    dirs.push((Step::System, system.clone(), Found::SystemDir));
    if let Some(root) = &ctx.sysroot {
        dirs.push((Step::System16, Some(root.join("System")), Found::WindowsDir));
        dirs.push((Step::Windows, Some(root.clone()), Found::WindowsDir));
    }
    for d in &ctx.options.dirs {
        dirs.push((Step::Given, Some(d.clone()), Found::SearchDir));
    }
    if ctx.pe.host
        && let Some(path) = std::env::var_os("PATH")
    {
        // (A 32-bit program's System32 is its own system directory.)
        let native = ctx.sysroot.as_ref().map(|r| r.join("System32"));
        for d in std::env::split_paths(&path).filter(|d| !d.as_os_str().is_empty()) {
            let inside = native.as_ref().and_then(|n| under(&d, n));
            let d = match (&system, inside) {
                (Some(system), Some(inside)) => system.join(inside),
                _ => d,
            };
            dirs.push((Step::Path, Some(d), Found::PathDir));
        }
    }
    dirs
}

/// The rest of `path` in the directory `parent`, case aside.
fn under(path: &Path, parent: &Path) -> Option<PathBuf> {
    let mut parts = path.components();
    for p in parent.components() {
        if !parts
            .next()?
            .as_os_str()
            .eq_ignore_ascii_case(p.as_os_str())
        {
            return None;
        }
    }
    Some(parts.as_path().to_path_buf())
}

/// A search under way: the paths tried (and, as Windows compares them,
/// their keys), and the first file that was there but not one to load.
#[derive(Default)]
struct Attempt {
    tried: Vec<PathBuf>,
    keys: HashSet<String>,
    other: Option<Status>,
}

impl Attempt {
    /// What ends the search at `path`: a module the process can load, or a
    /// file that is none. `None`: it goes on.
    fn open(&mut self, ctx: &Ctx<'_>, path: PathBuf, how: Found) -> Option<Resolved> {
        let key = file_key(&path);
        if let Some(&m) = ctx.pe.files.get(&key) {
            return Some(Resolved::Module(m));
        }
        // (Windows paths: any case, either separator.)
        if !self.keys.insert(key) {
            return None;
        }
        match ctx.search.open(&path) {
            Ok(loaded) => return Some(Resolved::File { path, how, loaded }),
            Err(Reject::Absent) => {}
            Err(Reject::WrongArch(arch)) => {
                self.other.get_or_insert(Status::WrongArch {
                    path: path.clone(),
                    arch,
                });
            }
            Err(Reject::Unreadable(why) | Reject::NotAnImage(why)) => {
                return Some(Resolved::Other(Status::Unreadable { path, why }));
            }
        }
        self.tried.push(path);
        None
    }

    /// What the search came to, that found none. (`searched`: it looked
    /// everywhere the process would.)
    fn end(self, searched: bool) -> Resolved {
        Resolved::Other(match self.other {
            _ if !searched => Status::Unsearched,
            Some(other) => other,
            None => Status::Missing { tried: self.tried },
        })
    }
}

/// Module `m`'s exports (read once).
fn exports<'c>(ctx: &'c mut Ctx<'_>, m: usize) -> Option<&'c Exports> {
    if !ctx.pe.exports.contains_key(&m) {
        let e = ctx.loaded[m]
            .as_ref()
            .and_then(Loaded::image)
            .map(|i| exports_of(&i))
            .unwrap_or_default();
        ctx.graph.modules[m].exports = e.ordinals.len().max(e.names.len());
        ctx.pe.exports.insert(m, e);
    }
    ctx.pe.exports.get(&m)
}

/// Checks every import against its DLL's exports, following forwarders
/// (adding the DLLs they name, and what those load): first what the process
/// starts with, then what only a delay-loaded import comes to.
pub(crate) fn check(ctx: &mut Ctx<'_>) {
    let mut early = HashSet::new();
    let mut late = HashSet::new();
    loop {
        // (Each may have added others.)
        let next: Vec<usize> = crate::process::startup(&ctx.graph)
            .into_iter()
            .filter(|&m| early.insert(m))
            .collect();
        if next.is_empty() {
            break;
        }
        for m in next {
            check_module(ctx, m, |kind| !kind.later(), DepKind::Forwarder);
        }
    }
    loop {
        let next: Vec<usize> = (0..ctx.graph.modules.len())
            .filter(|&m| late.insert(m))
            .collect();
        if next.is_empty() {
            break;
        }
        for m in next {
            let checked = early.contains(&m);
            let these = |kind: DepKind| !checked || kind.later();
            check_module(ctx, m, these, DepKind::DelayForwarder);
        }
    }
}

/// Checks what module `first`, and those after it, import: loaded by name as
/// the program runs, or by what is.
pub(crate) fn check_loaded_later(ctx: &mut Ctx<'_>, first: usize) {
    let mut m = first;
    while m < ctx.graph.modules.len() {
        check_module(ctx, m, |_| true, DepKind::DelayForwarder);
        m += 1;
    }
}

/// How many symbols module `m` exports.
pub(crate) fn exports_count(ctx: &mut Ctx<'_>, m: usize) -> usize {
    exports(ctx, m);
    ctx.graph.modules[m].exports
}

/// Checks what module `m` imports by the kinds `these`; the forwarders that
/// follows are of the kind `forwarder`.
fn check_module(ctx: &mut Ctx<'_>, m: usize, these: impl Fn(DepKind) -> bool, forwarder: DepKind) {
    if ctx.loaded[m].is_some()
        && m != 0
        && !ctx.graph.modules[m].followed
        && (ctx.options.system || !ctx.graph.modules[m].system)
    {
        // (A module a forwarder added: what it loads.)
        expand(ctx, m);
    }
    for d in 0..ctx.graph.modules[m].deps.len() {
        let dep = &mut ctx.graph.modules[m].deps[d];
        let target = dep.module;
        // (A forwarder's were when it was followed.)
        // (And what is looked up as it runs, apart: `run_time`.)
        if matches!(
            dep.kind,
            DepKind::Forwarder | DepKind::DelayForwarder | DepKind::RunTime
        ) || !these(dep.kind)
            || ctx.loaded[target].is_none()
        {
            continue;
        }
        let mut imports = std::mem::take(&mut dep.imports);
        for i in &mut imports {
            i.status = lookup(ctx, target, i, forwarder);
        }
        ctx.graph.modules[m].deps[d].imports = imports;
    }
}

/// Reads what module `m` loads (one a forwarder added after the search).
fn expand(ctx: &mut Ctx<'_>, m: usize) {
    ctx.graph.modules[m].followed = true;
    for w in wanted(ctx, m) {
        let (target, _) = ctx.find(m, &w.name, w.kind);
        ctx.graph.modules[m].deps.push(crate::Dep {
            name: w.name,
            kind: w.kind,
            module: target,
            imports: w.imports,
        });
    }
}

/// Whether module `m` exports `import`, following forwarders (adding the
/// DLLs they name to the graph, by `kind`).
pub(crate) fn lookup(ctx: &mut Ctx<'_>, m: usize, import: &Import, kind: DepKind) -> ImportStatus {
    // The forwarders followed: each one's module, its dependency on the
    // next one's, what it asks of that, and its text.
    let mut chain: Vec<(usize, usize, Import, String)> = Vec::new();
    let mut seen = HashSet::new();
    let (mut at, mut wanted) = (m, import.clone());
    let end = loop {
        let Some(e) = exports(ctx, at) else {
            break ImportStatus::Unchecked;
        };
        let found = match (&wanted.name, wanted.ordinal) {
            (Some(n), _) => e.names.get(n),
            (None, Some(o)) => e.ordinals.get(&o),
            (None, None) => None,
        };
        let forward = match found {
            None => break ImportStatus::Missing,
            Some(None) => break ImportStatus::Found,
            Some(Some(forward)) => forward.clone(),
        };
        // (Round again: the loader refuses it.)
        if !seen.insert((at, forward.clone())) {
            break ImportStatus::Circular(forward);
        }
        if chain.len() >= MAX_FORWARDS {
            break ImportStatus::Unchecked;
        }
        // `DLL.Name` or `DLL.#ordinal`: the DLL, a dependency of this one.
        let Some((dll, what)) = forward.rsplit_once('.') else {
            break ImportStatus::Missing;
        };
        let (name, ordinal) = match what.strip_prefix('#') {
            Some(o) => (None, o.parse().ok()),
            None => (Some(what.to_string()), None),
        };
        let next = Import {
            name,
            ordinal,
            ..import.clone()
        };
        let dll = file_named(ctx, dll);
        let known = ctx.graph.modules[at].deps.iter().position(|d| {
            matches!(d.kind, DepKind::Forwarder | DepKind::DelayForwarder)
                && d.name.eq_ignore_ascii_case(&dll)
        });
        let d = known.unwrap_or_else(|| {
            let (module, _) = ctx.find(at, &dll, kind);
            let deps = &mut ctx.graph.modules[at].deps;
            deps.push(crate::Dep {
                name: dll,
                kind,
                module,
                imports: Vec::new(),
            });
            deps.len() - 1
        });
        chain.push((at, d, next.clone(), forward));
        at = ctx.graph.modules[at].deps[d].module;
        wanted = next;
        if ctx.loaded[at].is_none() {
            break if ctx.graph.modules[at].status.is_problem() {
                ImportStatus::Missing
            } else {
                ImportStatus::Unchecked
            };
        }
    };
    // Back along it: what each forwarder's came to. (Its own edge lists
    // what goes through it.)
    let mut status = end;
    for (module, d, next, forward) in chain.into_iter().rev() {
        let edge = &mut ctx.graph.modules[module].deps[d].imports;
        if edge.len() < MAX_IMPORTS
            && !edge
                .iter()
                .any(|x| x.name == next.name && x.ordinal == next.ordinal)
        {
            edge.push(Import {
                status: status.clone(),
                ..next
            });
        }
        status = match status {
            ImportStatus::Missing | ImportStatus::Broken(_) => ImportStatus::Broken(forward),
            ImportStatus::Circular(_) => ImportStatus::Circular(forward),
            // (Its DLL wasn't looked for.)
            ImportStatus::Unchecked | ImportStatus::Unfollowed(_) => {
                ImportStatus::Unfollowed(forward)
            }
            ImportStatus::Found | ImportStatus::Forwarded(_) => ImportStatus::Forwarded(forward),
        };
    }
    status
}

#[cfg(test)]
mod tests {
    use super::{Machine, runs, schema_extensions};

    /// Which programs a system runs, by its processor and build.
    #[test]
    fn programs_run() {
        let arm64 = |build, image| runs(Machine::ARM64, build, image);
        for image in [Machine::ARM64, Machine::ARM64X, Machine::I386] {
            assert_eq!(arm64(None, image), Some(true));
        }
        for image in [Machine::AMD64, Machine::ARM64EC] {
            assert_eq!(arm64(Some(19045), image), Some(false));
            assert_eq!(arm64(Some(26100), image), Some(true));
            assert_eq!(arm64(None, image), None);
        }
        assert_eq!(arm64(Some(22631), Machine::ARMNT), Some(true));
        assert_eq!(arm64(Some(26100), Machine::ARMNT), Some(false));
        let x64 = |image| runs(Machine::AMD64, Some(26100), image);
        assert_eq!(x64(Machine::I386), Some(true));
        for image in [
            Machine::ARM64,
            Machine::ARM64EC,
            Machine::ARM64X,
            Machine::ARMNT,
        ] {
            assert_eq!(x64(image), Some(false));
        }
    }

    /// Of the DLLs named as extensions of the API set schema, those that
    /// are registered.
    #[test]
    fn extensions_that_count() {
        let directory =
            std::env::temp_dir().join(format!("turbonop-deps-extensions-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let guid = "01234567-89ab-cdef-0123-456789abcdef";
        let (one, other) = (format!("{guid}_One.dll"), format!("{guid}_Other.dll"));
        for name in [&one, &other, "ntdll.dll", "01234567_Short.dll"] {
            std::fs::write(directory.join(name), b"").unwrap();
        }
        let all = schema_extensions(&directory, |_, _| true);
        let registered = schema_extensions(&directory, |g, file| g == guid && file == one);
        std::fs::remove_dir_all(&directory).unwrap();
        assert_eq!(all, [directory.join(&one), directory.join(&other)]);
        assert_eq!(registered, [directory.join(&one)]);
    }
}
