//! What a file of bytecode loads: the native libraries it names as it runs
//! (`System.loadLibrary`, `System.load`), which are in the package it is of,
//! and what each of those needs.
//!
//! Android's loader looks for a library in the package's directory for the
//! device's kind of processor (`lib/arm64-v8a`), then among the system's; so
//! what isn't in the package is the system's, if it is one that applications
//! may use, or may be another package's of the application. Java's
//! looks in `java.library.path`, which is as the program is run: here, in
//! the directories given.

use std::path::{Path, PathBuf};

use turbonop_android::{Manifest, Table};
use turbonop_image::{AnyImage, BytecodeKind, Format};
use turbonop_mmap::Mmap;
use turbonop_zip::Archive;

use crate::search::{Reject, directory_of};
use turbonop_image::ImageView as _;

use crate::{Ctx, DepKind, Found, Loaded, Problem, Resolved, Status, Wanted, search};

/// The ABIs that Android's packages have libraries for: the first that has a
/// library is the one shown.
const ABIS: [&str; 6] = [
    "arm64-v8a",
    "x86_64",
    "riscv64",
    "armeabi-v7a",
    "x86",
    "armeabi",
];

/// Android's libraries that applications may use (the NDK's stable ones, by
/// its documentation): a device has them, of its version's.
const ANDROID: [&str; 25] = [
    "libEGL.so",
    "libGLESv1_CM.so",
    "libGLESv2.so",
    "libGLESv3.so",
    "libOpenMAXAL.so",
    "libOpenSLES.so",
    "libaaudio.so",
    "libamidi.so",
    "libandroid.so",
    "libbinder_ndk.so",
    "libc.so",
    "libcamera2ndk.so",
    "libdl.so",
    "libicu.so",
    "libjnigraphics.so",
    "liblog.so",
    "libm.so",
    "libmediandk.so",
    "libnativehelper.so",
    "libnativewindow.so",
    "libneuralnetworks.so",
    "libstdc++.so",
    "libsync.so",
    "libvulkan.so",
    "libz.so",
];

/// What the root is, of what its libraries are looked for by.
#[derive(Default)]
pub(crate) struct State {
    /// The package's native libraries: the paths of all, for each ABI.
    libraries: Vec<Library>,
    /// Whether it is Android's.
    is_android: bool,
    /// The API level that the application is made for, if its manifest says.
    target: Option<u32>,
    /// Whether it is a Java runtime's image.
    is_runtime_image: bool,
}

/// The API level that a package's manifest says it is made for (the least
/// that it runs on, if it doesn't say).
fn target(archive: &Archive<'_>) -> Option<u32> {
    let read = |name: &str| archive.read(archive.find(name)?).ok();
    let table = read("resources.arsc");
    let table = table.as_ref().and_then(|t| Table::parse(t).ok());
    let manifest = Manifest::parse(&read("AndroidManifest.xml")?, table.as_ref()).ok()?;
    manifest.target_sdk.or(manifest.min_sdk)?.parse().ok()
}

/// The problems of the package's libraries that Android's linker refuses.
pub(crate) fn refused(ctx: &mut Ctx<'_>) {
    if !ctx.bytecode.is_android {
        return;
    }
    let mut problems = Vec::new();
    for (m, loaded) in ctx.loaded.iter().enumerate() {
        let image = loaded.as_ref().and_then(Loaded::image);
        let Some(image) = image.as_ref().and_then(|i| i.elf_image()) else {
            continue;
        };
        let why = crate::elf::refusals(image, ctx.bytecode.target).into_iter();
        problems.extend(why.map(|(severity, why)| Problem {
            severity,
            module: m,
            message: format!("{} won't load: {why}", ctx.graph.modules[m].name),
            symbols: Vec::new(),
        }));
    }
    ctx.graph.problems.extend(problems);
}

struct Library {
    /// (None, of a module's: the one system it is for.)
    abi: String,
    /// Its file's name: `liba.so`.
    name: String,
    /// Where it is in the package: `lib/arm64-v8a/liba.so`.
    path: String,
}

impl State {
    pub fn new(root: &Loaded) -> Self {
        let Ok(image) = AnyImage::parse(root.data()) else {
            return Self::default();
        };
        let Format::Bytecode(kind) = image.format() else {
            return Self::default();
        };
        let is_android = kind.is_android() || kind == BytecodeKind::Aar;
        if kind == BytecodeKind::RuntimeImage {
            return Self {
                is_runtime_image: true,
                ..Self::default()
            };
        }
        // (Java's virtual machine looks in no JAR for one.)
        if !is_android && kind != BytecodeKind::Jmod {
            return Self::default();
        }
        let archive = Archive::parse(root.data());
        let libraries = archive.map(|a| {
            if kind == BytecodeKind::ApkSet {
                return Library::of_set(&a);
            }
            let entries = a.entries().iter().filter(|e| !e.is_dir());
            let is_module = kind == BytecodeKind::Jmod;
            entries
                .filter_map(|e| Library::at(&e.name(), is_module))
                .collect()
        });
        Self {
            libraries: libraries.unwrap_or_default(),
            is_android,
            target: Archive::parse(root.data()).ok().and_then(|a| target(&a)),
            is_runtime_image: false,
        }
    }

    /// Where the libraries of the runtime are whose image is at `root`, its
    /// `lib/modules`: `bin` on Windows, and `lib`.
    fn directories(&self, root: Option<&Path>) -> Vec<PathBuf> {
        let lib = root.filter(|_| self.is_runtime_image).map(directory_of);
        lib.map_or_else(Vec::new, |lib| vec![lib.join("../bin"), lib])
    }

    /// The package's libraries called `name`: the first ABI's first.
    fn called(&self, name: &str) -> Vec<&Library> {
        let mut found: Vec<&Library> = self.libraries.iter().filter(|l| l.name == name).collect();
        found.sort_by_key(|l| ABIS.iter().position(|a| *a == l.abi));
        found
    }
}

impl Library {
    /// The libraries in each APK of a set.
    fn of_set(set: &Archive<'_>) -> Vec<Self> {
        let mut all = Vec::new();
        for apk in set.entries().iter().filter(|e| e.name().ends_with(".apk")) {
            let Ok(data) = set.read(apk) else { continue };
            let Ok(archive) = Archive::parse(&data) else {
                continue;
            };
            let entries = archive.entries().iter().filter(|e| !e.is_dir());
            let libraries = entries.filter_map(|e| Self::at(&e.name(), false));
            all.extend(libraries.map(|l| Self {
                path: format!("{}{}{}", apk.name(), turbonop_member::SEPARATOR, l.path),
                ..l
            }));
        }
        all
    }

    /// The library that `path` is in an Android package: `lib/<abi>/` of an
    /// APK, or a module of a bundle, and `jni/<abi>/` of a library; or in a
    /// JDK's module (`is_module`): `bin/` on Windows, else `lib/`.
    fn at(path: &str, is_module: bool) -> Option<Self> {
        let (directory, name) = path.rsplit_once('/')?;
        if is_module {
            return matches!(directory, "lib" | "bin").then(|| Self {
                abi: String::new(),
                name: name.to_string(),
                path: path.to_string(),
            });
        }
        let (parent, abi) = directory.rsplit_once('/')?;
        let parent = parent.rsplit('/').next()?;
        (matches!(parent, "lib" | "jni") && ABIS.contains(&abi)).then(|| Self {
            abi: abi.to_string(),
            name: name.to_string(),
            path: path.to_string(),
        })
    }
}

/// The file `inside` the archive at `archive`, as a path that opens it.
fn within(archive: &Path, inside: &str) -> PathBuf {
    let mut path = archive.as_os_str().to_os_string();
    path.push(turbonop_member::SEPARATOR);
    path.push(inside);
    path.into()
}

/// The image at `path`, of a format whose libraries a virtual machine loads.
fn open(path: &Path, slice: turbonop_macho::SliceChoice) -> Result<Loaded, Reject> {
    // (A file of the package's, or one that a name in it leads to: the last
    // only a local one.)
    let map = if turbonop_member::split(path).is_some() {
        turbonop_member::open(path)
    } else {
        Mmap::open_named(path)
    };
    let map = map.map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Reject::Absent,
        _ => Reject::Unreadable(e.to_string()),
    })?;
    match search::identify(&map, None, slice) {
        Some(i) if !matches!(i.format, Format::Bytecode(_)) => {
            Ok(Loaded::new(map, i.range, i.format, i.arch))
        }
        _ => Err(Reject::NotAnImage("not a native library".into())),
    }
}

/// What a native library of the package needs (`DT_NEEDED`).
pub(crate) fn wanted(ctx: &Ctx<'_>, m: usize) -> Vec<Wanted> {
    let image = ctx.loaded.get(m).and_then(Option::as_ref);
    let image = image.and_then(Loaded::image);
    let Some(image) = image.filter(|i| i.format() == Format::Elf) else {
        return Vec::new();
    };
    let needed = image.libraries().into_iter().take(1 << 16);
    let wanted = needed.map(|library| Wanted {
        name: String::from_utf8_lossy(library.name).into_owned(),
        kind: DepKind::Needed,
        imports: Vec::new(),
    });
    wanted.collect()
}

/// How many symbols module `m` exports.
pub(crate) fn exports_count(ctx: &Ctx<'_>, m: usize) -> usize {
    let image = ctx.loaded.get(m).and_then(Option::as_ref);
    image
        .and_then(Loaded::image)
        .map_or(0, |i| i.exports().len())
}

/// The files a library's name may be of, where `System.loadLibrary` is given
/// it: `System.mapLibraryName`'s, on each system.
fn files_of(name: &str, is_android: bool) -> Vec<String> {
    let mut files = vec![format!("lib{name}.so")];
    if !is_android {
        files.extend([format!("{name}.dll"), format!("lib{name}.dylib")]);
    }
    files
}

/// Where `name` is, as `loader` names it: a library's name
/// (`System.loadLibrary`), a path (`System.load`), or a file that a native
/// library needs.
pub(crate) fn resolve(ctx: &Ctx<'_>, loader: usize, name: &str, kind: DepKind) -> Resolved {
    let unknown = |why: &str| Resolved::Other(Status::Unknown { why: why.into() });
    if name.is_empty() || name.contains('\0') {
        return Resolved::Other(Status::Missing { tried: Vec::new() });
    }
    let slice = ctx.options.slice;
    let found = |path: PathBuf, how: Found| match open(&path, slice) {
        Ok(loaded) => Some(Resolved::File { path, how, loaded }),
        Err(Reject::Absent) => None,
        Err(Reject::WrongArch(why) | Reject::Unreadable(why) | Reject::NotAnImage(why)) => {
            Some(Resolved::Other(Status::Unreadable { path, why }))
        }
    };
    if kind == DepKind::RunTime && name.contains(['/', '\\']) {
        let inside = name.trim_start_matches(['/', '\\']);
        let root = ctx.options.sysroot.as_ref();
        let root = root.filter(|_| search::is_relative_name(inside));
        let there = root.and_then(|root| found(root.join(inside), Found::Path));
        return there.unwrap_or_else(|| unknown("a path on the system it runs on"));
    }
    // (A library's name is no path, whichever way it is written.)
    if name.contains(['/', '\\']) || !search::is_relative_name(name) {
        return Resolved::Other(Status::Missing { tried: Vec::new() });
    }
    let state = &ctx.bytecode;
    let root = ctx.graph.modules[0].status.path();
    let files = match kind {
        DepKind::RunTime => files_of(name, state.is_android),
        _ => vec![name.to_string()],
    };
    // (What a library needs is beside it: of its ABI.)
    let own = ctx.graph.modules[loader].status.path();
    let own = own.filter(|_| kind != DepKind::RunTime);
    for library in files.iter().flat_map(|f| state.called(f)) {
        let Some(path) = root.map(|r| within(r, &library.path)) else {
            continue;
        };
        if own.is_some_and(|own| directory_of(own) != directory_of(&path)) {
            continue;
        }
        if let Some(found) = found(path, Found::Package) {
            return found;
        }
    }
    let mut tried = Vec::new();
    let beside = own.filter(|own| turbonop_member::split(own).is_none());
    let directories = beside.map(|own| (directory_of(own), Found::LoaderDir));
    let given = ctx.options.dirs.iter();
    let runtime = state.directories(root).into_iter();
    let directories = directories
        .into_iter()
        .chain(runtime.map(|d| (d, Found::JavaRuntimeDir)))
        .chain(given.map(|d| (d.clone(), Found::SearchDir)));
    for (directory, how) in directories {
        for file in &files {
            let path = directory.join(file);
            if let Some(found) = found(path.clone(), how) {
                return found;
            }
            tried.push(path);
        }
    }
    if state.is_android && files.iter().any(|f| ANDROID.contains(&f.as_str())) {
        return Resolved::Other(Status::Unsearched);
    }
    if state.is_android {
        let is_package = turbonop_zip::is_zip(ctx.loaded[0].as_ref().map_or(&[], Loaded::data));
        return unknown(if is_package {
            "not in the package: Android's own, or another package's of the application, or missing"
        } else {
            "in the package that the file is of, which isn't given, or Android's own"
        });
    }
    if kind != DepKind::RunTime {
        return unknown("the system's own, or missing");
    }
    if tried.is_empty() {
        return unknown(
            "looked for in java.library.path, which is as the program is run (-L gives directories)",
        );
    }
    Resolved::Other(Status::Missing { tried })
}

/// The files that devices of the other ABIs load in place of module `m`:
/// each ABI, and its file.
pub(crate) fn for_other_processors(ctx: &Ctx<'_>, m: usize) -> Vec<(String, PathBuf)> {
    let root = ctx.graph.modules[0].status.path();
    let own = ctx.graph.modules[m].status.path();
    let (Some(root), Some(own)) = (root, own) else {
        return Vec::new();
    };
    let Some(name) = own.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let all = ctx.bytecode.called(name).into_iter();
    all.map(|l| (l.abi.clone(), within(root, &l.path)))
        .filter(|(_, path)| search::normalize(path) != own)
        .collect()
}

/// Notes the libraries found that a package has for some ABIs that it has
/// libraries for, and not for others: a device of one of those takes that
/// ABI's directory, and doesn't find it.
pub(crate) fn missing_for_some(ctx: &mut Ctx<'_>) {
    let mut abis: Vec<&str> = Vec::new();
    for library in &ctx.bytecode.libraries {
        if !library.abi.is_empty() && !abis.contains(&library.abi.as_str()) {
            abis.push(&library.abi);
        }
    }
    let mut notes = Vec::new();
    for m in &ctx.graph.modules {
        let has = ctx.bytecode.called(&m.name);
        if has.is_empty() || m.status.path().is_none() {
            continue;
        }
        let lacks = abis.iter().filter(|a| has.iter().all(|l| l.abi != **a));
        let lacks: Vec<&str> = lacks.copied().collect();
        if !lacks.is_empty() {
            notes.push(format!(
                "the package has no {} for {}, though it has other libraries for {}",
                m.name,
                lacks.join(", "),
                if lacks.len() == 1 { "it" } else { "them" },
            ));
        }
    }
    for note in notes {
        ctx.note(note);
    }
}
