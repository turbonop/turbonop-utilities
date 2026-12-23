//! ELF: the interpreter, `DT_NEEDED`, the library search (rpath, runpath,
//! `ld.so.conf`, default directories), and undefined symbols against what
//! the loaded objects define (versions too).

use std::cell::OnceCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use turbonop_elf::Elf;
use turbonop_elf::{
    DynamicTag, FileType, SectionType, SegmentType, SymbolBinding, SymbolVisibility, section_index,
};
use turbonop_elf_image::ImageFile;
use turbonop_image::{AnyImage, Format, ImageView};

use crate::search::Reject;
use crate::{
    Ctx, DepKind, Found, Import, ImportStatus, Loaded, ModuleFile, Resolved, Status, Wanted,
};

/// The most rpath entries and `ld.so.conf` directories searched.
const MAX_DIRS: usize = 1 << 12;

/// An object's dynamic strings: its needed libraries, rpath, runpath.
#[derive(Default)]
struct Dynamic {
    needed: Vec<String>,
    rpath: Vec<String>,
    runpath: Vec<String>,
    interp: Option<String>,
}

/// What the search reads of an ELF file, each when first asked for.
#[derive(Default)]
pub(crate) struct File {
    links: OnceCell<Links>,
    symbols: OnceCell<Symbols>,
}

/// What an ELF file loads, and how.
#[derive(Default)]
struct Links {
    dynamic: Dynamic,
    /// Whether it is an executable (not a shared library).
    executable: bool,
}

impl Links {
    fn read(image: Option<&AnyImage<'_>>) -> Links {
        let Some(image) = image else {
            return Links::default();
        };
        let (Some(elf), elf_image) = (image.elf(), image.elf_image()) else {
            return Links::default();
        };
        Links {
            dynamic: dynamic(image, elf_image),
            executable: elf.header().kind == FileType::Executable
                || elf_image
                    .is_some_and(|i| i.segments().iter().any(|s| s.kind == SegmentType::INTERP)),
        }
    }
}

/// `image`'s dynamic strings (`elf_image`: it as an image, unless it is an
/// object, which has no dynamic section or segments).
fn dynamic(image: &AnyImage<'_>, elf_image: Option<&ImageFile<'_>>) -> Dynamic {
    let Some(elf_image) = elf_image else {
        return Dynamic::default();
    };
    let entries = elf_image.dynamic();
    let string = |offset: u64| -> String {
        String::from_utf8_lossy(
            elf_image
                .dynamic_string(&entries, offset)
                .unwrap_or_default(),
        )
        .into_owned()
    };
    let list = |tag: DynamicTag| -> Vec<String> {
        entries
            .iter()
            .filter(|d| d.tag == tag)
            .flat_map(|d| {
                string(d.value)
                    .split(':')
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .filter(|s| !s.is_empty())
            .take(MAX_DIRS)
            .collect()
    };
    let interp = elf_image
        .segments()
        .iter()
        .find(|s| s.kind == SegmentType::INTERP)
        .and_then(|s| {
            let start = usize::try_from(s.offset).ok()?;
            let end = start.checked_add(usize::try_from(s.filesz).ok()?)?;
            let bytes = elf_image.data().get(start..end)?;
            let path = bytes.split(|&b| b == 0).next()?;
            (!path.is_empty()).then(|| String::from_utf8_lossy(path).into_owned())
        });
    Dynamic {
        needed: image
            .libraries()
            .into_iter()
            .map(|l| String::from_utf8_lossy(l.name).into_owned())
            .take(1 << 16)
            .collect(),
        rpath: list(DynamicTag::RPATH),
        runpath: list(DynamicTag::RUNPATH),
        interp,
    }
}

/// What module `m` loads, if it was read (read now, if it wasn't yet).
fn file<'c>(ctx: &'c Ctx<'_>, m: usize) -> Option<&'c Links> {
    let loaded = ctx.loaded.get(m)?.as_ref()?;
    match &loaded.file {
        ModuleFile::Elf(f) => Some(f.links.get_or_init(|| Links::read(loaded.image().as_ref()))),
        ModuleFile::Pe | ModuleFile::MachO(_) | ModuleFile::Wasm => None,
    }
}

/// A module's dynamic symbols (read now, if they weren't yet).
fn symbols_of(loaded: &Loaded) -> Option<&Symbols> {
    match &loaded.file {
        ModuleFile::Elf(f) => Some(f.symbols.get_or_init(|| {
            let image = loaded.image();
            match image.as_ref().and_then(|i| Some((i.elf()?, i.elf_image()))) {
                Some((elf, elf_image)) => symbols(elf, elf_image),
                None => Symbols::default(),
            }
        })),
        ModuleFile::Pe | ModuleFile::MachO(_) | ModuleFile::Wasm => None,
    }
}

/// Whether module `m` is an executable (not a shared library).
pub(crate) fn is_executable(ctx: &Ctx<'_>, m: usize) -> bool {
    match ctx.format {
        Format::Elf => file(ctx, m).is_some_and(|f| f.executable),
        Format::MachO => crate::macho::is_executable(ctx, m),
        Format::Pe => true,
        // (A WASI command, by its _start.)
        Format::Wasm => crate::wasm::is_command(ctx, m),
        // (Not loaded.)
        Format::Coff => false,
    }
}

/// The C library an ELF image's process has, by its loader's rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CLibrary {
    /// GNU's, and its version, by the newest `libc.so.6` found defines.
    Glibc(Option<(u32, u32)>),
    Musl,
    /// Android's.
    Bionic,
    /// Another, or none that it names.
    Other,
}

/// The version `GLIBC_2.x` names (`GLIBC_2.2.5`: 2.2).
pub(crate) fn glibc_version(name: &[u8]) -> Option<(u32, u32)> {
    let text = std::str::from_utf8(name).ok()?.strip_prefix("GLIBC_")?;
    let mut parts = text.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// The process's C library: by the program's loader's name, or (a
/// library's) the C library it needs.
pub(crate) fn c_library(ctx: &Ctx<'_>) -> CLibrary {
    let last = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let glibc = || {
        let version = ctx
            .loaded
            .iter()
            .flatten()
            .filter_map(|l| {
                let image = l.image()?;
                let image = image.elf_image()?;
                (soname(image)? == b"libc.so.6").then(|| {
                    image
                        .version_definitions()
                        .iter()
                        .filter_map(|d| glibc_version(d.name))
                        .max()
                })?
            })
            .max();
        CLibrary::Glibc(version)
    };
    if let Some(interpreter) = file(ctx, 0).and_then(|f| f.dynamic.interp.as_deref()) {
        let name = last(interpreter);
        return if name.starts_with("ld-musl-") {
            CLibrary::Musl
        } else if interpreter.contains("/system/bin/linker") {
            CLibrary::Bionic
        } else if name.starts_with("ld-linux")
            || name.starts_with("ld64.so")
            || name.starts_with("ld.so.1")
        {
            glibc()
        } else {
            CLibrary::Other
        };
    }
    let needs = |test: fn(&str) -> bool| {
        (0..ctx.graph.modules.len())
            .filter_map(|m| file(ctx, m))
            .any(|f| f.dynamic.needed.iter().any(|n| test(n)))
    };
    if needs(|n| n == "libc.so.6") {
        glibc()
    } else if needs(|n| n.starts_with("libc.musl-")) {
        CLibrary::Musl
    } else {
        CLibrary::Other
    }
}

/// An object's own name (`DT_SONAME`).
fn soname<'d>(image: &ImageFile<'d>) -> Option<&'d [u8]> {
    let entries = image.dynamic();
    let at = entries.iter().find(|d| d.tag == DynamicTag::SONAME)?.value;
    image.dynamic_string(&entries, at)
}

/// What module `m` loads: its interpreter (the root's), and its needed
/// libraries.
pub(crate) fn wanted(ctx: &mut Ctx<'_>, m: usize) -> Vec<Wanted> {
    let Some(f) = file(ctx, m) else {
        return Vec::new();
    };
    let d = &f.dynamic;
    let mut out = Vec::new();
    if let Some(i) = d.interp.clone().filter(|_| m == 0) {
        out.push(Wanted {
            name: i,
            kind: DepKind::Interpreter,
            imports: Vec::new(),
        });
    }
    out.extend(d.needed.iter().map(|name| Wanted {
        name: name.clone(),
        kind: DepKind::Needed,
        imports: Vec::new(),
    }));
    out
}

/// `path` under the system root (`None` without one).
fn rooted(ctx: &Ctx<'_>, path: &str) -> Option<PathBuf> {
    let root = ctx.sysroot.as_ref()?;
    Some(root.join(path.trim_start_matches('/')))
}

/// The directory module `m` is in.
fn origin(ctx: &Ctx<'_>, m: usize) -> Option<PathBuf> {
    ctx.graph.modules[m]
        .status
        .path()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

/// A search path entry of module `m`, its `$ORIGIN`, `$LIB`, and
/// `$PLATFORM` expanded: a directory (under the system root, unless it's
/// relative to `$ORIGIN`).
fn expand(ctx: &Ctx<'_>, m: usize, entry: &str) -> Option<PathBuf> {
    let wide = ctx
        .search
        .arch
        .as_ref()
        .and_then(crate::search::Arch::elf_wide)
        == Some(true);
    let platform = ctx.search.arch.as_ref().map_or("", |a| a.name.as_str());
    let e = entry
        .replace("${LIB}", if wide { "lib64" } else { "lib" })
        .replace("$LIB", if wide { "lib64" } else { "lib" })
        .replace("${PLATFORM}", platform)
        .replace("$PLATFORM", platform);
    for o in ["${ORIGIN}", "$ORIGIN"] {
        if let Some(rest) = e.strip_prefix(o) {
            let base = origin(ctx, m)?;
            return Some(base.join(rest.trim_start_matches('/')));
        }
    }
    if e.contains('$') {
        return None;
    }
    if e.starts_with('/') {
        return rooted(ctx, &e);
    }
    // (Relative to the current directory: the root's, here.)
    Some(ctx.root_dir.join(e))
}

/// The directories `ld.so.conf` names (its includes too), under the
/// system root.
fn ld_so_conf(ctx: &Ctx<'_>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Some(conf) = rooted(ctx, "/etc/ld.so.conf") else {
        return out;
    };
    let mut files = vec![(conf, 0)];
    while let Some((file, depth)) = files.pop() {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if let Some(pattern) = line.strip_prefix("include").map(str::trim) {
                if depth >= 8 {
                    continue;
                }
                // `dir/*.conf` (a glob of one `*`, in the file name).
                let Some(p) = rooted(ctx, pattern) else {
                    continue;
                };
                let (dir, name) = (
                    p.parent().map(Path::to_path_buf),
                    p.file_name().map(|n| n.to_string_lossy().into_owned()),
                );
                let (Some(dir), Some(name)) = (dir, name) else {
                    continue;
                };
                let (head, tail) = name.split_once('*').unwrap_or((&name, ""));
                let mut matched: Vec<PathBuf> = std::fs::read_dir(&dir)
                    .map(|rd| {
                        rd.flatten()
                            .map(|e| e.path())
                            .filter(|f| {
                                let n = f
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_default();
                                n.starts_with(head)
                                    && n.ends_with(tail)
                                    && n.len() >= head.len() + tail.len()
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                matched.sort();
                files.extend(matched.into_iter().rev().map(|f| (f, depth + 1)));
            } else if line.starts_with('/')
                && out.len() < MAX_DIRS
                && let Some(d) = rooted(ctx, line)
            {
                out.push(d);
            }
        }
    }
    out
}

/// The default directories: multiarch, `lib64` (for 64-bit objects),
/// `lib`; Android's for its linker.
fn default_dirs(ctx: &Ctx<'_>) -> Vec<PathBuf> {
    let wide = ctx
        .search
        .arch
        .as_ref()
        .and_then(crate::search::Arch::elf_wide)
        == Some(true);
    let android = file(ctx, 0)
        .and_then(|f| f.dynamic.interp.as_deref())
        .is_some_and(|i| i.contains("/system/bin/linker"));
    let mut dirs: Vec<String> = Vec::new();
    if android {
        let lib = if wide { "lib64" } else { "lib" };
        for d in [
            "/system",
            "/vendor",
            "/odm",
            "/apex/com.android.runtime",
            "/apex/com.android.art",
        ] {
            dirs.push(format!("{d}/{lib}"));
        }
        dirs.push(format!("/apex/com.android.runtime/{lib}/bionic"));
    } else {
        let big = ctx
            .search
            .arch
            .as_ref()
            .is_some_and(super::search::Arch::big_endian);
        let triple = match ctx.search.arch.as_ref().map(|a| a.name.as_str()) {
            Some("x64" | "x86_64") => Some("x86_64-linux-gnu"),
            Some("x86" | "i386") => Some("i386-linux-gnu"),
            Some("arm64" | "aarch64") => Some("aarch64-linux-gnu"),
            Some("arm" | "thumb") => Some("arm-linux-gnueabihf"),
            Some("riscv64") => Some("riscv64-linux-gnu"),
            Some("loongarch64") => Some("loongarch64-linux-gnu"),
            Some("powerpc64") if big => Some("powerpc64-linux-gnu"),
            Some("powerpc64") => Some("powerpc64le-linux-gnu"),
            Some("powerpc") => Some("powerpc-linux-gnu"),
            Some("mips") if big => Some("mips-linux-gnu"),
            Some("mips") => Some("mipsel-linux-gnu"),
            Some("mips64") if big => Some("mips64-linux-gnuabi64"),
            Some("mips64") => Some("mips64el-linux-gnuabi64"),
            _ => None,
        };
        if let Some(t) = triple {
            dirs.extend([format!("/lib/{t}"), format!("/usr/lib/{t}")]);
        }
        if wide {
            dirs.extend(["/lib64".to_string(), "/usr/lib64".to_string()]);
        }
        dirs.extend(["/lib".to_string(), "/usr/lib".to_string()]);
    }
    dirs.iter().filter_map(|d| rooted(ctx, d)).collect()
}

/// Where `name` is, as `loader` loads it.
pub(crate) fn resolve(ctx: &mut Ctx<'_>, loader: usize, name: &str, kind: DepKind) -> Resolved {
    if name.contains('\0') {
        return Resolved::Other(Status::Missing { tried: Vec::new() });
    }
    // A path: as named (an absolute one under the system root).
    if kind == DepKind::Interpreter || name.contains('/') {
        let path = if name.starts_with('/') {
            match rooted(ctx, name) {
                Some(p) => p,
                None => return Resolved::Other(Status::Unsearched),
            }
        } else {
            ctx.root_dir.join(name)
        };
        return match ctx.search.open(&path) {
            Ok(loaded) => Resolved::File {
                path,
                how: Found::Path,
                loaded,
            },
            Err(Reject::WrongArch(arch)) => Resolved::Other(Status::WrongArch { path, arch }),
            Err(Reject::Unreadable(why)) => Resolved::Other(Status::Unreadable { path, why }),
            Err(Reject::Absent) => Resolved::Other(Status::Missing { tried: vec![path] }),
        };
    }
    let mut dirs: Vec<(PathBuf, Found)> = Vec::new();
    let runpath = file(ctx, loader)
        .map(|f| f.dynamic.runpath.clone())
        .unwrap_or_default();
    // DT_RPATH: the loader's, then its loaders' (but none if the loader has
    // a DT_RUNPATH; and none of an object that has one).
    if runpath.is_empty() {
        let mut at = Some(loader);
        let mut steps = 0;
        while let Some(o) = at {
            if let Some(d) = file(ctx, o).map(|f| &f.dynamic)
                && d.runpath.is_empty()
            {
                for r in &d.rpath {
                    if let Some(dir) = expand(ctx, o, r) {
                        dirs.push((dir, Found::Rpath));
                    }
                }
            }
            at = ctx.parent[o];
            steps += 1;
            if steps > 64 {
                break;
            }
        }
    }
    for d in &ctx.options.dirs {
        dirs.push((d.clone(), Found::SearchDir));
    }
    for r in runpath {
        if let Some(dir) = expand(ctx, loader, &r) {
            dirs.push((dir, Found::Runpath));
        }
    }
    for d in ld_so_conf(ctx) {
        dirs.push((d, Found::LdSoConf));
    }
    for d in default_dirs(ctx) {
        dirs.push((d, Found::DefaultDir));
    }
    let mut tried = Vec::new();
    let mut other = None;
    for (dir, how) in dirs {
        let path = dir.join(name);
        if tried.contains(&path) {
            continue;
        }
        match ctx.search.open(&path) {
            Ok(loaded) => return Resolved::File { path, how, loaded },
            Err(Reject::Absent) => {}
            Err(Reject::WrongArch(arch)) => {
                other.get_or_insert(Status::WrongArch {
                    path: path.clone(),
                    arch,
                });
            }
            Err(Reject::Unreadable(why)) => {
                other.get_or_insert(Status::Unreadable {
                    path: path.clone(),
                    why,
                });
            }
        }
        tried.push(path);
    }
    Resolved::Other(other.unwrap_or(if ctx.sysroot.is_none() {
        Status::Unsearched
    } else {
        Status::Missing { tried }
    }))
}

/// An object's dynamic symbols: those it defines (each with the versions
/// it defines it at: `None` unversioned, and whether that's the default),
/// and those it doesn't (with the version it needs, and whether weak).
#[derive(Default)]
struct Symbols {
    defined: HashMap<String, Vec<(Option<String>, bool)>>,
    undefined: Vec<(String, Option<String>, bool)>,
}

fn symbols(elf: &Elf<'_>, image: Option<&ImageFile<'_>>) -> Symbols {
    let mut s = Symbols {
        defined: HashMap::new(),
        undefined: Vec::new(),
    };
    let Some(table) = elf
        .sections()
        .iter()
        .find(|t| t.kind == SectionType::DYNSYM)
    else {
        return s;
    };
    // (An object has no version tables.)
    let versions = image.map(ImageFile::symbol_versions).unwrap_or_default();
    for sym in elf.symbols_in(table) {
        if sym.name.is_empty() || sym.bind == SymbolBinding::LOCAL {
            continue;
        }
        let name = String::from_utf8_lossy(sym.name).into_owned();
        let v = versions.get(sym.index).copied().flatten();
        if sym.shndx == section_index::UNDEF {
            s.undefined.push((
                name,
                v.map(|v| String::from_utf8_lossy(v.name).into_owned()),
                sym.bind == SymbolBinding::WEAK,
            ));
        } else {
            // (Hidden ones aren't exported: `STV_HIDDEN`, `STV_INTERNAL`.)
            if matches!(
                sym.visibility,
                SymbolVisibility::INTERNAL | SymbolVisibility::HIDDEN
            ) {
                continue;
            }
            s.defined.entry(name).or_default().push((
                v.map(|v| String::from_utf8_lossy(v.name).into_owned()),
                v.is_none_or(|v| !v.hidden),
            ));
        }
    }
    s
}

/// Whether `s` defines `name` (in `version`, if it needs one): a
/// version's definition or an unversioned one; unversioned, the default.
fn defines(s: &Symbols, name: &str, version: Option<&str>) -> bool {
    s.defined.get(name).is_some_and(|defs| match version {
        Some(v) => defs
            .iter()
            .any(|(dv, _)| dv.as_deref() == Some(v) || dv.is_none()),
        None => defs.iter().any(|(_, default)| *default),
    })
}

/// Checks each object's undefined symbols against the objects loaded, in
/// load order (the global scope: the program's, then its libraries',
/// breadth first, the interpreter's too). And each symbol is an import
/// of the first of the object's own `DT_NEEDED` libraries that defines
/// it (as the linker resolved it: a library that defines none of them is
/// one `--as-needed` would have left out), whether every library was
/// found or not.
pub(crate) fn check(ctx: &mut Ctx<'_>) {
    let n = ctx.graph.modules.len();
    // (Of the modules read, not of the graph: the graph is changed.)
    let all: Vec<Option<&Symbols>> = ctx
        .loaded
        .iter()
        .map(|l| l.as_ref().and_then(symbols_of))
        .collect();
    for m in 0..n {
        let Some(own) = &all[m] else { continue };
        for (name, version, weak) in &own.undefined {
            let deps = &mut ctx.graph.modules[m].deps;
            let by = deps.iter_mut().find(|d| {
                d.kind == DepKind::Needed
                    && all
                        .get(d.module)
                        .and_then(Option::as_ref)
                        .is_some_and(|s| defines(s, name, version.as_deref()))
            });
            if let Some(d) = by {
                d.imports.push(Import {
                    name: Some(name.clone()),
                    ordinal: None,
                    version: version.clone(),
                    weak: *weak,
                    status: ImportStatus::Found,
                });
            }
        }
    }
    // (With a library not found, what it would define isn't known.)
    if ctx.graph.modules.iter().any(|m| m.status.path().is_none()) {
        ctx.graph
            .notes
            .push("symbols weren't checked: not every library was found".into());
        for m in 0..n {
            if let Some(s) = &all[m] {
                ctx.graph.modules[m].exports = s.defined.len();
            }
        }
        return;
    }
    for m in 0..n {
        let Some(own) = &all[m] else { continue };
        ctx.graph.modules[m].exports = own.defined.len();
        let mut missing = Vec::new();
        for (name, version, weak) in &own.undefined {
            if *weak {
                continue;
            }
            let found = all.iter().enumerate().any(|(o, s)| {
                o != m
                    && s.as_ref()
                        .is_some_and(|s| defines(s, name, version.as_deref()))
            });
            if !found {
                missing.push(Import {
                    name: Some(name.clone()),
                    ordinal: None,
                    version: version.clone(),
                    weak: false,
                    status: ImportStatus::Missing,
                });
            }
        }
        ctx.graph.modules[m].unresolved = missing;
    }
}
