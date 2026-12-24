//! ELF: the interpreter, `DT_NEEDED`, filters and preloaded libraries, the
//! library search as the program's C library does it, and undefined symbols
//! and versions against what the loaded objects define.
//!
//! glibc's rules and musl's differ. Both are from their documentation and
//! from running them (glibc 2.43, musl 1.2.5, x86-64) over programs of our
//! own, one for each rule:
//!
//! - glibc: a library already loaded whose `DT_SONAME`, or the name it was
//!   loaded by, is the name asked for, wherever it is from; else `DT_RPATH`
//!   (the loading object's, then its loaders', none of them where it has a
//!   `DT_RUNPATH`), `LD_LIBRARY_PATH`, `DT_RUNPATH`, `/etc/ld.so.cache`, and
//!   the directories built into the loader; in each, the processor's
//!   `glibc-hwcaps` directories first. A file for another machine is passed
//!   over; one that isn't ELF ends the search.
//! - musl: `LD_LIBRARY_PATH`, the run paths (either tag) of the loading
//!   object and of all its loaders, then `/etc/ld-musl-<machine>.path`, or
//!   the directories built in. The first file there is taken, whatever it
//!   is. The C library's own names are the loader itself.

use std::cell::OnceCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use turbonop_elf::Elf;
use turbonop_elf::{
    DynamicTag, FileType, SectionType, SegmentType, SymbolBinding, SymbolVisibility,
    dynamic_flags_1, section_index,
};
use turbonop_elf_image::ImageFile;
use turbonop_elf_image::ld_cache;
use turbonop_image::{AnyImage, Format, ImageView};

use crate::order::{Searched, Step, Taken};
use crate::search::Reject;
use crate::{
    Ctx, DepKind, Found, Import, ImportStatus, Loaded, ModuleFile, Resolved, Status, Wanted,
};

/// The most rpath entries and `ld.so.conf` directories searched.
const MAX_DIRS: usize = 1 << 12;

/// An object's dynamic strings: its needed libraries, rpath, runpath.
#[derive(Clone, Default)]
struct Dynamic {
    needed: Vec<String>,
    rpath: Vec<String>,
    runpath: Vec<String>,
    interp: Option<String>,
    soname: Option<String>,
    /// `DT_FILTER` and `DT_AUXILIARY`: the libraries it stands for.
    filters: Vec<String>,
    auxiliaries: Vec<String>,
    /// `DT_AUDIT` and `DT_DEPAUDIT`.
    audits: Vec<String>,
    /// Whether the default directories aren't searched for what it needs
    /// (`DF_1_NODEFLIB`).
    no_defaults: bool,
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
            .map(|d| string(d.value))
            // (Nothing at all is no path; an empty entry of one is the
            // current directory.)
            .filter(|s| !s.is_empty())
            .flat_map(|s| s.split(':').map(str::to_string).collect::<Vec<_>>())
            .take(MAX_DIRS)
            .collect()
    };
    let names = |tag: DynamicTag| -> Vec<String> {
        entries
            .iter()
            .filter(|d| d.tag == tag)
            .map(|d| string(d.value))
            .filter(|s| !s.is_empty())
            .take(MAX_DIRS)
            .collect()
    };
    let flags_1 = entries
        .iter()
        .find(|d| d.tag == DynamicTag::FLAGS_1)
        .map_or(0, |d| d.value);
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
        soname: names(DynamicTag::SONAME).into_iter().next(),
        filters: names(DynamicTag::FILTER),
        auxiliaries: names(DynamicTag::AUXILIARY),
        audits: [DynamicTag::AUDIT, DynamicTag::DEPAUDIT]
            .into_iter()
            .flat_map(list)
            .filter(|n| !n.is_empty())
            .collect(),
        no_defaults: flags_1 & dynamic_flags_1::NODEFLIB != 0,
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
        Format::Coff | Format::Dex | Format::Class | Format::Jar => false,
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
    let program = ctx.elf.program.as_ref().map(|p| &p.dynamic);
    let root = file(ctx, 0).map(|f| &f.dynamic);
    let interpreter = root
        .and_then(|d| d.interp.as_deref())
        .or_else(|| program?.interp.as_deref());
    if let Some(interpreter) = interpreter {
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

/// Whose rules find an image's libraries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rules {
    /// glibc's (and, unknown, another's: the most common).
    Glibc,
    Musl,
    Bionic,
}

/// The program given for a library: whose run paths are searched for what
/// the library needs, and whose loader does it.
struct Program {
    /// The directory it is in, links followed.
    origin: Option<PathBuf>,
    dynamic: Dynamic,
}

/// What the search keeps.
#[derive(Default)]
pub(crate) struct State {
    program: Option<Program>,
    rules: Option<Rules>,
    /// `/etc/ld.so.cache`, once read (`None` in it: there is none).
    cache: Option<Option<Vec<Cached>>>,
    /// The directories `/etc/ld.so.conf` names, once read.
    conf: Option<Vec<PathBuf>>,
    /// The directories built into the loader, once read, as it names them.
    built_in: Option<Vec<String>>,
    /// The modules loaded, by the names that find them again: those they
    /// were loaded by, and (glibc's) their `DT_SONAME`s.
    names: HashMap<String, usize>,
}

impl State {
    /// The state of a search, the program given read.
    pub fn new(ctx: &mut Ctx<'_>) -> Self {
        let Some(path) = &ctx.options.program else {
            return State::default();
        };
        let map = turbonop_mmap::Mmap::open_named(path).ok();
        let image = map.as_ref().and_then(|m| AnyImage::parse(m).ok());
        let links = Links::read(image.as_ref());
        if !links.executable {
            ctx.note(format!("{} isn't an ELF program", path.display()));
            return State::default();
        }
        State {
            program: Some(Program {
                origin: origin_of(path, true),
                dynamic: links.dynamic,
            }),
            ..State::default()
        }
    }
}

/// A library of the cache: see [`ld_cache::CachedLibrary`].
#[derive(Clone)]
struct Cached {
    name: String,
    path: String,
    kind: u32,
    level: Option<String>,
}

/// Whose rules find the root's libraries: by its interpreter, or (a
/// library's) the C library it needs.
fn rules(ctx: &mut Ctx<'_>) -> Rules {
    if let Some(r) = ctx.elf.rules {
        return r;
    }
    let r = match c_library(ctx) {
        CLibrary::Musl => Rules::Musl,
        CLibrary::Bionic => Rules::Bionic,
        CLibrary::Glibc(_) | CLibrary::Other => Rules::Glibc,
    };
    ctx.elf.rules = Some(r);
    r
}

/// The module of the program's interpreter, if it was looked for.
fn interpreter(ctx: &Ctx<'_>) -> Option<usize> {
    let d = ctx.graph.modules.first()?.deps.first()?;
    (d.kind == DepKind::Interpreter).then_some(d.module)
}

/// What module `m` loads: its interpreter and the preloaded libraries (the
/// root's), the libraries it is a filter for, and its needed ones.
pub(crate) fn wanted(ctx: &mut Ctx<'_>, m: usize) -> Vec<Wanted> {
    let rules = rules(ctx);
    let Some(f) = file(ctx, m) else {
        return Vec::new();
    };
    let d = &f.dynamic;
    let mut out = Vec::new();
    let mut want = |names: &[String], kind: DepKind| {
        out.extend(names.iter().map(|name| Wanted {
            name: name.clone(),
            kind,
            imports: Vec::new(),
        }));
    };
    if m == 0 {
        want(d.interp.as_slice(), DepKind::Interpreter);
        if rules == Rules::Glibc && d.interp.is_some() {
            want(&preloaded(ctx), DepKind::Preload);
            want(&d.audits, DepKind::Audit);
        }
    }
    if rules == Rules::Glibc {
        want(&d.filters, DepKind::Filter);
        want(&d.auxiliaries, DepKind::Auxiliary);
    }
    want(&d.needed, DepKind::Needed);
    out
}

/// The libraries `/etc/ld.so.preload` names (glibc's: loaded into every
/// program, before what it needs).
fn preloaded(ctx: &Ctx<'_>) -> Vec<String> {
    let Some(text) = rooted(ctx, "/etc/ld.so.preload").and_then(|p| read_text(ctx, &p)) else {
        return Vec::new();
    };
    text.lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .flat_map(|l| l.split([' ', '\t', ':']))
        .filter(|n| !n.is_empty())
        .take(MAX_DIRS)
        .map(str::to_string)
        .collect()
}

/// The most of a system's text file read.
const MAX_TEXT: u64 = 1 << 20;

/// The text of the system's file at `path`.
fn read_text(ctx: &Ctx<'_>, path: &Path) -> Option<String> {
    use std::io::Read as _;
    let path = ctx.linked(path);
    // (No pipe or device.)
    if !path.is_file() {
        return None;
    }
    let mut text = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_TEXT)
        .read_to_end(&mut text)
        .ok()?;
    Some(String::from_utf8_lossy(&text).into_owned())
}

/// `path` under the system root (`None` without one).
fn rooted(ctx: &Ctx<'_>, path: &str) -> Option<PathBuf> {
    let root = ctx.sysroot.as_ref()?;
    Some(root.join(path.trim_start_matches('/')))
}

/// The directory module `m` is in: the program's, links followed (as the
/// kernel tells a loader), a library's as it was found.
fn origin(ctx: &Ctx<'_>, m: usize) -> Option<PathBuf> {
    origin_of(ctx.graph.modules[m].status.path()?, m == 0)
}

/// The directory `path` is in; `linked`: links followed.
fn origin_of(path: &Path, linked: bool) -> Option<PathBuf> {
    if linked && std::fs::symlink_metadata(path).is_ok_and(|d| d.is_symlink()) {
        return std::fs::canonicalize(path)
            .ok()?
            .parent()
            .map(Path::to_path_buf);
    }
    path.parent().map(|_| crate::search::directory_of(path))
}

/// Replaces the tokens of `text` (`$NAME`, `${NAME}`) by what `value` says
/// they are; one it doesn't know stays as it is.
fn replace_tokens(text: &str, value: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find('$') {
        let (before, token) = rest.split_at(i);
        out.push_str(before);
        let after = &token[1..];
        let (name, end) = match after.strip_prefix('{') {
            Some(b) => match b.find('}') {
                Some(e) => (&b[..e], e + 3),
                None => ("", 1),
            },
            None => {
                let e = after
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(after.len());
                (&after[..e], e + 1)
            }
        };
        match value(name) {
            Some(v) => out.push_str(&v),
            None => out.push_str(&token[..end]),
        }
        rest = &token[end..];
    }
    out.push_str(rest);
    out
}

/// What a name or a search path entry of module `m` is, its tokens
/// replaced: a path on this machine (under the system root, but for what
/// starts with `$ORIGIN`). `None`: under a system root there isn't.
fn expand(ctx: &mut Ctx<'_>, m: usize, entry: &str) -> Option<PathBuf> {
    let origin = origin(ctx, m);
    expand_from(ctx, origin.as_deref(), entry)
}

/// The same, of an object in the directory `origin`.
fn expand_from(ctx: &mut Ctx<'_>, origin: Option<&Path>, entry: &str) -> Option<PathBuf> {
    let library = entry
        .contains("LIB")
        .then(|| built_in(ctx).first().cloned())
        .flatten()
        .unwrap_or_default();
    // (An entry that starts with it is where the object is on this
    // machine; elsewhere in one, it is what the system would call that.)
    let starts = ["$ORIGIN", "${ORIGIN}"]
        .iter()
        .filter_map(|t| entry.strip_prefix(t))
        .any(|r| {
            entry.starts_with("${")
                || !r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        });
    let here = origin.map(|o| o.to_string_lossy().into_owned());
    let there = origin.map(|o| {
        let inside = ctx.sysroot.as_ref().and_then(|r| o.strip_prefix(r).ok());
        match inside {
            Some(i) => format!("/{}", i.to_string_lossy().replace('\\', "/")),
            None => o.to_string_lossy().into_owned(),
        }
    });
    let platform = ctx
        .search
        .arch
        .as_ref()
        .map_or("", |a| match a.name.as_str() {
            "x64" => "x86_64",
            "arm64" => "aarch64",
            other => other,
        });
    let first = std::cell::Cell::new(starts);
    let text = replace_tokens(entry, |name| match name {
        "ORIGIN" if first.replace(false) => here.clone(),
        "ORIGIN" => there.clone(),
        "LIB" => Some(library.trim_matches('/').to_string()),
        "PLATFORM" => Some(platform.to_string()),
        _ => None,
    });
    if entry.contains("PLATFORM") && !text.contains("PLATFORM") {
        ctx.note(format!(
            "$PLATFORM in {entry} was taken for {platform}: glibc has other names for some \
             processors (haswell)"
        ));
    }
    if starts {
        here.is_some().then(|| PathBuf::from(text))
    } else if text.starts_with('/') {
        rooted(ctx, &text)
    } else {
        // (Relative to the current directory: the program's, here.)
        Some(ctx.root_dir.join(text))
    }
}

/// The directories `/etc/ld.so.conf` names (its includes' too), under the
/// system root.
fn ld_so_conf(ctx: &mut Ctx<'_>) -> Vec<PathBuf> {
    if let Some(dirs) = &ctx.elf.conf {
        return dirs.clone();
    }
    let mut out = Vec::new();
    let mut files: Vec<(PathBuf, usize)> = rooted(ctx, "/etc/ld.so.conf")
        .map(|p| (p, 0))
        .into_iter()
        .collect();
    let mut read = 0;
    while let Some((file, depth)) = files.pop() {
        read += 1;
        if read > MAX_DIRS {
            break;
        }
        let Some(text) = read_text(ctx, &file) else {
            continue;
        };
        let mut included = Vec::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if let Some(patterns) = line
                .strip_prefix("include")
                .filter(|p| p.starts_with([' ', '\t']))
            {
                if depth >= 8 {
                    continue;
                }
                for pattern in patterns.split_whitespace() {
                    included.extend(
                        matching(ctx, &file, pattern)
                            .into_iter()
                            .map(|f| (f, depth + 1)),
                    );
                }
            } else if line.starts_with('/')
                && out.len() < MAX_DIRS
                && let Some(d) = rooted(ctx, line)
            {
                out.push(d);
            }
        }
        files.extend(included.into_iter().rev());
    }
    ctx.elf.conf = Some(out.clone());
    out
}

/// The files an `include` of the configuration file `from` names:
/// `dir/*.conf` (a glob of one `*`, in the file name), from the root or
/// beside it.
fn matching(ctx: &Ctx<'_>, from: &Path, pattern: &str) -> Vec<PathBuf> {
    let path = if pattern.starts_with('/') {
        rooted(ctx, pattern)
    } else {
        from.parent().map(|d| d.join(pattern))
    };
    let Some(path) = path else { return Vec::new() };
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Vec::new();
    };
    let name = name.to_string_lossy();
    let Some((head, tail)) = name.split_once('*') else {
        return vec![path];
    };
    let mut matched: Vec<PathBuf> = std::fs::read_dir(ctx.linked(dir))
        .map(|rd| {
            rd.flatten()
                .take(MAX_DIRS)
                .map(|e| e.path())
                .filter(|f| {
                    let n = f
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    n.starts_with(head)
                        && n.ends_with(tail)
                        && n.len() >= head.len() + tail.len()
                        && (!n.starts_with('.') || head.starts_with('.'))
                })
                .collect()
        })
        .unwrap_or_default();
    matched.sort();
    matched
}

/// The libraries of `/etc/ld.so.cache`, if there is one.
fn cache(ctx: &mut Ctx<'_>) -> Option<Vec<Cached>> {
    if ctx.elf.cache.is_none() {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let read = rooted(ctx, "/etc/ld.so.cache")
            .map(|p| ctx.linked(&p))
            .filter(|p| p.is_file())
            .and_then(|p| turbonop_mmap::Mmap::open_named(&p).ok())
            .and_then(|map| {
                Some(
                    ld_cache::libraries(&map)?
                        .into_iter()
                        .map(|l| Cached {
                            name: text(l.name),
                            path: text(l.path),
                            kind: l.kind,
                            level: l.level.map(text),
                        })
                        .collect(),
                )
            });
        ctx.elf.cache = Some(read);
    }
    ctx.elf.cache.clone().flatten()
}

/// The directories built into the loader, as it names them, the first
/// first: read from the interpreter's own strings, where it has them
/// (each distribution sets its own); else the usual ones.
fn built_in(ctx: &mut Ctx<'_>) -> Vec<String> {
    if let Some(dirs) = &ctx.elf.built_in {
        return dirs.clone();
    }
    let rules = rules(ctx);
    let read = interpreter(ctx)
        .and_then(|i| ctx.loaded.get(i)?.as_ref())
        .and_then(|l| strings_of_directories(l.data(), rules));
    let dirs = read.unwrap_or_else(|| usual_dirs(ctx, rules));
    ctx.elf.built_in = Some(dirs.clone());
    dirs
}

/// The library directories in `data`, a loader's: glibc's are strings one
/// after another, each ending with a slash; musl's are one, with colons.
fn strings_of_directories(data: &[u8], rules: Rules) -> Option<Vec<String>> {
    let is_dir = |s: &[u8]| {
        s.starts_with(b"/")
            && s.windows(3).any(|w| w == b"lib")
            && s.iter().all(u8::is_ascii_graphic)
    };
    let text = |s: &[u8]| String::from_utf8_lossy(s).into_owned();
    match rules {
        Rules::Glibc => {
            let mut run: Vec<&[u8]> = Vec::new();
            for s in data.split(|&b| b == 0) {
                if s.len() > 4 && s.ends_with(b"/") && is_dir(s) && run.len() < 64 {
                    run.push(s);
                    continue;
                }
                // (`/lib` and `/usr/lib`, or the like: two at least.)
                if run.len() >= 2 {
                    break;
                }
                run.clear();
            }
            (run.len() >= 2).then(|| {
                run.iter()
                    .map(|s| text(s).trim_end_matches('/').to_string())
                    .collect()
            })
        }
        Rules::Musl => data
            .split(|&b| b == 0)
            .find(|s| s.contains(&b':') && s.split(|&b| b == b':').all(is_dir))
            .map(|s| text(s).split(':').map(str::to_string).collect()),
        Rules::Bionic => None,
    }
}

/// The usual default directories: glibc's as Debian and as others build it
/// (multiarch, `lib64` for 64-bit objects, `lib`); musl's; Android's.
fn usual_dirs(ctx: &Ctx<'_>, rules: Rules) -> Vec<String> {
    let arch = ctx.search.arch.as_ref();
    let wide = arch.and_then(crate::search::Arch::elf_wide) == Some(true);
    let mut dirs: Vec<String> = Vec::new();
    match rules {
        Rules::Musl => {
            return ["/lib", "/usr/local/lib", "/usr/lib"]
                .map(str::to_string)
                .to_vec();
        }
        Rules::Bionic => {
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
        }
        Rules::Glibc => {
            let big = arch.is_some_and(crate::search::Arch::big_endian);
            let triple = match arch.map(|a| a.name.as_str()) {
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
    }
    dirs
}

/// The processor levels `glibc-hwcaps` directories are for (ld.so's
/// manual page), of each machine that has any, the lowest first.
const LEVELS: &[&[&str]] = &[
    &["x86-64-v2", "x86-64-v3", "x86-64-v4"],
    &["power9", "power10"],
    &["z13", "z14", "z15", "z16"],
];

/// The levels the processor asked for has, the highest first.
fn levels(ctx: &Ctx<'_>) -> Vec<&'static str> {
    let Some(cpu) = ctx.options.cpu.as_deref() else {
        return Vec::new();
    };
    LEVELS
        .iter()
        .find_map(|names| {
            let at = names.iter().position(|n| *n == cpu)?;
            Some(names[..=at].iter().rev().copied().collect())
        })
        .unwrap_or_default()
}

/// Whether `cpu` names a processor level this knows.
pub(crate) fn is_level(cpu: &str) -> bool {
    LEVELS.iter().any(|names| names.contains(&cpu))
}

/// Every level's name.
pub(crate) fn level_names() -> impl Iterator<Item = &'static str> {
    LEVELS.iter().flat_map(|names| names.iter().copied())
}

/// The module `name` is already loaded as, as the loader finds one again
/// before it looks for a file.
pub(crate) fn already(
    ctx: &mut Ctx<'_>,
    loader: usize,
    name: &str,
    kind: DepKind,
) -> Option<usize> {
    if matches!(kind, DepKind::Interpreter | DepKind::Audit) || name.contains('/') {
        return None;
    }
    if rules(ctx) == Rules::Musl {
        // (musl's loader is its C library, by any of these names.)
        let own = ["c", "pthread", "rt", "m", "dl", "util", "xnet"];
        let is_own = name
            .strip_prefix("lib")
            .and_then(|n| n.split_once('.'))
            .is_some_and(|(n, _)| own.contains(&n));
        if is_own && let Some(i) = interpreter(ctx) {
            return Some(i);
        }
        return ctx.elf.names.get(name).copied();
    }
    let name = if name.contains('$') {
        expand_name(ctx, loader, name)
    } else {
        name.to_string()
    };
    ctx.elf.names.get(&name).copied()
}

/// Records the names module `m`, just loaded by `name`, is found again by.
pub(crate) fn loaded(ctx: &mut Ctx<'_>, m: usize, name: &str, kind: DepKind) {
    // (An audit library is loaded apart, for the loader's own use.)
    if kind == DepKind::Audit {
        return;
    }
    if rules(ctx) != Rules::Musl
        && let Some(soname) = file(ctx, m).and_then(|f| f.dynamic.soname.clone())
    {
        ctx.elf.names.entry(soname).or_insert(m);
    }
    if !name.contains('/') {
        ctx.elf.names.entry(name.to_string()).or_insert(m);
    }
}

/// A plain name, its `$LIB` and the like replaced.
fn expand_name(ctx: &mut Ctx<'_>, m: usize, name: &str) -> String {
    match expand(ctx, m, name) {
        Some(p) if name.starts_with("$ORIGIN") || name.starts_with("${ORIGIN}") => {
            p.to_string_lossy().into_owned()
        }
        _ => name.to_string(),
    }
}

/// Where a library may be.
enum Place {
    Directory(PathBuf, Found),
    Cache,
    /// Loaded already.
    Loaded,
}

impl Place {
    /// The step of a search it is of.
    fn step(&self) -> Step {
        match self {
            Place::Directory(_, Found::Rpath) => Step::Rpath,
            Place::Directory(_, Found::Runpath) => Step::Runpath,
            Place::Directory(_, Found::SearchDir) => Step::Given,
            Place::Directory(_, Found::DefaultDir) => Step::BuiltIn,
            Place::Directory(..) | Place::Cache => Step::Cache,
            Place::Loaded => Step::Loaded,
        }
    }
}

/// Where a library `m` needs is looked for, in order: by its C library's
/// rules, or as the order given has them.
fn places(ctx: &mut Ctx<'_>, m: usize) -> Vec<Place> {
    let mut own = match rules(ctx) {
        Rules::Musl => musl_places(ctx, m),
        Rules::Glibc | Rules::Bionic => glibc_places(ctx, m),
    };
    if ctx.options.order.is_none() {
        // (What is loaded already was asked for first: see `already`.)
        return own;
    }
    own.insert(0, Place::Loaded);
    let mut steps: Vec<Step> = Vec::new();
    for place in &own {
        if !steps.contains(&place.step()) {
            steps.push(place.step());
        }
    }
    let mut out = Vec::new();
    for taken in ctx.steps(&steps) {
        match taken {
            Taken::Directory(d) => out.push(Place::Directory(d, Found::OrderDir)),
            Taken::Own(step) => {
                let (these, rest) = own.into_iter().partition(|p| p.step() == step);
                out.extend::<Vec<Place>>(these);
                own = rest;
            }
        }
    }
    out
}

/// Where the program's needed libraries were looked for.
pub(crate) fn searched(ctx: &mut Ctx<'_>) -> Vec<Searched> {
    let cache = rooted(ctx, "/etc/ld.so.cache");
    let mut out: Vec<Searched> = Vec::new();
    let mut add = |step: Option<Step>, directory: Option<PathBuf>| {
        let last = out.last_mut().filter(|s| s.step == step && step.is_some());
        match last {
            Some(last) => last.directories.extend(directory),
            None => out.push(Searched {
                step,
                directories: directory.into_iter().collect(),
            }),
        }
    };
    if ctx.options.order.is_none() {
        add(Some(Step::Loaded), None);
    }
    for place in places(ctx, 0) {
        let step = Some(place.step());
        match place {
            Place::Directory(d, Found::OrderDir) => add(None, Some(d)),
            Place::Directory(d, _) => add(step, Some(d)),
            Place::Cache => add(step, cache.clone()),
            Place::Loaded => add(step, None),
        }
    }
    out
}

/// The run paths `m`'s libraries are looked for in, by glibc's rules:
/// `DT_RPATH`s, and `m`'s own `DT_RUNPATH`.
fn run_paths(ctx: &mut Ctx<'_>, m: usize) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let runpath = file(ctx, m)
        .map(|f| f.dynamic.runpath.clone())
        .unwrap_or_default();
    let mut rpaths = Vec::new();
    // DT_RPATH: the loader's, then its loaders' (but none if the loader has
    // a DT_RUNPATH; and none of an object that has one).
    if runpath.is_empty() {
        for o in loaders(ctx, m) {
            let own = file(ctx, o)
                .map(|f| &f.dynamic)
                .filter(|d| d.runpath.is_empty())
                .map(|d| d.rpath.clone())
                .unwrap_or_default();
            rpaths.extend(own.iter().filter_map(|r| expand(ctx, o, r)));
        }
        // (Last, the program's, where it isn't the root.)
        if let Some(p) = ctx.elf.program.take() {
            if p.dynamic.runpath.is_empty() {
                let own = p.dynamic.rpath.iter();
                rpaths.extend(own.filter_map(|r| expand_from(ctx, p.origin.as_deref(), r)));
            }
            ctx.elf.program = Some(p);
        }
    }
    let runpaths = runpath.iter().filter_map(|r| expand(ctx, m, r)).collect();
    (rpaths, runpaths)
}

/// Module `m`, what loaded it, and so on to the program.
fn loaders(ctx: &Ctx<'_>, m: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut at = Some(m);
    while let Some(o) = at
        && out.len() < 64
    {
        out.push(o);
        at = ctx.parent.get(o).copied().flatten();
    }
    out
}

/// Where glibc looks for a library `m` needs, in order.
fn glibc_places(ctx: &mut Ctx<'_>, m: usize) -> Vec<Place> {
    let (rpaths, runpaths) = run_paths(ctx, m);
    let place = |how: Found| move |d: PathBuf| Place::Directory(d, how);
    let mut out: Vec<Place> = rpaths.into_iter().map(place(Found::Rpath)).collect();
    out.extend(
        ctx.options
            .dirs
            .iter()
            .cloned()
            .map(place(Found::SearchDir)),
    );
    out.extend(runpaths.into_iter().map(place(Found::Runpath)));
    if cache(ctx).is_some() {
        out.push(Place::Cache);
    } else {
        out.extend(ld_so_conf(ctx).into_iter().map(place(Found::LdSoConf)));
    }
    if !file(ctx, m).is_some_and(|f| f.dynamic.no_defaults) {
        let dirs = built_in(ctx);
        out.extend(
            dirs.iter()
                .filter_map(|d| rooted(ctx, d))
                .map(place(Found::DefaultDir)),
        );
    }
    out
}

/// Where musl looks for a library `m` needs, in order.
fn musl_places(ctx: &mut Ctx<'_>, m: usize) -> Vec<Place> {
    let place = |how: Found| move |d: PathBuf| Place::Directory(d, how);
    let mut out: Vec<Place> = ctx
        .options
        .dirs
        .iter()
        .cloned()
        .map(place(Found::SearchDir))
        .collect();
    let program = ctx.elf.program.take();
    let objects: Vec<(Option<PathBuf>, Dynamic)> = loaders(ctx, m)
        .into_iter()
        .filter_map(|o| Some((origin(ctx, o), file(ctx, o)?.dynamic.clone())))
        .chain(
            program
                .iter()
                .map(|p| (p.origin.clone(), p.dynamic.clone())),
        )
        .collect();
    ctx.elf.program = program;
    for (origin, d) in &objects {
        // (Either tag, alike.)
        let (path, how) = if d.runpath.is_empty() {
            (d.rpath.clone(), Found::Rpath)
        } else {
            (d.runpath.clone(), Found::Runpath)
        };
        // (One with a token it doesn't know is no path at all.)
        let known = |r: &String| {
            !r.replace("${ORIGIN}", "")
                .replace("$ORIGIN", "")
                .contains('$')
        };
        if path.iter().all(known) {
            out.extend(
                path.iter()
                    .filter(|r| !r.is_empty())
                    .filter_map(|r| expand_from(ctx, origin.as_deref(), r))
                    .map(place(how)),
            );
        }
    }
    // Its own file of directories, else those built in.
    let program = ctx.elf.program.as_ref();
    let named = file(ctx, 0)
        .and_then(|f| f.dynamic.interp.clone())
        .or_else(|| program?.dynamic.interp.clone())
        .and_then(|i| {
            let name = i.rsplit('/').next()?;
            let machine = name.strip_prefix("ld-musl-")?.strip_suffix(".so.1")?;
            let prefix = i.strip_suffix(name)?.strip_suffix("/lib/")?;
            rooted(ctx, &format!("{prefix}/etc/ld-musl-{machine}.path"))
        })
        .and_then(|p| read_text(ctx, &p));
    let dirs = match named {
        Some(text) => text
            .split([':', '\n'])
            .filter(|d| !d.is_empty())
            .take(MAX_DIRS)
            .map(str::to_string)
            .collect(),
        None => built_in(ctx),
    };
    out.extend(
        dirs.iter()
            .filter_map(|d| rooted(ctx, d))
            .map(place(Found::DefaultDir)),
    );
    out
}

/// What became of one candidate file.
enum Tried {
    /// It is the library.
    Library(Box<Loaded>),
    /// The search goes on.
    Next,
    /// The search ends there, without one.
    Stop(Status),
}

/// A search under way: the paths tried, and the first file that was there
/// but not one to load.
#[derive(Default)]
struct Attempt {
    tried: Vec<PathBuf>,
    other: Option<Status>,
}

impl Attempt {
    fn open(&mut self, ctx: &Ctx<'_>, rules: Rules, path: &Path) -> Tried {
        if self.tried.iter().any(|t| t == path) {
            return Tried::Next;
        }
        let rejected = match ctx.search.open(&ctx.linked(path)) {
            Ok(loaded) => return Tried::Library(Box::new(loaded)),
            Err(r) => r,
        };
        self.tried.push(path.to_path_buf());
        let path = path.to_path_buf();
        match rejected {
            Reject::Absent => Tried::Next,
            Reject::WrongArch(arch) => {
                let status = Status::WrongArch { path, arch };
                // (musl doesn't look: it loads it, and goes wrong.)
                if rules == Rules::Musl {
                    return Tried::Stop(status);
                }
                self.other.get_or_insert(status);
                Tried::Next
            }
            Reject::Unreadable(why) => {
                self.other.get_or_insert(Status::Unreadable { path, why });
                Tried::Next
            }
            Reject::NotAnImage(why) => Tried::Stop(Status::Unreadable {
                path,
                why: format!("{why}: the loader stops there"),
            }),
        }
    }
}

/// Where `name` is, as `loader` loads it.
pub(crate) fn resolve(ctx: &mut Ctx<'_>, loader: usize, name: &str, kind: DepKind) -> Resolved {
    if name.is_empty() || name.contains('\0') {
        return Resolved::Other(Status::Missing { tried: Vec::new() });
    }
    let rules = rules(ctx);
    let mut attempt = Attempt::default();
    if kind == DepKind::RunTime && name.contains('/') && !name.starts_with(['/', '$']) {
        return Resolved::Other(Status::Unknown {
            why: "it is named by a path from the current directory, which is the process's".into(),
        });
    }
    // A path: as named (an absolute one under the system root).
    if kind == DepKind::Interpreter || name.contains('/') {
        let path = if rules == Rules::Musl || kind == DepKind::Interpreter {
            if name.starts_with('/') {
                rooted(ctx, name)
            } else {
                Some(ctx.root_dir.join(name))
            }
        } else {
            expand(ctx, loader, name)
        };
        let Some(path) = path else {
            return Resolved::Other(Status::Unsearched);
        };
        return match attempt.open(ctx, rules, &path) {
            Tried::Library(loaded) => Resolved::File {
                path,
                how: Found::Path,
                loaded: *loaded,
            },
            Tried::Stop(status) => Resolved::Other(status),
            Tried::Next => Resolved::Other(attempt.other.unwrap_or(Status::Missing {
                tried: attempt.tried,
            })),
        };
    }
    let places = places(ctx, loader);
    let levels = match rules {
        Rules::Glibc => levels(ctx),
        Rules::Musl | Rules::Bionic => Vec::new(),
    };
    for place in places {
        let candidates: Vec<(PathBuf, Found)> = match place {
            Place::Directory(dir, how) => levels
                .iter()
                .map(|l| (dir.join("glibc-hwcaps").join(l).join(name), how))
                .chain([(dir.join(name), how)])
                .collect(),
            Place::Cache => in_cache(ctx, loader, name, &levels)
                .map(|p| (p, Found::Cache))
                .into_iter()
                .collect(),
            Place::Loaded => {
                if let Some(m) = already(ctx, loader, name, kind) {
                    return Resolved::Module(m);
                }
                continue;
            }
        };
        for (path, how) in candidates {
            match attempt.open(ctx, rules, &path) {
                Tried::Library(loaded) => {
                    if how == Found::LdSoConf {
                        ctx.note(
                            "the system root has no /etc/ld.so.cache: what is in ld.so.conf's \
                             directories is found only once ldconfig has been run"
                                .into(),
                        );
                    }
                    return Resolved::File {
                        path,
                        how,
                        loaded: *loaded,
                    };
                }
                Tried::Stop(status) => return Resolved::Other(status),
                Tried::Next => {}
            }
        }
    }
    Resolved::Other(attempt.other.unwrap_or(if ctx.sysroot.is_none() {
        Status::Unsearched
    } else {
        Status::Missing {
            tried: attempt.tried,
        }
    }))
}

/// The file the cache has for `name`, for the highest of `levels` it has
/// one of. (Only that one: if it is gone, the loader goes on to the
/// default directories, not to the cache's next.)
fn in_cache(ctx: &mut Ctx<'_>, loader: usize, name: &str, levels: &[&str]) -> Option<PathBuf> {
    let all = cache(ctx)?;
    // (The kind of what this program can load: the first of the cache that
    // it can.)
    let mut kinds: Vec<u32> = Vec::new();
    let mut own = None;
    for l in &all {
        if kinds.contains(&l.kind) {
            continue;
        }
        let Some(path) = rooted(ctx, &l.path) else {
            continue;
        };
        match ctx.search.open(&ctx.linked(&path)) {
            Ok(_) => {
                own = Some(l.kind);
                break;
            }
            // (A file gone says nothing of its kind.)
            Err(Reject::Absent) => {}
            Err(_) => kinds.push(l.kind),
        }
    }
    let own = own?;
    let defaults: Vec<String> = if file(ctx, loader).is_some_and(|f| f.dynamic.no_defaults) {
        built_in(ctx)
    } else {
        Vec::new()
    };
    let found: Vec<&Cached> = all
        .iter()
        .filter(|l| l.name == name && l.kind == own)
        .filter(|l| {
            !defaults
                .iter()
                .any(|d| l.path.rsplit_once('/').is_some_and(|(dir, _)| dir == d))
        })
        .collect();
    let best = levels
        .iter()
        .find_map(|level| found.iter().find(|l| l.level.as_deref() == Some(*level)))
        .or_else(|| found.iter().find(|l| l.level.is_none()))?;
    rooted(ctx, &best.path)
}

/// The files a processor of a higher level would load instead of module
/// `m`, found in `dir` or by the cache: (the level, the file).
pub(crate) fn for_other_processors(ctx: &mut Ctx<'_>, m: usize) -> Vec<(String, PathBuf)> {
    if rules(ctx) != Rules::Glibc {
        return Vec::new();
    }
    let Status::Found { path, how } = ctx.graph.modules[m].status.clone() else {
        return Vec::new();
    };
    if matches!(how, Found::Root | Found::Path) {
        return Vec::new();
    }
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Vec::new();
    };
    let have = levels(ctx).len();
    let hwcaps = dir.join("glibc-hwcaps");
    if !hwcaps.is_dir() {
        return Vec::new();
    }
    LEVELS
        .iter()
        .flat_map(|names| names.iter().skip(have))
        .map(|level| ((*level).to_string(), hwcaps.join(level).join(name)))
        .filter(|(_, p)| ctx.search.open(&ctx.linked(p)).is_ok())
        .collect()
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

/// Which modules use what symbols of module `target`'s: those that need one
/// that no module loaded before it defines.
pub(crate) fn users(ctx: &Ctx<'_>, target: usize) -> Vec<(usize, String)> {
    let read = |m: usize| ctx.loaded.get(m)?.as_ref().and_then(symbols_of);
    let order = crate::process::startup(&ctx.graph);
    let Some(own) = read(target) else {
        return Vec::new();
    };
    let before: Vec<&Symbols> = order
        .iter()
        .take_while(|&&m| m != target)
        .filter_map(|&m| read(m))
        .collect();
    let mut out = Vec::new();
    for &m in &order {
        for (name, version, _) in read(m).into_iter().flat_map(|s| &s.undefined) {
            let version = version.as_deref();
            if m != target
                && defines(own, name, version)
                && !before.iter().any(|s| defines(s, name, version))
            {
                out.push((m, name.clone()));
            }
        }
    }
    out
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
    let suppressed = versions(ctx);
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
            // (A version said missing already.)
            if *weak
                || version
                    .as_ref()
                    .is_some_and(|v| suppressed.contains(&(m, v.clone())))
            {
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

/// Checks what module `first`, and those after it, need of the others:
/// loaded by name as the program runs, or by what is.
pub(crate) fn check_loaded_later(ctx: &mut Ctx<'_>, first: usize) {
    let count = ctx.graph.modules.len();
    for m in first..count {
        // (What it finds its symbols in: what the program started with, and
        // what it loads itself.)
        let mut scope: Vec<usize> = ctx.started.iter().copied().collect();
        let mut seen = ctx.started.clone();
        let mut queue = std::collections::VecDeque::from([m]);
        seen.insert(m);
        while let Some(o) = queue.pop_front() {
            scope.push(o);
            let deps = ctx.graph.modules[o].deps.iter();
            let deps = deps.filter(|d| !d.kind.later()).map(|d| d.module);
            queue.extend(deps.filter(|d| seen.insert(*d)));
        }
        scope.sort_unstable();
        let all: Vec<Option<&Symbols>> = scope
            .iter()
            .map(|&o| ctx.loaded[o].as_ref().and_then(symbols_of))
            .collect();
        // (Loaded by another library, it finds that one's too: not known
        // here to be missing.)
        let told = scope.iter().zip(&all).all(|(_, s)| s.is_some())
            && ctx.parent[m].is_none_or(|p| ctx.started.contains(&p));
        let Some(own) = ctx.loaded[m].as_ref().and_then(symbols_of) else {
            continue;
        };
        let mut found = Vec::new();
        let mut missing = Vec::new();
        for (name, version, weak) in &own.undefined {
            let import = |status| Import {
                name: Some(name.clone()),
                ordinal: None,
                version: version.clone(),
                weak: *weak,
                status,
            };
            let version = version.as_deref();
            let of = |d: &crate::Dep| {
                d.kind == DepKind::Needed
                    && ctx.loaded[d.module]
                        .as_ref()
                        .and_then(symbols_of)
                        .is_some_and(|s| defines(s, name, version))
            };
            if let Some(d) = ctx.graph.modules[m].deps.iter().position(of) {
                found.push((d, import(ImportStatus::Found)));
            } else if told
                && !weak
                && !scope
                    .iter()
                    .zip(&all)
                    .any(|(&o, s)| o != m && s.is_some_and(|s| defines(s, name, version)))
            {
                missing.push(import(ImportStatus::Missing));
            }
        }
        let module = &mut ctx.graph.modules[m];
        for (d, import) in found {
            module.deps[d].imports.push(import);
        }
        module.unresolved = missing;
    }
}

/// How many symbols module `m` exports.
pub(crate) fn exports_count(ctx: &Ctx<'_>, m: usize) -> usize {
    let symbols = ctx.loaded.get(m).and_then(|l| symbols_of(l.as_ref()?));
    symbols.map_or(0, |s| s.defined.len())
}

/// Whether module `m` defines `symbol`; `None` if it wasn't read.
pub(crate) fn has_symbol(ctx: &Ctx<'_>, m: usize, symbol: &str) -> Option<bool> {
    let symbols = ctx.loaded.get(m)?.as_ref().and_then(symbols_of)?;
    Some(defines(symbols, symbol, None))
}

/// Checks the versions each object needs of its libraries against those
/// they define, as glibc does before it runs anything (musl doesn't): the
/// (module, version) pairs missing.
fn versions(ctx: &mut Ctx<'_>) -> Vec<(usize, String)> {
    let mut missing = Vec::new();
    if rules(ctx) != Rules::Glibc {
        return missing;
    }
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    // What each defines: none, an object without versions.
    let defined: Vec<Vec<String>> = ctx
        .loaded
        .iter()
        .map(|l| {
            l.as_ref()
                .and_then(Loaded::image)
                .and_then(|i| {
                    Some(
                        i.elf_image()?
                            .version_definitions()
                            .iter()
                            .map(|d| text(d.name))
                            .collect(),
                    )
                })
                .unwrap_or_default()
        })
        .collect();
    let mut problems = Vec::new();
    for m in 0..ctx.graph.modules.len() {
        let Some(image) = ctx.loaded[m].as_ref().and_then(Loaded::image) else {
            continue;
        };
        let Some(image) = image.elf_image() else {
            continue;
        };
        let needs = image.version_needs();
        for need in &needs {
            let file = text(need.file);
            let Some(&provider) = ctx.elf.names.get(&file) else {
                continue;
            };
            let name = |i: usize| ctx.graph.modules[i].name.clone();
            if defined[provider].is_empty() {
                problems.push(crate::Problem {
                    severity: crate::Severity::Warning,
                    module: m,
                    message: format!(
                        "{} needs versions of {file}, and {} has none: glibc warns, and takes \
                         its symbols as they are",
                        name(m),
                        name(provider)
                    ),
                });
                continue;
            }
            for v in &need.versions {
                let version = text(v.name);
                if defined[provider].contains(&version) {
                    continue;
                }
                let weak = v.flags & turbonop_elf_image::versions::VER_FLG_WEAK != 0;
                problems.push(crate::Problem {
                    severity: if weak {
                        crate::Severity::Warning
                    } else {
                        crate::Severity::Error
                    },
                    module: m,
                    message: format!(
                        "{} needs version {version} of {file}, which {} doesn't define",
                        name(m),
                        name(provider)
                    ),
                });
                missing.push((m, version));
            }
        }
        // Relative relocations packed (DT_RELR): glibc wants the object to
        // say so in what it needs of the C library.
        let libc = needs.iter().find(|n| n.file == b"libc.so.6");
        if let Some(libc) = libc
            && image.dynamic().iter().any(|d| d.tag == DynamicTag::RELR)
            && !libc.versions.iter().any(|v| v.name == RELR_VERSION)
        {
            problems.push(crate::Problem {
                severity: crate::Severity::Error,
                module: m,
                message: format!(
                    "{} has packed relocations (DT_RELR) but doesn't need {}, without which \
                     glibc refuses it",
                    ctx.graph.modules[m].name,
                    String::from_utf8_lossy(RELR_VERSION)
                ),
            });
        }
    }
    ctx.graph.problems.extend(problems);
    missing
}

/// The version an object with `DT_RELR` needs of glibc.
const RELR_VERSION: &[u8] = b"GLIBC_ABI_DT_RELR";
