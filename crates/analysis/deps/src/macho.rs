//! Mach-O: the dylibs an image links, found by install name,
//! `@executable_path`, `@loader_path`, and `@rpath`; and its binds against
//! the export tries of the libraries they name (and the libraries those
//! re-export).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use std::borrow::Cow;
use std::cell::OnceCell;

use turbonop_image::{AnyImage, ImageView, LibraryKind};
use turbonop_macho::{FileType, LoadCommandType};

use crate::order::{Searched, Step, Taken};
use crate::search::{Arch, Reject, directory_of};
use crate::{
    Ctx, DepKind, Found, Import, ImportStatus, Loaded, ModuleFile, Resolved, Status, Wanted,
};

/// What stands for the program's directory.
const EXECUTABLE_PATH: &str = "@executable_path";
/// Where a framework is looked for first, and another library.
const FRAMEWORK_PATH: &str = "DYLD_FRAMEWORK_PATH";
const LIBRARY_PATH: &str = "DYLD_LIBRARY_PATH";
/// Where they are looked for last.
const FALLBACK_FRAMEWORK_PATH: &str = "DYLD_FALLBACK_FRAMEWORK_PATH";
const FALLBACK_LIBRARY_PATH: &str = "DYLD_FALLBACK_LIBRARY_PATH";
/// What is loaded before what the program links.
const INSERT_LIBRARIES: &str = "DYLD_INSERT_LIBRARIES";
/// dyld's variables that count here, as its manual has them.
pub(crate) const VARIABLES: [&str; 5] = [
    FRAMEWORK_PATH,
    LIBRARY_PATH,
    FALLBACK_FRAMEWORK_PATH,
    FALLBACK_LIBRARY_PATH,
    INSERT_LIBRARIES,
];
/// How deep re-exports are followed.
const MAX_REEXPORT_DEPTH: usize = 8;

/// What the search reads of a Mach-O file, each when first asked for.
#[derive(Default)]
pub(crate) struct File {
    links: OnceCell<Links>,
    exports: OnceCell<Exports>,
}

/// The names a Mach-O image's exports trie exports, and how many entries
/// it has.
#[derive(Default)]
struct Exports {
    names: HashSet<Vec<u8>>,
    count: usize,
}

impl Exports {
    fn read(image: Option<&AnyImage<'_>>) -> Exports {
        // (An image's: a universal file's slice may be anything.)
        let list = image
            .filter(|i| i.macho_image().is_some())
            .map(ImageView::exports)
            .unwrap_or_default();
        Exports {
            count: list.len(),
            names: list
                .into_iter()
                .filter_map(|e| e.name.map(Cow::into_owned))
                .collect(),
        }
    }
}

/// Where a Mach-O file's libraries are looked for, and how it loads (none,
/// an object's).
#[derive(Default)]
struct Links {
    /// Its run paths (`LC_RPATH`).
    rpaths: Vec<String>,
    /// Whether it is an executable.
    executable: bool,
    /// The compatibility version of each library it links that it was linked
    /// with, in its order; and its own.
    needs: Vec<u32>,
    compatibility: Option<u32>,
    /// Whether it carries variables for dyld (`LC_DYLD_ENVIRONMENT`).
    environment: bool,
}

impl Links {
    fn read(image: Option<&AnyImage<'_>>) -> Links {
        let Some(macho) = image.and_then(AnyImage::macho_image) else {
            return Links::default();
        };
        Links {
            rpaths: macho
                .rpaths()
                .into_iter()
                .map(|r| String::from_utf8_lossy(r).into_owned())
                .collect(),
            executable: macho.header().filetype == FileType::EXECUTE,
            needs: macho
                .dylibs()
                .iter()
                .map(|d| d.compatibility_version)
                .collect(),
            compatibility: macho.own_dylib().map(|d| d.compatibility_version),
            environment: macho
                .load_commands()
                .iter()
                .any(|c| c.cmd == LoadCommandType::DYLD_ENVIRONMENT),
        }
    }
}

/// The program given for a library: its directory, and its run paths.
#[derive(Default)]
pub(crate) struct State {
    program: Option<(PathBuf, Vec<String>)>,
}

impl State {
    /// The state of a search, the program given read.
    pub fn new(ctx: &mut Ctx<'_>) -> Self {
        let Some(path) = &ctx.options.program else {
            return State::default();
        };
        let map = turbonop_mmap::Mmap::open_named(path).ok();
        let cputype = ctx.search.arch.as_ref().and_then(Arch::cputype);
        let links = map.as_ref().and_then(|m| {
            let found = crate::search::identify(m, cputype, ctx.options.slice)?;
            let image = AnyImage::parse(m.get(found.range)?).ok()?;
            Some(Links::read(Some(&image)))
        });
        match links {
            Some(l) if l.executable => State {
                program: Some((directory_of(path), l.rpaths)),
            },
            _ => {
                ctx.note(format!(
                    "{} isn't a Mach-O program for its architecture",
                    path.display()
                ));
                State::default()
            }
        }
    }
}

/// What `image` (a Mach-O image: none, of anything else) links: its
/// dylibs, each with the symbols bound from it, and its flat-namespace
/// binds (any library's).
fn binds(image: Option<&AnyImage<'_>>) -> (Vec<Wanted>, Vec<Import>) {
    let Some((image, macho)) = image.and_then(|i| Some((i, i.macho_image()?))) else {
        return (Vec::new(), Vec::new());
    };
    let libraries = image.libraries();
    let mut imports: Vec<Vec<Import>> = vec![Vec::new(); libraries.len()];
    let mut seen: Vec<HashSet<Vec<u8>>> = vec![HashSet::new(); libraries.len()];
    let mut flat = Vec::new();
    for f in macho.fixups() {
        let turbonop_macho_image::FixupKind::Bind {
            symbol,
            library,
            weak,
            ..
        } = f.kind
        else {
            continue;
        };
        let import = || Import {
            name: Some(String::from_utf8_lossy(symbol).into_owned()),
            ordinal: None,
            version: None,
            weak,
            status: ImportStatus::Unchecked,
        };
        // (Ordinals count the libraries from 1.)
        match usize::try_from(library) {
            Ok(k) if k >= 1 && k <= libraries.len() => {
                if seen[k - 1].insert(symbol.to_vec()) {
                    imports[k - 1].push(import());
                }
            }
            // The flat namespace: any library's.
            _ if library == -2 => flat.push(import()),
            _ => {}
        }
    }
    let wanted = libraries
        .iter()
        .zip(imports)
        .map(|(l, imports)| Wanted {
            name: String::from_utf8_lossy(l.name).into_owned(),
            kind: match l.kind {
                LibraryKind::Weak => DepKind::WeakDylib,
                LibraryKind::Reexport => DepKind::ReexportDylib,
                LibraryKind::Lazy => DepKind::LazyDylib,
                LibraryKind::Upward => DepKind::UpwardDylib,
                // (PE's and WebAssembly's kinds aren't a Mach-O image's.)
                LibraryKind::Needed | LibraryKind::DelayLoad | LibraryKind::ImportModule => {
                    DepKind::Dylib
                }
            },
            imports,
        })
        .collect();
    (wanted, flat)
}

/// What module `m` links, if it was read (read now, if it wasn't yet).
fn file<'c>(ctx: &'c Ctx<'_>, m: usize) -> Option<&'c Links> {
    let loaded = ctx.loaded.get(m)?.as_ref()?;
    match &loaded.file {
        ModuleFile::MachO(f) => Some(f.links.get_or_init(|| Links::read(loaded.image().as_ref()))),
        ModuleFile::Pe | ModuleFile::Elf(_) | ModuleFile::Wasm => None,
    }
}

/// Module `m`'s exports, if it was read (read now, if they weren't yet).
fn exports<'c>(ctx: &'c Ctx<'_>, m: usize) -> Option<&'c Exports> {
    let loaded = ctx.loaded.get(m)?.as_ref()?;
    match &loaded.file {
        ModuleFile::MachO(f) => Some(
            f.exports
                .get_or_init(|| Exports::read(loaded.image().as_ref())),
        ),
        ModuleFile::Pe | ModuleFile::Elf(_) | ModuleFile::Wasm => None,
    }
}

pub(crate) fn is_executable(ctx: &Ctx<'_>, m: usize) -> bool {
    file(ctx, m).is_some_and(|f| f.executable)
}

/// What module `m` links: its dylibs, each with the symbols bound from it.
pub(crate) fn wanted(ctx: &mut Ctx<'_>, m: usize) -> Vec<Wanted> {
    let (out, flat) = binds(ctx.loaded[m].as_ref().and_then(Loaded::image).as_ref());
    ctx.graph.modules[m].unresolved = flat;
    if m != 0 {
        return out;
    }
    if file(ctx, 0).is_some_and(|f| f.executable && f.environment) {
        ctx.note(
            "the program carries variables for dyld (LC_DYLD_ENVIRONMENT), which weren't looked \
             at: some of its libraries may be found elsewhere"
                .into(),
        );
    }
    if !ctx.options.environment.is_empty() {
        ctx.note(
            "searched with the environment given: dyld ignores it for a program that System \
             Integrity Protection protects, or whose signature doesn't let it"
                .into(),
        );
    }
    let inserted = values(ctx, INSERT_LIBRARIES)
        .into_iter()
        .map(|name| Wanted {
            name,
            kind: DepKind::Preload,
            imports: Vec::new(),
        });
    inserted.chain(out).collect()
}

/// What the variable `name` of the environment given lists.
fn values(ctx: &Ctx<'_>, name: &str) -> Vec<String> {
    let given = ctx.options.environment.iter().filter(|(n, _)| n == name);
    given
        .flat_map(|(_, value)| value.split(':'))
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .collect()
}

/// The directories it lists.
fn listed(ctx: &Ctx<'_>, name: &str) -> Vec<PathBuf> {
    let values = values(ctx, name).into_iter();
    values
        .filter_map(|v| Some(expand(ctx, None, &v)?.0))
        .collect()
}

/// Where `name` is in the directories of two variables: a framework in
/// those of the one, then any by its file's name in those of the other.
fn by_environment(ctx: &Ctx<'_>, frameworks: &str, libraries: &str, name: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(part) = framework_part(name) {
        out.extend(listed(ctx, frameworks).iter().map(|d| d.join(part)));
    }
    if let Some(file) = name.rsplit('/').next().filter(|f| !f.is_empty()) {
        out.extend(listed(ctx, libraries).iter().map(|d| d.join(file)));
    }
    out
}

/// The directory of module `m`'s file.
fn dir_of(ctx: &Ctx<'_>, m: usize) -> Option<PathBuf> {
    ctx.graph.modules[m]
        .status
        .path()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

/// The program's directory; `None` for a library whose program isn't given.
fn program_dir(ctx: &Ctx<'_>) -> Option<PathBuf> {
    match &ctx.macho.program {
        Some((dir, _)) => Some(dir.clone()),
        None if is_executable(ctx, 0) => dir_of(ctx, 0),
        None => None,
    }
}

/// `path` with `@executable_path` and `@loader_path` (`of`: the directory of
/// the image whose run path or name it is) put for, an absolute one under
/// the system root.
fn expand(ctx: &Ctx<'_>, of: Option<&Path>, path: &str) -> Option<(PathBuf, Found)> {
    if let Some(rest) = path.strip_prefix(EXECUTABLE_PATH) {
        return Some((
            program_dir(ctx)?.join(rest.trim_start_matches('/')),
            Found::ExecutablePath,
        ));
    }
    if let Some(rest) = path.strip_prefix("@loader_path") {
        return Some((of?.join(rest.trim_start_matches('/')), Found::LoaderPath));
    }
    if path.starts_with('@') {
        return None;
    }
    if path.starts_with('/') {
        let root = ctx.sysroot.as_ref()?;
        return Some((root.join(path.trim_start_matches('/')), Found::Path));
    }
    Some((ctx.root_dir.join(path), Found::Path))
}

/// Whether an install name is a system library's (macOS 11 and later keep
/// those only in the dyld shared cache).
pub(crate) fn is_system(name: &str) -> bool {
    name.starts_with("/usr/lib/") || name.starts_with("/System/Library/")
}

/// The file dyld's own fallback directories have for `name`, if any: by its
/// documentation, it looks there by default for some programs only (those
/// built before the fall of 2023), and how it tells isn't said.
fn fallback(ctx: &Ctx<'_>, name: &str) -> Option<PathBuf> {
    let root = ctx.sysroot.as_ref()?;
    // (A framework's: from its own directory on.)
    let path = match framework_part(name) {
        Some(part) => root.join("Library/Frameworks").join(part),
        None => root.join("usr/local/lib").join(name.rsplit('/').next()?),
    };
    ctx.search.open(&path).is_ok().then_some(path)
}

/// The steps of dyld's search, as this knows it.
fn steps(ctx: &Ctx<'_>) -> Vec<Taken> {
    let own = [Step::Environment, Step::InstallName, Step::Given];
    let set = [FRAMEWORK_PATH, LIBRARY_PATH]
        .iter()
        .any(|v| !values(ctx, v).is_empty());
    ctx.steps(if set { &own } else { &own[1..] })
}

/// Where the image's libraries were looked for: by their install names' run
/// paths, then in the directories given.
pub(crate) fn searched(ctx: &Ctx<'_>) -> Vec<Searched> {
    let mut rpaths = Vec::new();
    if let Some(f) = file(ctx, 0) {
        let of = dir_of(ctx, 0);
        rpaths.extend(
            f.rpaths
                .iter()
                .filter_map(|r| Some(expand(ctx, of.as_deref(), r)?.0)),
        );
    }
    if let Some((dir, paths)) = &ctx.macho.program {
        rpaths.extend(
            paths
                .iter()
                .filter_map(|r| Some(expand(ctx, Some(dir), r)?.0)),
        );
    }
    let steps = steps(ctx).into_iter();
    let both = |a: &str, b: &str| [listed(ctx, a), listed(ctx, b)].concat();
    steps
        .map(|taken| match taken {
            Taken::Directory(d) => Searched {
                step: None,
                directories: vec![d],
            },
            Taken::Own(step) => Searched {
                step: Some(step),
                directories: match step {
                    Step::Environment => both(FRAMEWORK_PATH, LIBRARY_PATH),
                    Step::InstallName => rpaths.clone(),
                    _ => [
                        ctx.options.dirs.clone(),
                        both(FALLBACK_FRAMEWORK_PATH, FALLBACK_LIBRARY_PATH),
                    ]
                    .concat(),
                },
            },
        })
        .collect()
}

/// The path of the library `name` below a directory of a search order's, as
/// `DYLD_FRAMEWORK_PATH` and `DYLD_LIBRARY_PATH` have it: a framework's from
/// its own directory on, another's its file's name.
fn below(directory: &Path, name: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(framework) = framework_part(name) {
        out.push(directory.join(framework));
    }
    if let Some(file) = name.rsplit('/').next().filter(|f| !f.is_empty()) {
        out.push(directory.join(file));
    }
    out
}

/// The part of `name` from its framework's directory on, if it is one's.
fn framework_part(name: &str) -> Option<&str> {
    let mut at = name.len();
    for part in name.rsplit('/') {
        at -= part.len();
        if part.ends_with(".framework") && at + part.len() < name.len() {
            return name.get(at..);
        }
        at = at.saturating_sub(1);
    }
    None
}

/// Where `name` (an install name) is, as `loader` loads it.
pub(crate) fn resolve(ctx: &mut Ctx<'_>, loader: usize, name: &str, kind: DepKind) -> Resolved {
    if name.is_empty() || name.contains('\0') {
        return Resolved::Other(Status::Missing { tried: Vec::new() });
    }
    let mut candidates: Vec<(PathBuf, Found)> = Vec::new();
    // (Whether a name or a run path is by a program that isn't given.)
    let mut by_program = name.starts_with(EXECUTABLE_PATH);
    // (dlopen looks for a name without a path in the run paths, then in the
    // current directory; and a path that isn't from the root is from there.)
    let leaf = kind == DepKind::RunTime && !name.contains('/');
    if kind == DepKind::RunTime && !leaf && !name.starts_with(['/', '@']) {
        return Resolved::Other(Status::Unknown {
            why: "it is named by a path from the current directory, which is the process's".into(),
        });
    }
    let rest = name.strip_prefix("@rpath/").or(leaf.then_some(name));
    if let Some(rest) = rest {
        // The loader's run paths, then its loaders'.
        let mut at = Some(loader);
        let mut steps = 0;
        while let Some(o) = at {
            if let Some(f) = file(ctx, o) {
                let of = dir_of(ctx, o);
                for r in &f.rpaths {
                    by_program |= r.starts_with(EXECUTABLE_PATH);
                    if let Some((dir, _)) = expand(ctx, of.as_deref(), r) {
                        candidates.push((dir.join(rest), Found::Rpath));
                    }
                }
            }
            at = ctx.parent[o];
            steps += 1;
            if steps > 64 {
                break;
            }
        }
        // (Last, the program's, where it isn't the root.)
        if let Some((dir, rpaths)) = &ctx.macho.program {
            for r in rpaths {
                if let Some((dir, _)) = expand(ctx, Some(dir), r) {
                    candidates.push((dir.join(rest), Found::Rpath));
                }
            }
        }
    } else if let Some(c) = expand(ctx, dir_of(ctx, loader).as_deref(), name) {
        candidates.push(c);
    }
    let mut own = candidates;
    let mut candidates = Vec::new();
    for taken in steps(ctx) {
        match taken {
            Taken::Directory(d) => {
                let found = below(&d, name).into_iter();
                candidates.extend(found.map(|p| (p, Found::OrderDir)));
            }
            Taken::Own(Step::Environment) => {
                let found = by_environment(ctx, FRAMEWORK_PATH, LIBRARY_PATH, name);
                candidates.extend(found.into_iter().map(|p| (p, Found::Environment)));
            }
            Taken::Own(Step::InstallName) => candidates.append(&mut own),
            // The directories given, by the file's name (as
            // DYLD_FALLBACK_LIBRARY_PATH).
            Taken::Own(_) => {
                if let Some(file) = name.rsplit('/').next().filter(|f| !f.is_empty()) {
                    let given = ctx.options.dirs.iter();
                    candidates.extend(given.map(|d| (d.join(file), Found::SearchDir)));
                }
                let found =
                    by_environment(ctx, FALLBACK_FRAMEWORK_PATH, FALLBACK_LIBRARY_PATH, name);
                candidates.extend(found.into_iter().map(|p| (p, Found::SearchDir)));
            }
        }
    }
    let mut tried = Vec::new();
    let mut other = None;
    for (path, how) in candidates {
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
            // (dyld goes on to the next run path until one loads.)
            Err(Reject::Unreadable(why) | Reject::NotAnImage(why)) => {
                other.get_or_insert(Status::Unreadable {
                    path: path.clone(),
                    why,
                });
            }
        }
        tried.push(path);
    }
    if let Some(o) = other {
        return Resolved::Other(o);
    }
    Resolved::Other(if is_system(name) {
        if ctx.sysroot.is_some() {
            Status::SharedCache
        } else {
            Status::Unsearched
        }
    } else if ctx.sysroot.is_none() && name.starts_with('/') {
        Status::Unsearched
    } else if by_program && program_dir(ctx).is_none() {
        Status::Unknown {
            why: "it is in a directory of its program's (@executable_path): give that with \
                  --program"
                .into(),
        }
    } else if let Some(path) = fallback(ctx, name) {
        Status::Unknown {
            why: format!(
                "it isn't where its name says, but {} is there, where dyld looks last for some \
                 programs (built before the fall of 2023)",
                path.display()
            ),
        }
    } else {
        Status::Missing { tried }
    })
}

/// Whether module `m` (or a library it re-exports) exports `symbol`;
/// `None` if that can't be told (a library not read).
fn exported(ctx: &Ctx<'_>, m: usize, symbol: &[u8], depth: usize) -> Option<bool> {
    ctx.loaded[m].as_ref()?;
    if exports(ctx, m).is_some_and(|e| e.names.contains(symbol)) {
        return Some(true);
    }
    if depth >= MAX_REEXPORT_DEPTH {
        return Some(false);
    }
    let reexported: Vec<usize> = ctx.graph.modules[m]
        .deps
        .iter()
        .filter(|d| d.kind == DepKind::ReexportDylib)
        .map(|d| d.module)
        .collect();
    let mut unknown = false;
    for r in reexported {
        match exported(ctx, r, symbol, depth + 1) {
            Some(true) => return Some(true),
            None => unknown = true,
            Some(false) => {}
        }
    }
    (!unknown).then_some(false)
}

/// The module whose own `symbol` is what `m` exports as it: `m`, or one it
/// re-exports.
pub(crate) fn provider(ctx: &Ctx<'_>, m: usize, symbol: &[u8]) -> Option<usize> {
    let mut seen = HashSet::new();
    let mut queue = std::collections::VecDeque::from([m]);
    while let Some(m) = queue.pop_front() {
        if !seen.insert(m) {
            continue;
        }
        if exports(ctx, m).is_some_and(|e| e.names.contains(symbol)) {
            return Some(m);
        }
        let deps = ctx.graph.modules[m].deps.iter();
        queue.extend(
            deps.filter(|d| d.kind == DepKind::ReexportDylib)
                .map(|d| d.module),
        );
    }
    None
}

/// Checks the compatibility version of each library module `m` links against
/// the one it was linked with, as ld's manual says that dyld does.
fn compatibility(ctx: &mut Ctx<'_>, m: usize) {
    let Some(links) = file(ctx, m) else { return };
    let linked = ctx.graph.modules[m].deps.iter();
    let linked = linked.filter(|d| !matches!(d.kind, DepKind::Preload | DepKind::RunTime));
    let text = |v: u32| format!("{}.{}.{}", v >> 16, v >> 8 & 0xFF, v & 0xFF);
    let problems: Vec<crate::Problem> = links
        .needs
        .iter()
        .zip(linked)
        .filter_map(|(&needs, d)| {
            let has = file(ctx, d.module)?.compatibility?;
            // (0: the library was given none, and isn't checked.)
            (has != 0 && has < needs).then(|| crate::Problem {
                severity: crate::Severity::Warning,
                module: d.module,
                message: format!(
                    "{} was linked with version {} of {} or one compatible with it, and this is \
                     compatible with {}: ld's manual says that dyld refuses it (not seen here)",
                    ctx.graph.modules[m].name,
                    text(needs),
                    d.name,
                    text(has)
                ),
            })
        })
        .collect();
    ctx.graph.problems.extend(problems);
}

/// Checks binds against the libraries they name.
pub(crate) fn check(ctx: &mut Ctx<'_>) {
    check_modules(ctx, 0..ctx.graph.modules.len());
}

/// How many symbols module `m` exports.
pub(crate) fn exports_count(ctx: &Ctx<'_>, m: usize) -> usize {
    exports(ctx, m).map_or(0, |e| e.count)
}

/// Whether module `m`, or one it re-exports, exports `symbol`; `None` if
/// that can't be told.
pub(crate) fn has_symbol(ctx: &Ctx<'_>, m: usize, symbol: &str) -> Option<bool> {
    exported(ctx, m, symbol.as_bytes(), 0)
}

/// The same, of the `modules` given.
pub(crate) fn check_modules(ctx: &mut Ctx<'_>, modules: std::ops::Range<usize>) {
    for m in modules {
        if ctx.loaded[m].is_none() {
            continue;
        }
        let count = exports(ctx, m).map_or(0, |e| e.count);
        ctx.graph.modules[m].exports = count;
        compatibility(ctx, m);
        for d in 0..ctx.graph.modules[m].deps.len() {
            let target = ctx.graph.modules[m].deps[d].module;
            let mut imports = std::mem::take(&mut ctx.graph.modules[m].deps[d].imports);
            for i in &mut imports {
                let Some(name) = &i.name else { continue };
                i.status = match exported(ctx, target, name.as_bytes(), 0) {
                    Some(true) => ImportStatus::Found,
                    Some(false) => ImportStatus::Missing,
                    None => ImportStatus::Unchecked,
                };
            }
            ctx.graph.modules[m].deps[d].imports = imports;
        }
        // Flat-namespace binds: any library loaded.
        let mut flat = std::mem::take(&mut ctx.graph.modules[m].unresolved);
        let all: Vec<usize> = (0..ctx.graph.modules.len()).filter(|&o| o != m).collect();
        for i in &mut flat {
            let Some(name) = &i.name else { continue };
            let found = all
                .iter()
                .any(|&o| exported(ctx, o, name.as_bytes(), 0) == Some(true));
            i.status = if found {
                ImportStatus::Found
            } else {
                ImportStatus::Missing
            };
        }
        flat.retain(|i| i.status == ImportStatus::Missing && !i.weak);
        ctx.graph.modules[m].unresolved = flat;
    }
}
