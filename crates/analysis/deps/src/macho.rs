//! Mach-O: the dylibs an image links, found by install name,
//! `@executable_path`, `@loader_path`, and `@rpath`; and its binds against
//! the export tries of the libraries they name (and the libraries those
//! re-export).
//!
//! The rules are today's macOS's (26; docs/loader-questions.md, 1 to 9).

use std::collections::HashSet;
use std::path::PathBuf;

use std::borrow::Cow;
use std::cell::OnceCell;

use turbonop_image::{AnyImage, ImageView, LibraryKind};
use turbonop_macho_image::ImageFile;

use crate::order::{Searched, Step, Taken};
use crate::search::{Reject, directory_of};
use crate::{
    Ctx, DepKind, Found, Import, ImportStatus, Loaded, ModuleFile, Resolved, Status, Wanted,
};

pub(crate) mod architecture;
mod links;
mod places;

use links::{Links, real};
use places::{
    EXECUTABLE_PATH, INSERT_LIBRARIES, Override, below, expand, expand_of, fallback_directories,
    fallbacks, first, first_directories, has_versioned, leaf, suffixed_each, suffixed_together,
    values, versioned,
};

pub(crate) use places::VARIABLES;

/// What turns library validation off, which the hardened runtime asks for.
pub(crate) const NO_VALIDATION: &str = "com.apple.security.cs.disable-library-validation";
/// How deep re-exports are followed.
const MAX_REEXPORT_DEPTH: usize = 8;

/// What the search reads of a Mach-O file, each when first asked for.
#[derive(Default)]
pub(crate) struct File {
    links: OnceCell<Links>,
    exports: OnceCell<Exports>,
    /// The directory it is in, links followed.
    directory: OnceCell<Option<PathBuf>>,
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

/// Whether a program's signature has the entitlement `name`.
pub(crate) fn has_entitlement(image: &ImageFile<'_>, name: &str) -> bool {
    let Some(entitlements) = image.entitlements() else {
        return false;
    };
    let text = String::from_utf8_lossy(entitlements);
    let key = format!("<key>{name}</key>");
    let mut after = text.split(key.as_str()).skip(1);
    after.any(|value| value.trim_start().starts_with("<true/>"))
}

/// The program given for a library: its directory, and what it says.
#[derive(Default)]
pub(crate) struct State {
    program: Option<(PathBuf, Links)>,
    /// The libraries that `DYLD_VERSIONED_LIBRARY_PATH` and its like put in
    /// others' places, once looked for.
    overrides: OnceCell<Vec<Override>>,
}

impl State {
    /// The state of a search, the program given read.
    pub fn new(ctx: &mut Ctx<'_>) -> Self {
        let Some(path) = &ctx.options.program else {
            return State::default();
        };
        let library = ctx.search.arch.clone();
        let map = turbonop_mmap::Mmap::open_named(path).ok();
        let found = map.as_ref().and_then(|m| {
            let found = crate::search::identify(m, library.as_ref(), ctx.options.slice)?;
            let image = AnyImage::parse(m.get(found.range)?).ok()?;
            Some((Links::read(Some(&image)), found.arch?))
        });
        match found {
            Some((links, arch)) if links.executable => {
                if library.is_some_and(|l| !l.loads_in(&arch)) {
                    ctx.note(format!(
                        "{} is {}, and doesn't load this library, which isn't",
                        path.display(),
                        arch.name
                    ));
                }
                // (Its process takes what the library needs.)
                ctx.search.arch = Some(arch);
                State {
                    program: Some((directory_of(&real(path, ctx.sysroot.as_deref())), links)),
                    overrides: OnceCell::new(),
                }
            }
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
    if program(ctx).is_some_and(|(_, l)| !l.environment.is_empty()) {
        ctx.note(
            "searched with the variables that the program carries for dyld \
             (LC_DYLD_ENVIRONMENT): dyld ignores them where its signature doesn't let it, and \
             Apple doesn't publish which do"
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

/// The directory of module `m`'s file, its links followed: what
/// `@loader_path` is.
fn dir_of(ctx: &Ctx<'_>, m: usize) -> Option<PathBuf> {
    let path = ctx.graph.modules.get(m)?.status.path()?;
    let of = || Some(directory_of(&real(path, ctx.sysroot.as_deref())));
    match ctx.loaded.get(m)?.as_ref().map(|l| &l.file) {
        Some(ModuleFile::MachO(f)) => f.directory.get_or_init(of).clone(),
        _ => of(),
    }
}

/// The program's directory, and what it says; `None` for a library whose
/// program isn't given.
fn program<'c>(ctx: &'c Ctx<'_>) -> Option<(PathBuf, &'c Links)> {
    match &ctx.macho.program {
        Some((dir, links)) => Some((dir.clone(), links)),
        None => {
            let links = file(ctx, 0).filter(|l| l.executable)?;
            Some((dir_of(ctx, 0)?, links))
        }
    }
}

/// Whether an install name is a system library's (macOS 11 and later keep
/// those only in the dyld shared cache).
pub(crate) fn is_system(name: &str) -> bool {
    name.starts_with("/usr/lib/") || name.starts_with("/System/Library/")
}

/// The steps of dyld's search, as this knows it.
fn steps(ctx: &Ctx<'_>) -> Vec<Taken> {
    let own = [Step::Environment, Step::InstallName, Step::Given];
    let set = !first_directories(ctx).is_empty() || has_versioned(ctx);
    ctx.steps(if set { &own } else { &own[1..] })
}

/// Where the image's libraries were looked for: by their install names' run
/// paths, then in the directories given.
pub(crate) fn searched(ctx: &Ctx<'_>) -> Vec<Searched> {
    let mut rpaths = Vec::new();
    if let Some(f) = file(ctx, 0) {
        let all = f.rpaths.iter().flat_map(|r| expand_of(ctx, 0, r, true));
        rpaths.extend(all.map(|(path, _)| path));
    }
    if let Some((dir, links)) = &ctx.macho.program {
        rpaths.extend(
            links
                .rpaths
                .iter()
                .filter_map(|r| Some(expand(ctx, Some(dir), r)?.0)),
        );
    }
    let steps = steps(ctx).into_iter();
    steps
        .map(|taken| match taken {
            Taken::Directory(d) => Searched {
                step: None,
                directories: vec![d],
            },
            Taken::Own(step) => Searched {
                step: Some(step),
                directories: match step {
                    Step::Environment => first_directories(ctx),
                    Step::InstallName => rpaths.clone(),
                    _ => [ctx.options.dirs.clone(), fallback_directories(ctx)].concat(),
                },
            },
        })
        .collect()
}

/// Where `name` (an install name) is, as `loader` loads it.
pub(crate) fn resolve(ctx: &mut Ctx<'_>, loader: usize, name: &str, kind: DepKind) -> Resolved {
    if name.is_empty() || name.contains('\0') {
        return Resolved::Other(Status::Missing { tried: Vec::new() });
    }
    // (Whether a name or a run path is by a program that isn't given.)
    let mut by_program = name.starts_with(EXECUTABLE_PATH);
    // (dlopen looks for a name that isn't from the root in the run paths, in
    // /usr/lib, and last from the current directory, which is the process's.)
    let opened = kind == DepKind::RunTime;
    let relative = opened && !name.starts_with(['/', '@']);
    let rest = name.strip_prefix("@rpath/").or(relative.then_some(name));
    let mut own: Vec<(PathBuf, Found)> = Vec::new();
    if let Some(rest) = rest {
        for (dir, of_program) in run_paths(ctx, loader) {
            by_program |= of_program;
            own.extend(dir.map(|d| (d.join(rest), Found::Rpath)));
        }
        if relative {
            let system = ctx.sysroot.iter().map(|r| r.join("usr/lib").join(rest));
            own.extend(system.map(|p| (p, Found::Path)));
        } else {
            own = suffixed_together(ctx, own);
        }
    } else {
        for (path, how) in expand_of(ctx, loader, name, false) {
            let names = suffixed_each(ctx, vec![path]).into_iter();
            own.extend(names.map(|p| (p, how)));
        }
    }
    let mut candidates = Vec::new();
    let mut untold = false;
    for taken in steps(ctx) {
        match taken {
            Taken::Directory(d) => {
                let found = below(&d, name).into_iter();
                candidates.extend(found.map(|p| (p, Found::OrderDir)));
            }
            Taken::Own(Step::Environment) => {
                let found = first(ctx, name).into_iter();
                candidates.extend(found.map(|p| (p, Found::Environment)));
                // (Nothing is looked for after one that takes its place.)
                if let Some((path, unsure)) = versioned(ctx, name) {
                    untold = unsure;
                    candidates.push((path.to_path_buf(), Found::Environment));
                    break;
                }
            }
            Taken::Own(Step::InstallName) => candidates.append(&mut own),
            // The directories given, by the file's name (as
            // DYLD_FALLBACK_LIBRARY_PATH).
            Taken::Own(_) => {
                if let Some(file) = leaf(name) {
                    let given = ctx.options.dirs.iter();
                    candidates.extend(given.map(|d| (d.join(file), Found::SearchDir)));
                }
                if let Some(links) = file(ctx, loader) {
                    let found = fallbacks(ctx, links, name, opened);
                    let how = if found.own {
                        Found::Fallback
                    } else {
                        Found::SearchDir
                    };
                    candidates.extend(found.places.into_iter().map(|p| (p, how)));
                }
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
            Ok(loaded) => {
                let why = program(ctx).and_then(|(_, process)| {
                    process.refuses(&Links::read(loaded.image().as_ref()))
                });
                match why {
                    None => {
                        if how == Found::Fallback {
                            fell_back(ctx, &path);
                        }
                        if untold && how == Found::Environment {
                            ctx.note(format!(
                                "{} takes the place of {name} if it is newer: that is only in \
                                 the dyld shared cache, which isn't read",
                                path.display()
                            ));
                        }
                        return Resolved::File { path, how, loaded };
                    }
                    Some(why) => {
                        other.get_or_insert(Status::Unreadable {
                            path: path.clone(),
                            why,
                        });
                    }
                }
            }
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
    } else if by_program && program(ctx).is_none() {
        Status::Unknown {
            why: "it is in a directory of its program's (@executable_path): give that with \
                  --program"
                .into(),
        }
    } else if relative && name.contains('/') {
        Status::Unknown {
            why: "it is named by a path from the current directory, which is the process's".into(),
        }
    } else {
        Status::Missing { tried }
    })
}

/// The run paths in which what `loader` names is looked for: its own, those
/// of what loaded it, and last the program's; each with whether it is a
/// program's that isn't given.
fn run_paths(ctx: &Ctx<'_>, loader: usize) -> Vec<(Option<PathBuf>, bool)> {
    let mut out: Vec<(Option<PathBuf>, bool)> = Vec::new();
    let no_program = program(ctx).is_none();
    let mut at = Some(loader);
    let mut seen = HashSet::new();
    while let Some(m) = at.filter(|m| seen.insert(*m)) {
        for r in file(ctx, m).into_iter().flat_map(|f| &f.rpaths) {
            if no_program && r.starts_with(EXECUTABLE_PATH) {
                out.push((None, true));
            }
            let places = expand_of(ctx, m, r, true).into_iter();
            out.extend(places.map(|(dir, _)| (Some(dir), false)));
        }
        at = ctx.parent[m];
    }
    // (Where the program isn't the root.)
    if let Some((dir, links)) = &ctx.macho.program {
        let all = links
            .rpaths
            .iter()
            .filter_map(|r| expand(ctx, Some(dir), r));
        out.extend(all.map(|(dir, _)| (Some(dir), false)));
    }
    out
}

/// Notes that `path` is in one of dyld's own fallback directories.
fn fell_back(ctx: &mut Ctx<'_>, path: &std::path::Path) {
    ctx.note(format!(
        "{} is where dyld looks last, for what was built with an SDK before {}; for a program \
         whose signature doesn't let it, only in /usr/lib and /System/Library/Frameworks, and \
         Apple doesn't publish which do",
        path.display(),
        places::no_fallback_sdk()
    ));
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
