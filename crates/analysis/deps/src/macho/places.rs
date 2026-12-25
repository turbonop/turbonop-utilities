//! Where dyld looks for a library: what its variables list, what
//! `@executable_path` and `@loader_path` stand for, and its fallback
//! directories.
//!
//! As today's macOS has it (26; docs/loader-questions.md, 4, 7, and 9), and
//! but for details back to 13.0.

use std::path::{Path, PathBuf};

use turbonop_macho::Platform;

use super::links::{Links, real, version};
use super::{dir_of, file, is_system, program};
use crate::search::Search;
use crate::{Ctx, Found};

/// What stands for the program's directory, and the loading image's.
pub(super) const EXECUTABLE_PATH: &str = "@executable_path";
const LOADER_PATH: &str = "@loader_path";
/// Where a framework is looked for first, and another library.
const FRAMEWORK_PATH: &str = "DYLD_FRAMEWORK_PATH";
const LIBRARY_PATH: &str = "DYLD_LIBRARY_PATH";
/// Where a newer one than the one named is looked for.
const VERSIONED_FRAMEWORK_PATH: &str = "DYLD_VERSIONED_FRAMEWORK_PATH";
const VERSIONED_LIBRARY_PATH: &str = "DYLD_VERSIONED_LIBRARY_PATH";
/// Where they are looked for last.
const FALLBACK_FRAMEWORK_PATH: &str = "DYLD_FALLBACK_FRAMEWORK_PATH";
const FALLBACK_LIBRARY_PATH: &str = "DYLD_FALLBACK_LIBRARY_PATH";
/// What is loaded before what the program links.
pub(super) const INSERT_LIBRARIES: &str = "DYLD_INSERT_LIBRARIES";
/// What a file's name may have at its end, looked for before the one
/// without.
const IMAGE_SUFFIX: &str = "DYLD_IMAGE_SUFFIX";

/// dyld's variables that count here.
pub(crate) const VARIABLES: [&str; 8] = [
    FRAMEWORK_PATH,
    LIBRARY_PATH,
    VERSIONED_FRAMEWORK_PATH,
    VERSIONED_LIBRARY_PATH,
    FALLBACK_FRAMEWORK_PATH,
    FALLBACK_LIBRARY_PATH,
    INSERT_LIBRARIES,
    IMAGE_SUFFIX,
];

pub(super) fn is_variable(name: &str) -> bool {
    VARIABLES.contains(&name)
}

/// The first SDK for macOS whose images have no fallback directories.
pub(super) const NO_FALLBACK_SDK: u32 = 14 << 16;
/// The first whose frameworks are found from their own directory alone.
const NO_FRAMEWORK_TOP_SDK: u32 = 13 << 16;

/// Where a system's updates may have its files, below its root.
const CRYPTEX: &str = "System/Cryptexes/OS";
/// Where macOS has its libraries for Mac Catalyst and iOS programs.
const IOS_SUPPORT: &str = "System/iOSSupport";

/// The entries of one value of a variable.
fn entries(value: &str) -> impl Iterator<Item = &str> {
    value.split(':').filter(|v| !v.is_empty())
}

/// What the variable `name` lists: as the environment given has it, then
/// as the program does.
pub(super) fn values(ctx: &Ctx<'_>, name: &str) -> Vec<String> {
    let given = ctx.options.environment.iter();
    let own = program(ctx).into_iter().flat_map(|(_, l)| &l.environment);
    given
        .chain(own)
        .filter(|(n, _)| n == name)
        .flat_map(|(_, value)| entries(value))
        .map(str::to_string)
        .collect()
}

/// The directories that it lists. (`@executable_path` and `@loader_path`
/// are the program's directory in its own variables, and nothing in the
/// environment's.)
fn listed(ctx: &Ctx<'_>, name: &str) -> Vec<PathBuf> {
    let given = ctx.options.environment.iter().filter(|(n, _)| n == name);
    let given = given
        .flat_map(|(_, value)| entries(value))
        .filter(|v| !v.starts_with('@'))
        .filter_map(|v| plain(ctx, v));
    let mut out: Vec<PathBuf> = given.collect();
    let Some((dir, links)) = program(ctx) else {
        return out;
    };
    let own = links.environment.iter().filter(|(n, _)| n == name);
    out.extend(own.flat_map(|(_, value)| entries(value)).filter_map(|v| {
        let below = [EXECUTABLE_PATH, LOADER_PATH]
            .iter()
            .find_map(|at| v.strip_prefix(at));
        match below {
            Some(rest) => Some(dir.join(rest.trim_start_matches('/'))),
            None if v.starts_with('@') => None,
            None => plain(ctx, v),
        }
    }));
    out
}

/// A path without names that stand for others: an absolute one is under the
/// system root.
fn plain(ctx: &Ctx<'_>, path: &str) -> Option<PathBuf> {
    match path.strip_prefix('/') {
        Some(_) => Some(ctx.sysroot.as_ref()?.join(path.trim_start_matches('/'))),
        None => Some(ctx.root_dir.join(path)),
    }
}

/// What `name` is in the directories of a variable: a framework's from its
/// own directory on, another's its file's name.
fn relative(name: &str) -> Option<&str> {
    framework_part(name).or_else(|| leaf(name))
}

/// Of a variable for frameworks and one for libraries, the one that counts
/// for `name`.
fn of_kind<T>(name: &str, framework: T, library: T) -> T {
    if framework_part(name).is_some() {
        framework
    } else {
        library
    }
}

/// `path`, first with each of `DYLD_IMAGE_SUFFIX`'s in its name (before the
/// last dot), then as it is.
fn suffixed(suffixes: &[String], path: PathBuf) -> Vec<PathBuf> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
    let mut out: Vec<PathBuf> = Vec::new();
    if let Some(name) = name {
        let (stem, extension) = name.split_at(name.rfind('.').unwrap_or(name.len()));
        out.extend(
            suffixes
                .iter()
                .map(|s| path.with_file_name(format!("{stem}{s}{extension}"))),
        );
    }
    out.push(path);
    out
}

/// The same, of each of `paths`: every one with a suffix, then every one
/// without, as run paths have it.
pub(super) fn suffixed_together(
    ctx: &Ctx<'_>,
    paths: Vec<(PathBuf, Found)>,
) -> Vec<(PathBuf, Found)> {
    let suffixes = values(ctx, IMAGE_SUFFIX);
    if suffixes.is_empty() {
        return paths;
    }
    let all: Vec<(Vec<PathBuf>, Found)> = paths
        .into_iter()
        .map(|(path, how)| (suffixed(&suffixes, path), how))
        .collect();
    (0..=suffixes.len())
        .flat_map(|i| {
            all.iter()
                .filter_map(move |(names, how)| Some((names.get(i)?.clone(), *how)))
        })
        .collect()
}

/// The same, one after the other.
pub(super) fn suffixed_each(ctx: &Ctx<'_>, paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let suffixes = values(ctx, IMAGE_SUFFIX);
    let all = paths.into_iter();
    all.flat_map(|path| suffixed(&suffixes, path)).collect()
}

/// Where `name` is in the directories that are looked in first.
pub(super) fn first(ctx: &Ctx<'_>, name: &str) -> Vec<PathBuf> {
    let Some(part) = relative(name) else {
        return Vec::new();
    };
    let all = listed(ctx, of_kind(name, FRAMEWORK_PATH, LIBRARY_PATH));
    suffixed_each(ctx, all.iter().map(|d| d.join(part)).collect())
}

/// Where dyld looks for a library last.
pub(super) struct Fallbacks {
    pub places: Vec<PathBuf>,
    /// Whether they are dyld's own, no variable naming others.
    pub own: bool,
}

/// Where dyld looks for `name` last, for an image that says `links` (which
/// calls `dlopen`, if `opened`).
pub(super) fn fallbacks(ctx: &Ctx<'_>, links: &Links, name: &str, opened: bool) -> Fallbacks {
    let framework = framework_part(name).is_some();
    let mut out = Fallbacks {
        places: Vec::new(),
        own: false,
    };
    let Some(part) = relative(name) else {
        return out;
    };
    // (dlopen of a path, not a framework's, is of that path.)
    if opened && !framework && name.contains('/') {
        return out;
    }
    let mut directories = listed(
        ctx,
        of_kind(name, FALLBACK_FRAMEWORK_PATH, FALLBACK_LIBRARY_PATH),
    );
    if directories.is_empty()
        && let Some(root) = &ctx.sysroot
        && links.has_fallbacks()
    {
        out.own = true;
        let platform = program(ctx).map_or_else(|| links.platform(), |(_, l)| l.platform());
        let own = own_fallbacks(platform, framework).iter();
        directories.extend(own.map(|d| root.join(d)));
    }
    let places = directories.iter().map(|d| d.join(part)).collect();
    out.places = suffixed_each(ctx, places);
    out
}

/// dyld's own fallback directories, for a program of `platform`'s: for
/// frameworks, or for other libraries.
fn own_fallbacks(platform: Platform, framework: bool) -> &'static [&'static str] {
    match (platform, framework) {
        (Platform::DRIVERKIT, _) => &[],
        (Platform::MACOS, true) => &["Library/Frameworks", "System/Library/Frameworks"],
        (_, true) => &["System/Library/Frameworks"],
        (Platform::MACOS | Platform::IOS | Platform::TVOS | Platform::WATCHOS, false) => {
            &["usr/local/lib", "usr/lib"]
        }
        (_, false) => &["usr/local/lib"],
    }
}

/// The directories that the variables looked at last list.
pub(super) fn fallback_directories(ctx: &Ctx<'_>) -> Vec<PathBuf> {
    [
        listed(ctx, FALLBACK_FRAMEWORK_PATH),
        listed(ctx, FALLBACK_LIBRARY_PATH),
    ]
    .concat()
}

/// The directories that variables have looked in before a library's name.
pub(super) fn first_directories(ctx: &Ctx<'_>) -> Vec<PathBuf> {
    [listed(ctx, FRAMEWORK_PATH), listed(ctx, LIBRARY_PATH)].concat()
}

/// Whether a variable may put a newer library in another's place.
pub(super) fn has_versioned(ctx: &Ctx<'_>) -> bool {
    [VERSIONED_LIBRARY_PATH, VERSIONED_FRAMEWORK_PATH]
        .iter()
        .any(|name| !values(ctx, name).is_empty())
}

/// A library that `DYLD_VERSIONED_LIBRARY_PATH` or its like puts in the
/// place of another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Override {
    /// The install name whose place it takes.
    name: String,
    version: u32,
    path: PathBuf,
    /// Whether it is newer than one only the dyld shared cache has, whose
    /// version isn't known.
    pub untold: bool,
}

/// The one for `name`, if there is one: nothing else is looked at then.
pub(super) fn versioned<'c>(ctx: &'c Ctx<'_>, name: &str) -> Option<(&'c Path, bool)> {
    let all = ctx.macho.overrides.get_or_init(|| overrides(ctx));
    let found = all.iter().find(|o| o.name == name)?;
    Some((&found.path, found.untold))
}

/// The libraries in the directories of the `VERSIONED` variables that are
/// newer than the ones where their own names say, or have none there.
fn overrides(ctx: &Ctx<'_>) -> Vec<Override> {
    let mut out: Vec<Override> = Vec::new();
    for path in versioned_files(ctx) {
        let Some((name, version)) = own(&ctx.search, &path) else {
            continue;
        };
        let original = name
            .starts_with('/')
            .then(|| own(&ctx.search, &plain(ctx, &name)?))
            .flatten();
        let has_original = original.is_some();
        // (It stands for the name that the original gives itself.)
        let (name, over) = original.unwrap_or((name, 0));
        if has_original && version <= over {
            continue;
        }
        let untold = !has_original && is_system(&name);
        let new = Override {
            name,
            version,
            path,
            untold,
        };
        match out.iter_mut().find(|o| o.name == new.name) {
            // (The newest; without an original, the first.)
            Some(o) if has_original && new.version > o.version => *o = new,
            Some(_) => {}
            None => out.push(new),
        }
    }
    out
}

/// The name a library gives itself, and its version.
fn own(search: &Search, path: &Path) -> Option<(String, u32)> {
    let loaded = search.open(path).ok()?;
    Links::read(loaded.image().as_ref()).own
}

/// The files of the `VERSIONED` variables' directories: every one in those
/// for libraries, and each framework's in those for frameworks. (In the
/// order of their names: dyld's is the file system's.)
fn versioned_files(ctx: &Ctx<'_>) -> Vec<PathBuf> {
    let inside = |directory: &Path, is: fn(&std::fs::FileType) -> bool| {
        let listing = std::fs::read_dir(directory).into_iter().flatten();
        let mut all: Vec<PathBuf> = listing
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| is(&t)))
            .map(|e| e.path())
            .collect();
        all.sort();
        all
    };
    let mut out = Vec::new();
    for directory in listed(ctx, VERSIONED_LIBRARY_PATH) {
        out.extend(inside(&directory, std::fs::FileType::is_file));
    }
    for directory in listed(ctx, VERSIONED_FRAMEWORK_PATH) {
        let all = inside(&directory, std::fs::FileType::is_dir).into_iter();
        out.extend(all.filter_map(|framework| {
            let name = framework.file_name()?.to_str()?;
            let file = framework.join(name.strip_suffix(".framework")?);
            Some(file)
        }));
    }
    out
}

/// `path` with `@executable_path` and `@loader_path` (`of`: the directory of
/// the image whose run path or name it is) put for, an absolute one under
/// the system root.
pub(super) fn expand(ctx: &Ctx<'_>, of: Option<&Path>, path: &str) -> Option<(PathBuf, Found)> {
    if let Some(rest) = path.strip_prefix(EXECUTABLE_PATH) {
        let (dir, _) = program(ctx)?;
        return Some((
            dir.join(rest.trim_start_matches('/')),
            Found::ExecutablePath,
        ));
    }
    if let Some(rest) = path.strip_prefix(LOADER_PATH) {
        return Some((of?.join(rest.trim_start_matches('/')), Found::LoaderPath));
    }
    if path.starts_with('@') {
        return None;
    }
    Some((plain(ctx, path)?, Found::Path))
}

/// The places `path`, a name or a run path (`run_path`) of module `m`,
/// stands for: one; with `@loader_path`, of an old framework
/// (`X.framework/Versions/A/X`), from the top of its directory too; an
/// absolute one, in the system's cryptex and its directory for iOS's
/// programs too.
pub(super) fn expand_of(
    ctx: &Ctx<'_>,
    m: usize,
    path: &str,
    run_path: bool,
) -> Vec<(PathBuf, Found)> {
    let dir = dir_of(ctx, m);
    let mut out: Vec<(PathBuf, Found)> = Vec::new();
    let absolute = path.starts_with('/').then(|| path.trim_start_matches('/'));
    let platform = program(ctx).map(|(_, l)| l.platform());
    if let (Some(rest), Some(root)) = (absolute, &ctx.sysroot)
        && match platform {
            Some(Platform::MACCATALYST) => !run_path,
            Some(Platform::IOS) => true,
            _ => false,
        }
    {
        out.push((root.join(IOS_SUPPORT).join(rest), Found::Path));
    }
    out.extend(expand(ctx, dir.as_deref(), path));
    if let (Some(rest), Some(root)) = (absolute, &ctx.sysroot)
        && let cryptex = root.join(CRYPTEX)
        && cryptex.is_dir()
    {
        out.push((cryptex.join(rest), Found::Path));
    }
    if path.starts_with(LOADER_PATH)
        && let Some(top) = framework_top(ctx, m)
    {
        out.extend(expand(ctx, Some(&top), path));
    }
    out
}

/// The directory of module `m`'s framework, if it was built with an old
/// SDK and is in its `Versions`.
fn framework_top(ctx: &Ctx<'_>, m: usize) -> Option<PathBuf> {
    let links = file(ctx, m).filter(|l| !l.executable)?;
    if links.platform() != Platform::MACOS || links.sdk >= NO_FRAMEWORK_TOP_SDK {
        return None;
    }
    let path = real(ctx.graph.modules[m].status.path()?, ctx.sysroot.as_deref());
    let file = path.file_name()?.to_str()?;
    let named = links.own.as_ref().and_then(|(name, _)| leaf(name))?;
    let letter = path.parent()?;
    let versions = letter.parent()?;
    let one = letter.file_name()?.to_str()?.chars().count() == 1;
    (file == named && one && versions.file_name()? == "Versions")
        .then(|| versions.parent().map(Path::to_path_buf))?
}

/// The path of the library `name` below a directory of a search order's, as
/// `DYLD_FRAMEWORK_PATH` and `DYLD_LIBRARY_PATH` have it.
pub(super) fn below(directory: &Path, name: &str) -> Option<PathBuf> {
    Some(directory.join(relative(name)?))
}

/// The last part of `name`, if it has one.
pub(super) fn leaf(name: &str) -> Option<&str> {
    name.rsplit('/').next().filter(|f| !f.is_empty())
}

/// The part of `name` from its framework's directory on, if it is a
/// framework's (`X.framework/Versions/A/X`), not another file's in one.
fn framework_part(name: &str) -> Option<&str> {
    let file = leaf(name)?;
    let mut at = name.len();
    for part in name.rsplit('/') {
        at -= part.len();
        if let Some(framework) = part.strip_suffix(".framework")
            && at + part.len() < name.len()
        {
            return (framework == file).then(|| name.get(at..)).flatten();
        }
        at = at.saturating_sub(1);
    }
    None
}

/// The SDK that has no fallback directories, as text.
pub(super) fn no_fallback_sdk() -> String {
    version(NO_FALLBACK_SDK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frameworks() {
        for (name, part) in [
            ("/p/X.framework/X", Some("X.framework/X")),
            (
                "/p/X.framework/Versions/A/X",
                Some("X.framework/Versions/A/X"),
            ),
            (
                "/p/X.framework/Frameworks/Y.framework/Y",
                Some("Y.framework/Y"),
            ),
            ("/p/X.framework/Libraries/libz.dylib", None),
            ("/p/X.framework/other", None),
            ("X.framework/X", Some("X.framework/X")),
            ("X.framework", None),
            ("/p/libz.dylib", None),
            ("", None),
            ("/", None),
        ] {
            assert_eq!(framework_part(name), part, "{name}");
        }
    }

    #[test]
    fn suffixes() {
        let all = |name: &str| -> Vec<String> {
            let suffixes = ["_a".to_string(), "_b".to_string()];
            let names = suffixed(&suffixes, PathBuf::from(name)).into_iter();
            names
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .collect()
        };
        assert_eq!(
            all("p.q/libx.A.dylib"),
            [
                "p.q/libx.A_a.dylib",
                "p.q/libx.A_b.dylib",
                "p.q/libx.A.dylib"
            ]
        );
        assert_eq!(all("p.q/bar"), ["p.q/bar_a", "p.q/bar_b", "p.q/bar"]);
    }
}
