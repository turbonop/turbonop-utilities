//! Android's linker: the namespaces that a device's configuration has for a
//! program, and where each looks for a library.
//!
//! As docs/loader-questions.md (16) has it, for Android 17; nothing here was
//! seen on a device. Where a library is found, in its loader's namespace:
//! the directories given (`LD_LIBRARY_PATH`), the loader's own `DT_RUNPATH`,
//! the namespace's directories. The first file there is taken, or nothing
//! of that namespace is; then the namespaces it is linked to that share the
//! name, each by its own directories.

use super::configuration::read_text;
use super::places::Place;
use super::*;
use crate::search::Arch;

/// The most namespaces, or directories of one, read.
const MAX: usize = 1 << 10;
/// Where a program is taken to be that isn't in the system's files: where
/// `adb push` puts one.
const PUSHED: &str = "/data/local/tmp/";
/// The first API level of the devices whose configuration is made as they
/// start (Android 11's).
const GENERATED: u32 = 30;

/// A place of its own for libraries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Namespace {
    name: String,
    /// Whether it takes only what is in its directories, or in those
    /// permitted.
    isolated: bool,
    search: Vec<String>,
    permitted: Vec<String>,
    /// The names it takes; none, any.
    allowed: Vec<String>,
    links: Vec<Link>,
}

/// Another namespace that one looks in.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Link {
    to: String,
    /// The names it shares; `None`: all.
    shared: Option<Vec<String>>,
}

impl Namespace {
    /// Whether a library at `path`, as the system names it, is one it takes;
    /// `given`: the directories given.
    fn takes(&self, path: &str, given: &[String]) -> bool {
        if !self.isolated {
            return true;
        }
        let (directory, file) = path.rsplit_once('/').unwrap_or(("", path));
        let searched = self.search.iter().chain(given).any(|d| d == directory);
        let below = |d: &String| {
            path.strip_prefix(d.trim_end_matches('/'))
                .is_some_and(|rest| rest.starts_with('/'))
        };
        (searched || self.permitted.iter().any(below))
            && (self.allowed.is_empty() || self.allowed.iter().any(|a| a == file))
    }
}

/// What the search keeps.
#[derive(Default)]
pub(super) struct State {
    /// The program's; the first is the default one. Empty until read.
    namespaces: Vec<Namespace>,
    /// Which namespace each module is in (the default, if none is said).
    of: HashMap<usize, usize>,
    /// The modules loaded, by namespace and name.
    names: HashMap<(usize, String), usize>,
    /// The namespace that the last library was found in.
    found_in: usize,
}

/// `lib`, or `lib64` for a 64-bit program.
pub(super) fn library_directory(ctx: &Ctx<'_>) -> &'static str {
    let wide = ctx.search.arch.as_ref().and_then(Arch::elf_wide);
    if wide == Some(true) { "lib64" } else { "lib" }
}

/// A path on this machine as the system names it; `None` if it isn't one of
/// the system's files.
fn inside(ctx: &Ctx<'_>, path: &Path) -> Option<String> {
    let root = crate::search::normalize(ctx.sysroot.as_ref()?);
    let path = crate::search::normalize(path);
    let rest = path.strip_prefix(root).ok()?;
    Some(format!("/{}", rest.to_string_lossy().replace('\\', "/")))
}

/// Reads the program's namespaces, if they weren't yet.
fn read(ctx: &mut Ctx<'_>) {
    if !ctx.elf.android.namespaces.is_empty() {
        return;
    }
    let program = ctx.options.program.clone();
    let program = program.or_else(|| ctx.graph.modules[0].status.path().map(Path::to_path_buf));
    let program = program.map(|p| ctx.linked(&p));
    let inside = program.as_deref().and_then(|p| inside(ctx, p));
    if inside.is_none() && ctx.sysroot.is_some() {
        ctx.note(format!(
            "it isn't among the system's files, so it was taken as run from {PUSHED}: Android's \
             linker gives a program its libraries by where it is"
        ));
    }
    let program = inside.unwrap_or_else(|| PUSHED.to_string());
    let sdk = property(ctx, "ro.build.version.sdk").and_then(|v| v.parse::<u32>().ok());
    let configured = files(ctx, &program, sdk).into_iter().find_map(|file| {
        let text = rooted(ctx, &file).and_then(|p| read_text(ctx, &p))?;
        Some(configuration(ctx, &text, &program, sdk))
    });
    let namespaces = match configured {
        Some(Some(namespaces)) => namespaces,
        // (A file without what the program is in, or in error.)
        Some(None) => vec![single(ctx)],
        None if sdk.is_some_and(|sdk| sdk < GENERATED) => vec![single(ctx)],
        None => {
            if ctx.sysroot.is_some() {
                ctx.note(
                    "the system's files have no /linkerconfig (a device makes it as it starts): \
                     libraries were looked for as Android 17 makes it, all that is in its \
                     modules (/apex) and partitions taken to be shared"
                        .into(),
                );
            }
            generated(ctx, &program)
        }
    };
    ctx.elf.android.namespaces = namespaces;
}

/// The files that a configuration may be in, the first to be there counting.
fn files(ctx: &Ctx<'_>, program: &str, sdk: Option<u32>) -> Vec<String> {
    let abi = match ctx.search.arch.as_ref().map(|a| a.name.as_str()) {
        Some("arm") => "arm",
        Some("arm64") => "arm64",
        Some("x86") => "x86",
        Some("x64") => "x86_64",
        Some(other) => other,
        None => "",
    };
    let mut out = Vec::new();
    let module = program
        .strip_prefix("/apex/")
        .and_then(|p| p.split_once("/bin/"));
    if let Some((module, _)) = module {
        out.push(format!("/linkerconfig/{module}/ld.config.txt"));
    }
    out.push(format!("/system/etc/ld.config.{abi}.txt"));
    if sdk.is_none_or(|sdk| sdk >= GENERATED) {
        out.push("/linkerconfig/ld.config.txt".into());
    }
    if property(ctx, "ro.vndk.lite").is_some_and(|v| v == "true") {
        out.push("/system/etc/ld.config.vndk_lite.txt".into());
    } else if let Some(version) = property(ctx, "ro.vndk.version") {
        out.push(format!("/system/etc/ld.config.{version}.txt"));
    }
    out.push("/system/etc/ld.config.txt".into());
    out
}

/// A property that the system's files set.
fn property(ctx: &Ctx<'_>, name: &str) -> Option<String> {
    [
        "/system/build.prop",
        "/vendor/default.prop",
        "/vendor/build.prop",
    ]
    .iter()
    .find_map(|file| {
        let text = rooted(ctx, file).and_then(|p| read_text(ctx, &p))?;
        let value = text.lines().find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == name).then(|| value.trim().to_string())
        });
        value.filter(|v| !v.is_empty())
    })
}

/// The one namespace of a program that no configuration is for.
fn single(ctx: &Ctx<'_>) -> Namespace {
    let lib = library_directory(ctx);
    Namespace {
        name: "default".into(),
        search: ["system", "odm", "vendor"]
            .map(|p| format!("/{p}/{lib}"))
            .into(),
        ..Namespace::default()
    }
}

/// The namespaces that the configuration `text` has for `program`, the
/// default one first; `None` if it has none for it, or is in error.
fn configuration(
    ctx: &Ctx<'_>,
    text: &str,
    program: &str,
    sdk: Option<u32>,
) -> Option<Vec<Namespace>> {
    let is_there = |directory: &str| {
        // (A program not among the system's files is taken to be in one.)
        PUSHED.starts_with(directory)
            || rooted(ctx, directory).is_some_and(|p| ctx.linked(&p).is_dir())
    };
    let section = section_of(text, program, is_there)?;
    let mut values = values_of(text, &section);
    let lib = library_directory(ctx);
    let sdk = sdk.map(|v| v.to_string());
    for value in values.values_mut() {
        *value = value.replace("${LIB}", lib);
        if let Some(sdk) = &sdk {
            *value = value.replace("${SDK_VER}", sdk);
        }
    }
    namespaces_of(&values)
}

/// A line of a configuration: its key and its value (and whether it is
/// added to what the key has).
fn assignment(line: &str) -> Option<(&str, &str, bool)> {
    let line = line.split('#').next()?;
    let (key, value) = line.split_once('=')?;
    let (key, adds) = match key.strip_suffix('+') {
        Some(key) => (key, true),
        None => (key, false),
    };
    Some((key.trim(), value.trim(), adds))
}

/// The section of `text` for `program`: the first directory's that it is
/// below, of those that are there.
fn section_of(text: &str, program: &str, is_there: impl Fn(&str) -> bool) -> Option<String> {
    let before = text.lines().take_while(|l| !l.trim().starts_with('['));
    before
        .filter_map(assignment)
        .filter_map(|(key, value, _)| Some((key.strip_prefix("dir.")?, value)))
        .find(|(_, directory)| {
            let directory = directory.trim_end_matches('/');
            let below = program.strip_prefix(directory);
            !directory.is_empty()
                && below.is_some_and(|rest| rest.starts_with('/'))
                && is_there(directory)
        })
        .map(|(section, _)| section.trim().to_string())
}

/// The keys of the section `section`, each with its value.
fn values_of(text: &str, section: &str) -> HashMap<String, String> {
    let header = format!("[{section}]");
    let mut out: HashMap<String, String> = HashMap::new();
    let lines = text.lines().skip_while(|l| l.trim() != header).skip(1);
    for line in lines.take_while(|l| !l.trim().starts_with('[')) {
        let Some((key, value, adds)) = assignment(line) else {
            continue;
        };
        let has = out.entry(key.to_string()).or_default();
        if !adds {
            has.clear();
        } else if !has.is_empty() {
            // (Names of namespaces have commas between, all else colons.)
            let is_names = key.ends_with(".links") || key == "additional.namespaces";
            has.push(if is_names { ',' } else { ':' });
        }
        has.push_str(value);
    }
    out
}

/// The namespaces that a section's keys describe; `None` if it is in error.
fn namespaces_of(values: &HashMap<String, String>) -> Option<Vec<Namespace>> {
    let list = |key: &str, between: char| -> Vec<String> {
        let value = values.get(key).map_or("", String::as_str);
        value
            .split(between)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .take(MAX)
            .map(str::to_string)
            .collect()
    };
    let is_set = |key: &str| values.get(key).is_some_and(|v| v == "true");
    let others = list("additional.namespaces", ',');
    let names = std::iter::once("default".to_string()).chain(others);
    names
        .map(|name| {
            let key = |rest: &str| format!("namespace.{name}.{rest}");
            let links = list(&key("links"), ',').into_iter().map(|to| {
                let names = list(&key(&format!("link.{to}.shared_libs")), ':');
                let all = is_set(&key(&format!("link.{to}.allow_all_shared_libs")));
                // (One of the two, or the file is in error.)
                (all == names.is_empty()).then_some(Link {
                    shared: (!all).then_some(names),
                    to,
                })
            });
            let links = links.collect::<Option<Vec<Link>>>()?;
            // (The default one's allowed names count for nothing.)
            let allowed = match name.as_str() {
                "default" => Vec::new(),
                _ => [
                    list(&key("allowed_libs"), ':'),
                    list(&key("whitelisted"), ':'),
                ]
                .concat(),
            };
            Some(Namespace {
                isolated: is_set(&key("isolated")),
                search: list(&key("search.paths"), ':'),
                permitted: list(&key("permitted.paths"), ':'),
                allowed,
                links,
                name,
            })
        })
        .collect()
}

/// The namespaces that Android 17 makes for `program`, as far as they are
/// the same on all devices. (Which names each shares isn't: here, all.)
fn generated(ctx: &Ctx<'_>, program: &str) -> Vec<Namespace> {
    let lib = library_directory(ctx);
    let of = |partitions: &[&str]| -> Vec<String> {
        partitions.iter().map(|p| format!("/{p}/{lib}")).collect()
    };
    let system = Namespace {
        name: "system".into(),
        isolated: true,
        search: of(&["system", "system_ext"]),
        permitted: [
            of(&["system"]),
            of(&["system_ext"]),
            of(&["product"])
                .into_iter()
                .map(|d| format!("{d}/vulkan"))
                .collect(),
            vec![
                "/data".into(),
                "/mnt/expand".into(),
                format!("/apex/com.android.runtime/{lib}/bionic"),
            ],
        ]
        .concat(),
        ..Namespace::default()
    };
    let is_below = |directories: &[&str]| directories.iter().any(|d| program.starts_with(d));
    let own = if is_below(&["/odm/bin/", "/vendor/bin/", "/system/vendor/bin/"]) {
        Namespace {
            isolated: true,
            search: [
                of(&["odm", "vendor"]),
                vec![format!("/vendor/{lib}/hw"), format!("/vendor/{lib}/egl")],
            ]
            .concat(),
            permitted: ["/odm", "/vendor", "/system/vendor"]
                .map(str::to_string)
                .into(),
            ..Namespace::default()
        }
    } else if is_below(&["/product/bin/"]) {
        Namespace {
            isolated: true,
            search: of(&["product"]),
            permitted: vec!["/product".into()],
            ..Namespace::default()
        }
    } else if is_below(&[PUSHED]) {
        Namespace {
            search: of(&["system", "system_ext", "odm", "vendor", "product"]),
            ..Namespace::default()
        }
    } else {
        system.clone()
    };
    let link = |to: &str| Link {
        to: to.into(),
        shared: None,
    };
    let own = Namespace {
        name: "default".into(),
        links: vec![link("apex"), link("system")],
        ..own
    };
    let system = Namespace {
        links: vec![link("apex")],
        ..system
    };
    let mut modules: Vec<String> = rooted(ctx, "/apex")
        .and_then(|p| std::fs::read_dir(p).ok())
        .into_iter()
        .flat_map(|all| all.flatten().take(MAX))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        // (Each is there by its version too.)
        .filter(|n| !n.contains('@'))
        .map(|n| format!("/apex/{n}/{lib}"))
        .collect();
    modules.sort();
    modules.insert(0, format!("/apex/com.android.runtime/{lib}/bionic"));
    let modules = Namespace {
        name: "apex".into(),
        search: modules,
        links: vec![link("system")],
        ..Namespace::default()
    };
    vec![own, modules, system]
}

/// The module that `loader` has as `name` already.
pub(super) fn already(ctx: &mut Ctx<'_>, loader: usize, name: &str) -> Option<usize> {
    read(ctx);
    let state = &ctx.elf.android;
    let own = state.of.get(&loader).copied().unwrap_or(0);
    let all = std::iter::once(own).chain(linked(&state.namespaces, own, name));
    all.into_iter()
        .find_map(|n| state.names.get(&(n, name.to_string())).copied())
}

/// The namespaces that the one at `own` is linked to that share `name`.
fn linked(namespaces: &[Namespace], own: usize, name: &str) -> Vec<usize> {
    let file = name.rsplit('/').next().unwrap_or(name);
    let links = namespaces.get(own).map_or(&[][..], |n| &n.links);
    links
        .iter()
        .filter(|l| {
            let shared = l.shared.as_ref();
            shared.is_none_or(|names| names.iter().any(|n| n == file))
        })
        .filter_map(|l| namespaces.iter().position(|n| n.name == l.to))
        .filter(|n| *n != own)
        .collect()
}

/// Records that module `m`, just found, is in the namespace it was found in,
/// by the name that finds it again: its `DT_SONAME`.
pub(super) fn loaded(ctx: &mut Ctx<'_>, m: usize, name: &str) {
    read(ctx);
    let soname = file(ctx, m).and_then(|f| f.dynamic.soname.clone());
    let name = name.rsplit('/').next().unwrap_or(name).to_string();
    let state = &mut ctx.elf.android;
    let namespace = state.found_in;
    state.of.entry(m).or_insert(namespace);
    let key = (namespace, soname.unwrap_or(name));
    state.names.entry(key).or_insert(m);
}

/// Where the default namespace looks, or that of module `m`: its own
/// directories.
pub(super) fn places(ctx: &mut Ctx<'_>, m: usize) -> Vec<Place> {
    read(ctx);
    let runpath = file(ctx, m)
        .map(|f| f.dynamic.runpath.clone())
        .unwrap_or_default();
    let given = ctx.options.dirs.iter().cloned();
    let mut out: Vec<Place> = given
        .map(|d| Place::Directory(d, Found::SearchDir))
        .collect();
    let runpaths = runpath.iter().filter_map(|r| expand(ctx, m, r));
    let runpaths: Vec<PathBuf> = runpaths.collect();
    out.extend(
        runpaths
            .into_iter()
            .map(|d| Place::Directory(d, Found::Runpath)),
    );
    let state = &ctx.elf.android;
    let own = state.of.get(&m).copied().unwrap_or(0);
    out.extend(directories(ctx, own));
    out
}

/// The directories of the namespace at `namespace`.
fn directories(ctx: &Ctx<'_>, namespace: usize) -> Vec<Place> {
    let all = ctx.elf.android.namespaces.get(namespace);
    all.into_iter()
        .flat_map(|n| &n.search)
        .filter_map(|d| rooted(ctx, d))
        .map(|d| Place::Directory(d, Found::DefaultDir))
        .collect()
}

/// What became of a search in one namespace.
enum Outcome {
    Found(Resolved),
    /// Nothing there; or a file that it doesn't take.
    Not(Option<Status>),
}

/// Where `name` is, as `loader` loads it.
pub(super) fn resolve(ctx: &mut Ctx<'_>, loader: usize, name: &str) -> Resolved {
    let mut places = super::places::places(ctx, loader);
    let state = &ctx.elf.android;
    let own = state.of.get(&loader).copied().unwrap_or(0);
    let others = linked(&state.namespaces, own, name);
    let mut tried = Vec::new();
    let mut first = None;
    for (at, namespace) in std::iter::once(own).chain(others).enumerate() {
        if at > 0 {
            places = directories(ctx, namespace);
        }
        match look(ctx, loader, name, namespace, &places, &mut tried) {
            Outcome::Found(resolved) => {
                ctx.elf.android.found_in = namespace;
                return resolved;
            }
            // (The first namespace's error is the one said.)
            Outcome::Not(why) => first = first.or(why),
        }
    }
    let no_modules = rooted(ctx, "/apex").is_none_or(|p| !p.is_dir());
    Resolved::Other(match first {
        Some(status) => status,
        None if ctx.sysroot.is_none() => Status::Unsearched,
        None if no_modules => Status::Unknown {
            why: "not in the system's files given, which are without its modules (/apex): one of \
                  those may have it"
                .into(),
        },
        None => Status::Missing { tried },
    })
}

/// Looks for `name` in one namespace, at `places`.
fn look(
    ctx: &mut Ctx<'_>,
    loader: usize,
    name: &str,
    namespace: usize,
    places: &[Place],
    tried: &mut Vec<PathBuf>,
) -> Outcome {
    let is_path = name.contains('/');
    let candidates: Vec<(PathBuf, Found)> = if is_path {
        let path = expand(ctx, loader, name);
        path.map(|p| (p, Found::Path)).into_iter().collect()
    } else {
        let mut all = Vec::new();
        for place in places {
            match place {
                Place::Directory(d, how) => all.push((d.join(name), *how)),
                Place::Loaded => {
                    if let Some(m) = already(ctx, loader, name) {
                        return Outcome::Found(Resolved::Module(m));
                    }
                }
                Place::Cache => {}
            }
        }
        all
    };
    for (path, how) in candidates {
        let real = ctx.linked(&path);
        let why = match ctx.search.open(&real) {
            Ok(loaded) => {
                if takes(ctx, namespace, &real) {
                    return Outcome::Found(Resolved::File { path, how, loaded });
                }
                let status = Status::Unreadable {
                    path: path.clone(),
                    why: format!(
                        "the namespace {} takes nothing from there",
                        ctx.elf.android.namespaces[namespace].name
                    ),
                };
                // (Of a run path, one that it doesn't take is as none.)
                if how == Found::Runpath {
                    tried.push(path);
                    continue;
                }
                status
            }
            Err(Reject::Absent) => {
                if !tried.contains(&path) {
                    tried.push(path);
                }
                continue;
            }
            Err(Reject::WrongArch(arch)) => Status::WrongArch { path, arch },
            Err(Reject::Unreadable(why) | Reject::NotAnImage(why)) => {
                Status::Unreadable { path, why }
            }
        };
        // (It is the one: no other directory is looked in.)
        return Outcome::Not(Some(why));
    }
    Outcome::Not(None)
}

/// Whether the namespace takes the file at `path`. (One that isn't among the
/// system's files, whose place on a device isn't known, it does.)
fn takes(ctx: &Ctx<'_>, namespace: usize, path: &Path) -> bool {
    let Some(path) = inside(ctx, path) else {
        return true;
    };
    let given = ctx.options.dirs.iter();
    let given: Vec<String> = given.filter_map(|d| inside(ctx, d)).collect();
    let all = &ctx.elf.android.namespaces;
    all.get(namespace).is_none_or(|n| n.takes(&path, &given))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "\
# A comment
dir.system = /system/bin/
dir.vendor = /vendor/bin
dir.gone = /gone
not a line
[system]
additional.namespaces = art,sphal
namespace.default.isolated = true
namespace.default.search.paths = /system/${LIB}
namespace.default.search.paths += /system_ext/${LIB}
namespace.default.permitted.paths = /system/${LIB}/drm:/data
namespace.default.links = art
namespace.default.links += sphal
namespace.default.link.art.shared_libs = libart.so:libdex.so
namespace.default.link.sphal.allow_all_shared_libs = true
namespace.art.search.paths = /apex/com.android.art/${LIB}
namespace.art.allowed_libs = libart.so
[vendor]
namespace.default.links = system
";

    #[test]
    fn sections() {
        let of = |program| section_of(TEXT, program, |d| d != "/gone");
        assert_eq!(of("/system/bin/sub/tool").as_deref(), Some("system"));
        assert_eq!(of("/vendor/bin/tool").as_deref(), Some("vendor"));
        assert_eq!(of("/vendor/binary/tool"), None);
        assert_eq!(of("/gone/tool"), None);
    }

    #[test]
    fn namespaces() {
        let all = namespaces_of(&values_of(TEXT, "system")).unwrap();
        let names: Vec<&str> = all.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["default", "art", "sphal"]);
        assert_eq!(all[0].search, ["/system/${LIB}", "/system_ext/${LIB}"]);
        let shared: Vec<Option<usize>> = all[0]
            .links
            .iter()
            .map(|l| l.shared.as_ref().map(Vec::len))
            .collect();
        assert_eq!(shared, [Some(2), None]);
        // A link that shares nothing: the file is in error.
        assert_eq!(namespaces_of(&values_of(TEXT, "vendor")), None);
        assert_eq!(linked(&all, 0, "libart.so"), [1, 2]);
        assert_eq!(linked(&all, 0, "libx.so"), [2]);
        assert!(linked(&all, 1, "libart.so").is_empty());
    }

    #[test]
    fn what_a_namespace_takes() {
        let namespace = Namespace {
            isolated: true,
            search: vec!["/system/lib64".into()],
            permitted: vec!["/data".into()],
            ..Namespace::default()
        };
        for (path, taken) in [
            ("/system/lib64/liba.so", true),
            ("/system/lib64/hw/liba.so", false),
            ("/data/a/b/liba.so", true),
            ("/database/liba.so", false),
            ("/given/liba.so", true),
            ("/vendor/lib64/liba.so", false),
        ] {
            assert_eq!(namespace.takes(path, &["/given".into()]), taken, "{path}");
        }
        let only = Namespace {
            allowed: vec!["libb.so".into()],
            ..namespace
        };
        assert!(!only.takes("/system/lib64/liba.so", &[]));
        assert!(only.takes("/system/lib64/libb.so", &[]));
    }
}
