//! What .NET's own host (`hostfxr`, `hostpolicy`) gives a program: which
//! shared frameworks, and by the program's `.deps.json` and theirs, which
//! file each assembly's name is, and where native libraries are looked for.
//!
//! As dotnet/runtime's docs/design/features describe it (host-probing.md,
//! framework-version-resolution.md, assembly-conflict-resolution.md), and
//! seen with programs of our own on .NET 8, 10, and 11:
//!
//! - `<program>.runtimeconfig.json` names the frameworks; without one, a
//!   program with a `hostpolicy` beside it brings its own.
//! - `<program>.deps.json` names its assemblies; one it doesn't name isn't
//!   found, though it is beside the program. Without that file, all in the
//!   program's directory are its.
//! - An asset is looked for in the program's directory (one of a package or
//!   project by its file's name, one for a runtime identifier by its path
//!   there), then in `additionalProbingPaths` by its package's path. One
//!   that isn't there is passed over.
//! - Of an assembly both have, the framework's is taken if its assembly
//!   version, then its file version, by the two files, is higher.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::bundled::{Bundled, CONFIGURATION};
use super::versions::{FrameworkVersion, Range, Wanted, roll_forward};
use crate::Found;
use crate::manifest::{Version, version};

/// The most of a JSON file read.
const MAX_JSON: u64 = 1 << 24;
/// The most entries of a directory listed.
const MAX_LISTED: usize = 1 << 16;
/// The most frameworks a program has.
const MAX_FRAMEWORKS: usize = 64;
/// The framework that has the runtime.
pub(crate) const RUNTIME_FRAMEWORK: &str = "Microsoft.NETCore.App";

/// A framework a program asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Framework {
    pub wanted: Wanted,
    /// The version it gets, and its directory.
    pub found: Option<(FrameworkVersion, PathBuf)>,
    /// Where its versions are looked for.
    pub looked_in: Option<PathBuf>,
}

impl Framework {
    pub fn label(&self) -> String {
        let version = self.found.as_ref().map_or(&self.wanted.version, |f| &f.0);
        format!("{} {version}", self.wanted.name)
    }
}

/// The file an assembly's name is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Trusted {
    pub path: PathBuf,
    pub how: Found,
    versions: (Option<Version>, Option<Version>),
}

/// What a program's host makes of its files.
#[derive(Clone, Debug, Default)]
pub(crate) struct Host {
    /// The frameworks, a higher one before those it is made of.
    pub frameworks: Vec<Framework>,
    /// Why the frameworks asked for can't be had together.
    pub conflict: Option<String>,
    /// Whether it brings its own runtime.
    pub self_contained: bool,
    /// The program's `.deps.json`, if there is one.
    pub manifest: Option<PathBuf>,
    /// Each assembly's file, by its name (lower case).
    pub assemblies: HashMap<String, Trusted>,
    /// Where native libraries are looked for, in order.
    pub native: Vec<(PathBuf, Found)>,
}

/// A program, as its host sees it.
pub(crate) struct Program<'a> {
    /// Its directory.
    pub directory: &'a Path,
    /// Its files that are in its host's own.
    pub bundled: Option<&'a Bundled>,
    /// Its assembly's file name, without extension.
    pub name: &'a str,
    /// The runtime identifiers of the system, the nearest first.
    pub runtimes: &'a [String],
    /// Where .NET is installed.
    pub dotnet: Option<&'a Path>,
    /// The framework it was made for, taken if no file of its says which.
    pub made_for: Option<FrameworkVersion>,
}

/// The JSON in the file at `path`: with comments, as the host reads it.
fn json(path: &Path) -> Option<Value> {
    use std::io::Read as _;
    if !turbonop_mmap::is_local_path(path) {
        return None;
    }
    let mut text = Vec::new();
    if turbonop_member::split(path).is_some() {
        let map = turbonop_member::open(path).ok()?;
        (&*map).take(MAX_JSON).read_to_end(&mut text).ok()?;
    } else {
        if !path.is_file() {
            return None;
        }
        let file = std::fs::File::open(path).ok()?;
        file.take(MAX_JSON).read_to_end(&mut text).ok()?;
    }
    let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&text);
    serde_json::from_slice(text)
        .or_else(|_| serde_json::from_slice(&without_comments(text)))
        .ok()
}

/// `text` with spaces for its `//` and `/* */` comments.
fn without_comments(text: &[u8]) -> Vec<u8> {
    let mut out = text.to_vec();
    let mut at = 0;
    let mut quoted = false;
    while at < out.len() {
        match (quoted, out[at], out.get(at + 1)) {
            (true, b'\\', _) => at += 1,
            (_, b'"', _) => quoted = !quoted,
            (false, b'/', Some(&next @ (b'/' | b'*'))) => {
                let rest = &text[at + 2..];
                let length = if next == b'/' {
                    rest.iter().position(|&b| b == b'\n')
                } else {
                    rest.windows(2).position(|w| w == b"*/").map(|n| n + 2)
                };
                let end = length.map_or(out.len(), |n| at + 2 + n);
                out[at..end].fill(b' ');
                at = end;
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    out
}

/// What a `.runtimeconfig.json` says.
#[derive(Default)]
struct Configuration {
    frameworks: Vec<Wanted>,
    self_contained: bool,
    probing: Vec<PathBuf>,
}

fn configuration(path: &Path) -> Option<Configuration> {
    let all = json(path)?;
    let options = all.get("runtimeOptions")?;
    let text = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).map(str::to_string);
    let own = text(options, "rollForward").and_then(|t| roll_forward(&t));
    let framework = |v: &Value| {
        let (range, highest) = text(v, "rollForward")
            .and_then(|t| roll_forward(&t))
            .or(own)
            .unwrap_or((Range::Minor, false));
        Some(Wanted {
            name: text(v, "name").filter(|n| is_name(n))?,
            version: FrameworkVersion::parse(&text(v, "version")?)?,
            range,
            highest,
        })
    };
    let list = |key: &str| {
        options
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    Some(Configuration {
        frameworks: options
            .get("framework")
            .into_iter()
            .chain(list("frameworks"))
            .filter_map(framework)
            .take(MAX_FRAMEWORKS)
            .collect(),
        self_contained: options.get("includedFrameworks").is_some(),
        probing: list("additionalProbingPaths")
            .filter_map(Value::as_str)
            .map(PathBuf::from)
            .collect(),
    })
}

/// Whether `name` is a directory's or file's name, and no path.
fn is_name(name: &str) -> bool {
    crate::search::is_relative_name(name) && !name.contains(['/', '\\'])
}

/// Finding the frameworks a program asks for, and those they are made of.
struct Resolution<'a> {
    dotnet: Option<&'a Path>,
    /// What is asked of each so far, by all that ask.
    asked: Vec<Wanted>,
    found: Vec<Framework>,
}

/// What stops a round of [`Resolution::add`].
enum Stop {
    /// More is asked of a framework found already: begin again.
    Again,
    /// Two versions asked for don't go together.
    Conflict(String),
}

impl Resolution<'_> {
    fn add(&mut self, wanted: &[Wanted], highest: bool) -> Result<(), Stop> {
        let wanted: Vec<Wanted> = wanted
            .iter()
            .map(|w| Wanted {
                highest: w.highest || highest,
                ..w.clone()
            })
            .collect();
        for w in &wanted {
            if !self.asked.iter().any(|a| a.name == w.name) {
                self.asked.push(w.clone());
            }
        }
        for w in &wanted {
            let Some(place) = self.asked.iter().position(|a| a.name == w.name) else {
                continue;
            };
            let both = self.asked[place].with(w).ok_or_else(|| {
                Stop::Conflict(format!(
                    "{} is asked for as {} and as {}, and neither will do for the other",
                    w.name, self.asked[place].version, w.version
                ))
            })?;
            let changed = both != self.asked[place];
            self.asked[place] = both.clone();
            if self.found.iter().any(|f| f.wanted.name == w.name) {
                if changed {
                    return Err(Stop::Again);
                }
                continue;
            }
            if self.found.len() >= MAX_FRAMEWORKS {
                return Ok(());
            }
            let framework = find(self.dotnet, both);
            let directory = framework.found.as_ref().map(|f| f.1.clone());
            let highest = framework.wanted.highest;
            let own = format!("{}.runtimeconfig.json", w.name);
            self.found.push(framework);
            if let Some(c) = directory.and_then(|d| configuration(&d.join(own))) {
                self.add(&c.frameworks, highest)?;
            }
        }
        Ok(())
    }
}

/// The framework `wanted`, as `dotnet` has it.
fn find(dotnet: Option<&Path>, wanted: Wanted) -> Framework {
    let looked_in = dotnet.map(|d| d.join("shared").join(&wanted.name));
    let installed: Vec<FrameworkVersion> = looked_in
        .iter()
        .flat_map(|d| directory(d))
        .filter_map(|name| FrameworkVersion::parse(&name))
        .collect();
    let version = wanted.choose(&installed).cloned();
    Framework {
        found: version
            .zip(looked_in.as_ref())
            .map(|(v, d)| (v.clone(), d.join(v.to_string()))),
        wanted,
        looked_in,
    }
}

/// The directories of the runtimes that `dotnet` has.
pub(crate) fn runtimes(dotnet: &Path) -> Vec<PathBuf> {
    let all = dotnet.join("shared").join(RUNTIME_FRAMEWORK);
    let versions = directory(&all).into_iter();
    versions.map(|version| all.join(version)).collect()
}

/// The names in the directory `path`, in order.
fn directory(path: &Path) -> Vec<String> {
    if !turbonop_mmap::is_local_path(path) {
        return Vec::new();
    }
    let entries = std::fs::read_dir(path).into_iter().flatten().flatten();
    let mut names: Vec<String> = entries
        .take(MAX_LISTED)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The frameworks `wanted` comes to, and why they can't be had together.
fn frameworks(dotnet: Option<&Path>, wanted: &[Wanted]) -> (Vec<Framework>, Option<String>) {
    let mut asked = Vec::new();
    // (Each round asks for a higher version of one.)
    for _ in 0..MAX_FRAMEWORKS {
        let mut round = Resolution {
            dotnet,
            asked,
            found: Vec::new(),
        };
        let conflict = match round.add(wanted, false) {
            Ok(()) => None,
            Err(Stop::Conflict(why)) => Some(why),
            Err(Stop::Again) => {
                asked = round.asked;
                continue;
            }
        };
        // (The one all are made of is last.)
        let mut found = round.found;
        found.sort_by_key(|f| f.wanted.name == RUNTIME_FRAMEWORK);
        return (found, conflict);
    }
    (Vec::new(), None)
}

/// The highest `hostfxr` that `dotnet` has: its directory.
pub(crate) fn resolver_directory(dotnet: &Path) -> Option<PathBuf> {
    let all = dotnet.join("host").join("fxr");
    let versions = directory(&all);
    let versions = versions.iter().filter_map(|n| FrameworkVersion::parse(n));
    Some(all.join(versions.max()?.to_string()))
}

/// A file a `.deps.json` names.
struct Asset {
    /// Its path in its package.
    path: String,
    /// Its package's.
    package: String,
    /// Whether it is for one runtime identifier.
    of_runtime: bool,
    /// Where it is from the program's directory, if the file says.
    local: Option<String>,
    versions: (Option<Version>, Option<Version>),
}

/// The assemblies, and the native libraries, that the `.deps.json` in `all`
/// names, for the first of the identifiers `runtimes` that each package has.
fn assets(all: &Value, runtimes: &[String]) -> (Vec<Asset>, Vec<Asset>) {
    let (mut assemblies, mut native) = (Vec::new(), Vec::new());
    let text = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).map(str::to_string);
    let targets = all.get("targets").and_then(Value::as_object);
    let named = all.get("runtimeTarget").and_then(|t| match t {
        Value::String(name) => Some(name.clone()),
        other => text(other, "name"),
    });
    let Some(packages) = targets
        .and_then(|t| named.and_then(|n| t.get(&n)).or_else(|| t.values().next()))
        .and_then(Value::as_object)
    else {
        return (assemblies, native);
    };
    for (name, package) in packages {
        let path = all
            .get("libraries")
            .and_then(|l| l.get(name))
            .and_then(|l| text(l, "path"))
            .unwrap_or_else(|| name.clone());
        let asset = |(file, about): (&String, &Value), of_runtime| Asset {
            path: file.clone(),
            package: path.clone(),
            of_runtime,
            local: text(about, "localPath"),
            versions: (
                text(about, "assemblyVersion").and_then(|t| version(&t)),
                text(about, "fileVersion").and_then(|t| version(&t)),
            ),
        };
        for (kind, out) in [("runtime", &mut assemblies), ("native", &mut native)] {
            let of = |key: &str| {
                package
                    .get(key)
                    .and_then(Value::as_object)
                    .into_iter()
                    .flatten()
            };
            let for_one = || {
                of("runtimeTargets")
                    .filter(|(_, about)| text(about, "assetType").as_deref() == Some(kind))
            };
            let best = runtimes
                .iter()
                .find(|r| for_one().any(|(_, a)| text(a, "rid").as_ref() == Some(*r)));
            match best {
                Some(runtime) => out.extend(
                    for_one()
                        .filter(|(_, a)| text(a, "rid").as_ref() == Some(runtime))
                        .map(|a| asset(a, true)),
                ),
                None => out.extend(of(kind).map(|a| asset(a, false))),
            }
        }
    }
    (assemblies, native)
}

/// Where the files of one `.deps.json` are looked for.
struct Places<'a> {
    /// The program's own file, which is looked in before its directory.
    bundled: Option<&'a Bundled>,
    directory: &'a Path,
    how: Found,
    packages: &'a [PathBuf],
}

impl Places<'_> {
    fn find(&self, asset: &Asset) -> Option<(PathBuf, Found)> {
        let inside = |path: &str| {
            crate::search::is_relative_name(path).then(|| PathBuf::from(path.replace('\\', "/")))
        };
        let path = inside(&asset.path)?;
        let own = match (&asset.local, asset.of_runtime) {
            (Some(local), _) => inside(local)?,
            (None, true) => path.clone(),
            (None, false) => PathBuf::from(path.file_name()?),
        };
        let in_program = |b: &Bundled| Some((b.path(own.to_str()?)?, Found::Bundle));
        if let Some(found) = self.bundled.and_then(in_program) {
            return Some(found);
        }
        let package = inside(&asset.package);
        let elsewhere = self
            .packages
            .iter()
            .filter_map(|p| Some((p.join(package.as_ref()?).join(&path), Found::PackageDir)));
        std::iter::once((self.directory.join(own), self.how))
            .chain(elsewhere)
            .find(|(p, _)| turbonop_mmap::is_local_path(p) && p.is_file())
    }
}

impl Host {
    pub fn new(program: &Program<'_>) -> Self {
        let beside = |suffix: &str| {
            let name = format!("{}{suffix}", program.name);
            let bundled = program.bundled.and_then(|b| b.path(&name));
            bundled.unwrap_or_else(|| program.directory.join(name))
        };
        let own = configuration(&beside(CONFIGURATION));
        let development = configuration(&beside(".runtimeconfig.dev.json"));
        let brings_host = ["hostpolicy.dll", "libhostpolicy.so", "libhostpolicy.dylib"]
            .iter()
            .any(|name| program.directory.join(name).is_file());
        let mut host = Host {
            self_contained: match &own {
                Some(c) => c.self_contained || (c.frameworks.is_empty() && brings_host),
                None => brings_host,
            },
            ..Host::default()
        };
        let mut packages = Vec::new();
        for c in [&own, &development].into_iter().flatten() {
            packages.extend(c.probing.iter().cloned());
        }
        let wanted = match (&own, &program.made_for) {
            _ if host.self_contained => Vec::new(),
            (Some(c), _) => c.frameworks.clone(),
            (None, Some(version)) => vec![Wanted {
                name: RUNTIME_FRAMEWORK.into(),
                version: version.clone(),
                range: Range::Minor,
                highest: false,
            }],
            (None, None) => Vec::new(),
        };
        (host.frameworks, host.conflict) = frameworks(program.dotnet, &wanted);

        let manifest = beside(".deps.json");
        let is_bundled = turbonop_member::split(&manifest).is_some();
        host.manifest = (is_bundled || manifest.is_file()).then(|| manifest.clone());
        host.add(
            &manifest,
            &Places {
                bundled: program.bundled,
                directory: program.directory,
                how: Found::AppDir,
                packages: &packages,
            },
            program.runtimes,
        );
        let found = host.frameworks.iter();
        let found: Vec<(String, PathBuf)> = found
            .filter_map(|f| Some((f.wanted.name.clone(), f.found.as_ref()?.1.clone())))
            .collect();
        for (name, directory) in found {
            host.add(
                &directory.join(format!("{name}.deps.json")),
                &Places {
                    bundled: None,
                    directory: &directory,
                    how: Found::SharedFramework,
                    packages: &[],
                },
                program.runtimes,
            );
            host.look_in(directory, Found::SharedFramework);
        }
        host
    }

    /// Adds what the `.deps.json` at `manifest` names, in `places`; without
    /// one, all that is there.
    fn add(&mut self, manifest: &Path, places: &Places<'_>, runtimes: &[String]) {
        let Some(all) = json(manifest) else {
            let bundled = places.bundled.into_iter();
            let bundled = bundled.flat_map(|b| b.names().filter_map(|n| Some((n, b.path(n)?))));
            let mut names: Vec<(String, PathBuf, Found)> = bundled
                .map(|(name, path)| (name.to_string(), path, Found::Bundle))
                .collect();
            let beside = directory(places.directory).into_iter();
            names.extend(beside.map(|name| {
                let path = places.directory.join(&name);
                (name, path, places.how)
            }));
            for extension in [".ni.dll", ".dll", ".ni.exe", ".exe"] {
                for (name, path, how) in &names {
                    let Some(stem) = name
                        .to_lowercase()
                        .strip_suffix(extension)
                        .map(str::to_string)
                    else {
                        continue;
                    };
                    self.assemblies.entry(stem).or_insert_with(|| Trusted {
                        path: path.clone(),
                        how: *how,
                        versions: (None, None),
                    });
                }
            }
            if let Some(b) = places.bundled {
                self.look_in(b.directory(), Found::Bundle);
            }
            self.look_in(places.directory.to_path_buf(), places.how);
            return;
        };
        let (assemblies, native) = assets(&all, runtimes);
        for asset in &assemblies {
            let file = asset.path.rsplit(['/', '\\']).next().unwrap_or(&asset.path);
            let Some((stem, _)) = file.rsplit_once('.') else {
                continue;
            };
            let stem = stem.to_lowercase();
            // (The higher of two, by what the two files say; else the first.)
            let known = self.assemblies.get(&stem);
            if known.is_some_and(|k| k.versions >= asset.versions) {
                continue;
            }
            if let Some((path, how)) = places.find(asset) {
                self.assemblies.insert(
                    stem,
                    Trusted {
                        path,
                        how,
                        versions: asset.versions,
                    },
                );
            }
        }
        for asset in &native {
            if let Some((path, how)) = places.find(asset) {
                self.look_in(crate::search::directory_of(&path), how);
            }
        }
    }

    fn look_in(&mut self, directory: PathBuf, how: Found) {
        if !self.native.iter().any(|(d, _)| *d == directory) {
            self.native.push((directory, how));
        }
    }

    /// The runtime's own directory: the framework's that has it, or the
    /// program's, that brings it.
    pub fn runtime_directory(&self, program: &Path) -> Option<PathBuf> {
        if self.self_contained {
            return Some(program.to_path_buf());
        }
        let frameworks = self.frameworks.iter();
        frameworks
            .filter(|f| f.wanted.name == RUNTIME_FRAMEWORK)
            .find_map(|f| Some(f.found.as_ref()?.1.clone()))
    }
}

/// The runtime identifiers of a system: the nearest first, as .NET 8 and
/// later look for them (`win-x64`, `win`, `any`), then those of versions of
/// Windows, which earlier ones took.
pub(crate) fn runtime_identifiers(system: &str, arch: &str, version: Option<u32>) -> Vec<String> {
    let mut out = Vec::new();
    // (Before .NET 8, `win10-x64` and the like, the nearest first.)
    if system == "win" && version.is_some_and(|v| v < 8) {
        for v in ["10", "81", "8", "7"] {
            out.push(format!("win{v}-{arch}"));
        }
        out.push(format!("win-{arch}"));
        out.extend(["10", "81", "8", "7"].map(|v| format!("win{v}")));
    } else {
        out.push(format!("{system}-{arch}"));
    }
    out.push(system.to_string());
    if system != "win" {
        out.push("unix".into());
    }
    out.extend(["any".to_string(), "base".to_string()]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments() {
        let text = br#"{ // one
  "a//b": "/* no */ \" // no", /* two
  */ "c": 1 }"#;
        let value: Value = serde_json::from_slice(&without_comments(text)).unwrap();
        assert_eq!(value["a//b"], "/* no */ \" // no");
        assert_eq!(value["c"], 1);
        for odd in [&b"/"[..], b"/*", b"//", b"\"\\", b"/**", b""] {
            assert_eq!(without_comments(odd).len(), odd.len());
        }
    }

    #[test]
    fn assets_for_a_runtime() {
        let all: Value = serde_json::from_str(
            r#"{"runtimeTarget": {"name": "T"}, "targets": {"Other": {}, "T": {
              "P/1.0.0": {
                "runtime": {"lib/a.dll": {"assemblyVersion": "1.2.0.0"}},
                "runtimeTargets": {
                  "runtimes/win/lib/a.dll": {"rid": "win", "assetType": "runtime"},
                  "runtimes/unix/lib/a.dll": {"rid": "unix", "assetType": "runtime"},
                  "runtimes/win-x64/native/n.dll": {"rid": "win-x64", "assetType": "native"},
                  "runtimes/win/native/n.dll": {"rid": "win", "assetType": "native"}}},
              "Q/2.0.0": {"runtime": {"lib/q.dll": {}}}}},
              "libraries": {"P/1.0.0": {"path": "p/1.0.0"}}}"#,
        )
        .unwrap();
        let paths = |list: &[Asset]| -> Vec<String> {
            list.iter()
                .map(|a| format!("{}:{}", a.package, a.path))
                .collect()
        };
        let (assemblies, native) = assets(&all, &runtime_identifiers("win", "x64", Some(8)));
        assert_eq!(
            paths(&assemblies),
            ["p/1.0.0:runtimes/win/lib/a.dll", "Q/2.0.0:lib/q.dll"]
        );
        assert_eq!(paths(&native), ["p/1.0.0:runtimes/win-x64/native/n.dll"]);
        let (assemblies, native) = assets(&all, &runtime_identifiers("osx", "arm64", Some(8)));
        assert_eq!(paths(&assemblies)[0], "p/1.0.0:runtimes/unix/lib/a.dll");
        assert!(native.is_empty());
        let (assemblies, _) = assets(&all, &[]);
        assert_eq!(assemblies[0].versions.0, Some([1, 2, 0, 0]));
    }
}
