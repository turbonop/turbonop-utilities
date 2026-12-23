//! Side-by-side assemblies, found as Windows finds them: in `WinSxS`, by
//! the publisher's policy or the highest version installed, then beside the
//! program. (Seen on Windows 11, with assemblies of our own, Common Controls,
//! and Visual C++ 2008's runtime; the search's order is documented.)
//!
//! - `WinSxS`: an assembly with a publisher's policy (Visual C++ 2008's) is
//!   the version it is redirected to, or exactly the one asked for; one
//!   without, the highest installed of the same major and minor version, if
//!   that is no older than the one asked for.
//! - Beside the program: exactly the version asked for, by a manifest
//!   (`Name.manifest`, or a DLL's own, `Name.dll`) in the program's
//!   directory, its language's, or one of the assembly's name.
//!
//! An assembly's files are those its manifest names, and only those come
//! from it: one missing there isn't looked for elsewhere.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::manifest::{self, Assembly, Manifest, Redirect, Version};

/// The most entries of a directory listed.
const MAX_LISTED: usize = 1 << 20;

/// `WinSxS`: the names (lower case) of the assemblies installed, and of
/// their policies' manifests.
#[derive(Default)]
pub(crate) struct Store {
    root: PathBuf,
    installed: Vec<String>,
    policies: Vec<String>,
}

/// An assembly found: its directory, and its files by name (lower case).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Found {
    pub directory: PathBuf,
    pub files: HashMap<String, PathBuf>,
    /// The assemblies it depends on itself.
    pub dependencies: Vec<Assembly>,
}

/// What became of an assembly looked for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Lookup {
    Found(Found),
    Missing,
    /// Its policy's manifest can't be read, so its version isn't known.
    Unknown(String),
}

impl Store {
    /// The Windows directory `windows`' store.
    pub fn read(windows: &Path) -> Self {
        let root = windows.join("WinSxS");
        let list = |dir: &Path| -> Vec<String> {
            std::fs::read_dir(dir)
                .map(|entries| {
                    entries
                        .flatten()
                        .take(MAX_LISTED)
                        .map(|e| e.file_name().to_string_lossy().to_ascii_lowercase())
                        .collect()
                })
                .unwrap_or_default()
        };
        // (Each has a manifest there; one without files, no directory.)
        let mut installed = Vec::new();
        let mut policies = Vec::new();
        for name in list(&root.join("Manifests")) {
            if name.contains("_policy.") {
                policies.push(name);
            } else if let Some(assembly) = name.strip_suffix(".manifest") {
                installed.push(assembly.to_string());
            }
        }
        if installed.is_empty() {
            installed = list(&root);
        }
        Self {
            root,
            installed,
            policies,
        }
    }

    /// The names of `names` that are of `arch`, `name`, and `token`: each
    /// with its version, and its language.
    fn of<'s>(
        names: &'s [String],
        arch: &str,
        name: &str,
        token: &str,
    ) -> impl Iterator<Item = (&'s str, Version, &'s str)> {
        let prefix = format!("{arch}_{}_{token}_", shortened(&name.to_ascii_lowercase()));
        names.iter().filter_map(move |n| {
            let mut rest = n.strip_prefix(&prefix)?.split('_');
            let version = manifest::version(rest.next()?)?;
            Some((n.as_str(), version, rest.next()?))
        })
    }

    /// The assembly `wanted` of `arch`, installed.
    fn find(&self, wanted: &Assembly, arch: &str) -> Lookup {
        let Some(version) = manifest::version(&wanted.version) else {
            return Lookup::Missing;
        };
        let policy = Self::of(
            &self.policies,
            arch,
            &format!("policy.{}.{}.{}", version[0], version[1], wanted.name),
            &wanted.token,
        )
        .max_by_key(|(_, v, _)| *v);
        let installed: Vec<_> = Self::of(&self.installed, arch, &wanted.name, &wanted.token)
            .filter(|(_, _, language)| {
                *language == "none"
                    || wanted.language == *language
                    || matches!(wanted.language.as_str(), "" | "*" | "neutral")
            })
            .collect();
        let chosen = if let Some((policy, ..)) = policy {
            let path = self.root.join("Manifests").join(policy);
            let Some(policy) = read(&path) else {
                return Lookup::Unknown(format!(
                    "its publisher's policy, {}, is compressed",
                    path.display()
                ));
            };
            let version = redirected(&policy.redirects, wanted, version);
            installed.into_iter().find(|(_, v, _)| *v == version)
        } else {
            installed
                .into_iter()
                .filter(|(_, v, _)| v[..2] == version[..2] && *v >= version)
                .max_by_key(|(_, v, _)| *v)
        };
        let Some((name, ..)) = chosen else {
            return Lookup::Missing;
        };
        let directory = self.root.join(name);
        if let Some(m) = read(&self.root.join("Manifests").join(format!("{name}.manifest"))) {
            return Lookup::Found(found(directory, m));
        }
        // (A manifest that can't be read, as most of the system's own are
        // compressed: the files that are there.)
        let files = {
            std::fs::read_dir(&directory)
                .map(|entries| {
                    entries
                        .flatten()
                        .take(MAX_LISTED)
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default()
        };
        Lookup::Found(found(
            directory,
            Manifest {
                files,
                ..Manifest::default()
            },
        ))
    }
}

/// An assembly's name as `WinSxS` has it: one longer than 40 characters
/// without its middle.
fn shortened(name: &str) -> String {
    const LONGEST: usize = 40;
    const KEPT: usize = 19;
    let count = name.chars().count();
    if count <= LONGEST {
        return name.to_string();
    }
    let first: String = name.chars().take(KEPT).collect();
    let last: String = name.chars().skip(count - KEPT).collect();
    format!("{first}..{last}")
}

fn found(directory: PathBuf, manifest: Manifest) -> Found {
    Found {
        dependencies: manifest.dependencies,
        files: manifest
            .files
            .into_iter()
            // (A name, not a path out of the assembly.)
            .filter(|f| crate::search::is_relative_name(f))
            .map(|f| (f.to_ascii_lowercase(), directory.join(f)))
            .collect(),
        directory,
    }
}

/// The version `redirects` put in place of `version` of `wanted`.
fn redirected(redirects: &[Redirect], wanted: &Assembly, version: Version) -> Version {
    redirects
        .iter()
        .find(|r| {
            r.assembly.name.eq_ignore_ascii_case(&wanted.name)
                && (r.assembly.token.is_empty() || r.assembly.token == wanted.token)
                && r.from.0 <= version
                && version <= r.from.1
        })
        .and_then(|r| manifest::version(&r.to))
        .unwrap_or(version)
}

/// The most of a manifest file read (as much as is parsed).
const MAX_MANIFEST: u64 = 1 << 20;

/// `path`, or what is there by its last name in another case (as Windows
/// finds it), where files' names have one.
fn in_any_case(path: &Path) -> PathBuf {
    if !cfg!(windows)
        && !path.exists()
        && turbonop_mmap::is_local_path(path)
        && let (Some(directory), Some(name)) = (path.parent(), path.file_name())
        && let Ok(entries) = std::fs::read_dir(directory)
        && let Some(entry) = entries
            .flatten()
            .take(MAX_LISTED)
            .find(|e| e.file_name().eq_ignore_ascii_case(name))
    {
        return entry.path();
    }
    path.to_path_buf()
}

/// The manifest file at `path`; `None` if there is none, or it is
/// compressed (`DCM`, as Windows keeps its own).
pub(crate) fn read(path: &Path) -> Option<Manifest> {
    use std::io::Read as _;
    let path = &in_any_case(path);
    if !turbonop_mmap::is_local_path(path) || !path.is_file() {
        return None;
    }
    let mut data = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_MANIFEST)
        .read_to_end(&mut data)
        .ok()?;
    (!data.starts_with(b"DCM")).then(|| manifest::parse(&data))
}

/// Finds `wanted`, a dependency of an image of `arch` in `directory`:
/// installed in `store`, else private to that directory. `redirects`: the
/// program's configuration's.
pub(crate) fn find(
    store: Option<&Store>,
    wanted: &Assembly,
    arch: &str,
    directory: &Path,
    redirects: &[Redirect],
) -> Lookup {
    let mut wanted = wanted.clone();
    if let Some(v) = manifest::version(&wanted.version) {
        let [a, b, c, d] = redirected(redirects, &wanted, v);
        wanted.version = format!("{a}.{b}.{c}.{d}");
    }
    let arch = match wanted.arch.as_str() {
        "" | "*" => arch.to_string(),
        a => a.to_string(),
    };
    match store.map(|s| s.find(&wanted, &arch)) {
        None | Some(Lookup::Missing) => {}
        Some(other) => return other,
    }
    for d in private(&wanted, directory) {
        let name = &wanted.name;
        let candidates = [
            embedded(&d.join(format!("{name}.dll"))),
            read(&d.join(format!("{name}.manifest"))),
        ];
        for m in candidates.into_iter().flatten() {
            let same = m.identity.as_ref().is_some_and(|i| {
                i.name.eq_ignore_ascii_case(name)
                    && manifest::version(&i.version) == manifest::version(&wanted.version)
                    && i.token == wanted.token
            });
            if same {
                return Lookup::Found(found(d, m));
            }
        }
    }
    Lookup::Missing
}

/// The directories an assembly private to an image in `directory` may be
/// in: the language's, the image's, or one of the assembly's name there.
fn private(wanted: &Assembly, directory: &Path) -> Vec<PathBuf> {
    let name = &wanted.name;
    let mut directories = Vec::new();
    if !crate::search::is_relative_name(name) {
        return directories;
    }
    if !matches!(wanted.language.as_str(), "" | "*" | "neutral")
        && crate::search::is_relative_name(&wanted.language)
    {
        let own = in_any_case(&directory.join(&wanted.language));
        directories.extend([own.clone(), in_any_case(&own.join(name))]);
    }
    directories.extend([directory.to_path_buf(), in_any_case(&directory.join(name))]);
    directories
}

/// Where an assembly `wanted` was looked for, and isn't.
pub(crate) fn places(store: Option<&Store>, wanted: &Assembly, directory: &Path) -> Vec<PathBuf> {
    let file = format!("{}.manifest", wanted.name);
    store
        .map(|s| s.root.join("Manifests").join(&file))
        .into_iter()
        .chain(
            private(wanted, directory)
                .into_iter()
                .map(|d| d.join(&file)),
        )
        .collect()
}

/// The manifest in the DLL at `path`, if it has one.
fn embedded(path: &Path) -> Option<Manifest> {
    let path = &in_any_case(path);
    if !turbonop_mmap::is_local_path(path) || !path.is_file() {
        return None;
    }
    let map = turbonop_mmap::Mmap::open_named(path).ok()?;
    let pe = turbonop_pe_image::ImageFile::parse(&map).ok()?;
    crate::pe::manifest_resource(&pe, &[1, 2]).map(manifest::parse)
}
