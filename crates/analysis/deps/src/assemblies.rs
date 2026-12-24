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
//! from it: one missing there isn't looked for elsewhere. Windows keeps most
//! of the store's manifests and policies compressed, as deltas from one that
//! the servicing stack has (see `turbonop_msdelta`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use turbonop_coff::Machine;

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
    /// Whether the system is for ARM64: it runs x64 programs too, on the
    /// same assemblies.
    arm64: bool,
    /// The user's languages, where the system is the one running.
    languages: Option<Vec<String>>,
    /// What its compressed manifests are deltas from, once looked for.
    base: std::cell::OnceCell<Option<Vec<u8>>>,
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
    /// Which it is isn't known: its policy's manifest can't be read, or the
    /// user's language decides.
    Unknown(String),
}

impl Store {
    /// The Windows directory `windows`' store; `running`: whether that is the
    /// system running.
    pub fn read(windows: &Path, running: bool) -> Self {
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
            arm64: crate::pe::system_machine(windows) == Some(Machine::ARM64),
            languages: running
                .then(turbonop_windows_settings::user_languages)
                .filter(|l| !l.is_empty()),
            base: std::cell::OnceCell::new(),
        }
    }

    /// What the compressed manifests are deltas from: a resource of the
    /// newest servicing stack's `wcp.dll`. (Those installed side by side
    /// have the same one.)
    fn base(&self) -> Option<&[u8]> {
        const STACK: &str = "_microsoft-windows-servicingstack_31bf3856ad364e35_";
        let read = || {
            let mut stacks: Vec<(Version, &String)> = self
                .installed
                .iter()
                .filter_map(|n| {
                    let (_, rest) = n.split_once(STACK)?;
                    Some((manifest::version(rest.split('_').next()?)?, n))
                })
                .collect();
            stacks.sort_by(|a, b| b.cmp(a));
            stacks.iter().find_map(|(_, name)| {
                let directory = in_any_case(&self.root.join(name));
                let path = in_any_case(&directory.join("wcp.dll"));
                if !turbonop_mmap::is_local_path(&path) || !path.is_file() {
                    return None;
                }
                let map = turbonop_mmap::Mmap::open_named(&path).ok()?;
                let pe = turbonop_pe_image::ImageFile::parse(&map).ok()?;
                let (kind, name) = turbonop_msdelta::BASE_MANIFEST;
                crate::pe::resource(&pe, kind, Some(name)).map(<[u8]>::to_vec)
            })
        };
        self.base.get_or_init(read).as_deref()
    }

    /// The manifest `name` it has, expanded if it is compressed; `None` if
    /// it has none, or that can't be done.
    fn manifest(&self, name: &str) -> Option<Manifest> {
        let data = read_file(&self.root.join("Manifests").join(name))?;
        if !turbonop_msdelta::is_compressed_manifest(&data) {
            return (!data.starts_with(b"DCM")).then(|| manifest::parse(&data));
        }
        let expanded = turbonop_msdelta::manifest(&data, self.base()?, MAX_EXPANDED).ok()?;
        Some(manifest::parse(&expanded))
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

    /// The names installed that are the assembly `wanted` asks for, of the
    /// store's `arch`, of any version and language.
    fn installed<'s>(&'s self, wanted: &Assembly, arch: &str) -> Vec<(&'s str, Version, &'s str)> {
        Self::of(&self.installed, arch, &wanted.name, &wanted.token).collect()
    }

    /// The assembly `wanted` of `arch`, installed.
    fn find(&self, wanted: &Assembly, arch: &str) -> Lookup {
        let arches: &[&str] = match arch {
            // (An ARM64 system has one for both, though a manifest asks for
            // the other's.)
            "amd64" | "arm64" if self.arm64 => &["arm64", "amd64"],
            _ => &[arch],
        };
        arches
            .iter()
            .map(|arch| self.find_of(wanted, arch))
            .find(|found| *found != Lookup::Missing)
            .unwrap_or(Lookup::Missing)
    }

    /// Which of `languages`, those that there is an assembly for, the user's
    /// is (`None`: none of them), or why that isn't known.
    fn of_user<'l>(&self, languages: &[&'l str]) -> Result<Option<&'l str>, String> {
        if languages.is_empty() {
            return Ok(None);
        }
        let Some(users) = &self.languages else {
            return Err(match languages {
                [one] => format!("there is one for one language, {one}, and the user's decides"),
                many => format!(
                    "there is one for each of {} languages, and the user's decides",
                    many.len()
                ),
            });
        };
        // (Each, or what it is a variety of: `en-US`, `en`.)
        Ok(users
            .iter()
            .flat_map(|user| {
                std::iter::successors(Some(user.as_str()), |l| Some(l.rsplit_once('-')?.0))
            })
            .find_map(|user| {
                let same = |l: &&&str| l.eq_ignore_ascii_case(user);
                languages.iter().find(same).copied()
            }))
    }

    /// The assembly `wanted` of the store's `arch`, installed.
    fn find_of(&self, wanted: &Assembly, arch: &str) -> Lookup {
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
        let mut installed = self.installed(wanted, arch);
        if let Some((policy, ..)) = policy {
            let Some(policy) = self.manifest(policy) else {
                return Lookup::Unknown(format!(
                    "its publisher's policy, {}, can't be read",
                    self.root.join("Manifests").join(policy).display()
                ));
            };
            let version = redirected(&policy.redirects, wanted, version);
            installed.retain(|(_, v, _)| *v == version);
        } else {
            installed.retain(|(_, v, _)| v[..2] == version[..2] && *v >= version);
        }
        match language(wanted) {
            Language::Neutral => installed.retain(|(.., l)| *l == "none"),
            Language::One(wanted) => installed.retain(|(.., l)| *l == wanted),
            Language::Users => {
                let mut languages: Vec<&str> = installed.iter().map(|(.., l)| *l).collect();
                languages.retain(|l| *l != "none");
                languages.sort_unstable();
                languages.dedup();
                match self.of_user(&languages) {
                    Ok(language) => {
                        let language = language.unwrap_or("none").to_string();
                        installed.retain(|(.., l)| *l == language);
                    }
                    Err(why) => return Lookup::Unknown(why),
                }
            }
        }
        let chosen = installed.into_iter().max_by_key(|(_, v, _)| *v);
        let Some((name, ..)) = chosen else {
            return Lookup::Missing;
        };
        let directory = self.root.join(name);
        if let Some(m) = self.manifest(&format!("{name}.manifest")) {
            // (Most of what is installed is parts of Windows, not assemblies
            // a program can ask for.)
            return if m.identity.as_ref().is_none_or(|i| i.kind == KIND) {
                Lookup::Found(found(directory, m))
            } else {
                Lookup::Missing
            };
        }
        // (A manifest that can't be read: the files that are there.)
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

/// The languages that will do.
enum Language<'w> {
    /// None in particular: what an assembly without one is.
    Neutral,
    /// The one named, and no other.
    One(&'w str),
    /// The user's, or what it is a variety of; or else none in particular.
    Users,
}

/// The languages of the assembly `wanted` (or of one's own identity).
fn language(wanted: &Assembly) -> Language<'_> {
    match wanted.language.as_str() {
        "" | "neutral" => Language::Neutral,
        "*" => Language::Users,
        l => Language::One(l),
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

/// The type of the assemblies in `WinSxS` that a program can ask for. (Private
/// ones have any, or none: the one that is asked for.)
pub(crate) const KIND: &str = "win32";

/// The most of a manifest file read (as much as is parsed).
const MAX_MANIFEST: u64 = 1 << 20;

/// The largest manifest a compressed one is expanded to.
const MAX_EXPANDED: usize = 1 << 24;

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

/// The manifest file at `path`, if there is one.
pub(crate) fn read(path: &Path) -> Option<Manifest> {
    read_file(path).map(|data| manifest::parse(&data))
}

/// The contents of the manifest file at `path`, if there is one.
fn read_file(path: &Path) -> Option<Vec<u8>> {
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
    Some(data)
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
    // (`*` is the process's. Without one, it is one that has none either.)
    if wanted.arch == "*" {
        wanted.arch = arch.to_string();
    }
    let arch = wanted.arch.clone();
    let installed = store.filter(|_| wanted.kind == KIND);
    match installed.map(|s| s.find(&wanted, &arch)) {
        None | Some(Lookup::Missing) => {}
        Some(other) => return other,
    }
    // (For `*`, the user's language first, by its own directory.)
    if matches!(language(&wanted), Language::Users) {
        let languages = private_languages(&wanted, directory, store);
        let names: Vec<&str> = languages.iter().map(String::as_str).collect();
        match store.map_or_else(|| Store::default().of_user(&names), |s| s.of_user(&names)) {
            Ok(None) => wanted.language = String::new(),
            Ok(Some(l)) => wanted.language = l.to_ascii_lowercase(),
            Err(why) => return Lookup::Unknown(why),
        }
    }
    private_one(&wanted, directory, store).map_or(Lookup::Missing, Lookup::Found)
}

/// The assembly `wanted`, of a language or none, private to `directory`.
fn private_one(wanted: &Assembly, directory: &Path, store: Option<&Store>) -> Option<Found> {
    private(wanted, directory).into_iter().find_map(|d| {
        let there = [
            embedded(&d.join(format!("{}.dll", wanted.name))),
            read(&d.join(format!("{}.manifest", wanted.name))),
        ];
        let is_it = |m: &Manifest| {
            m.identity
                .as_ref()
                .is_some_and(|i| is_same(wanted, i, store))
        };
        let m = there.into_iter().flatten().find(is_it)?;
        Some(found(d, m))
    })
}

/// The languages that `directory` has directories of with the assembly
/// `wanted`.
fn private_languages(wanted: &Assembly, directory: &Path, store: Option<&Store>) -> Vec<String> {
    let mut languages = subdirectories(directory);
    languages.retain(|language| {
        let wanted = Assembly {
            language: language.to_ascii_lowercase(),
            ..wanted.clone()
        };
        private_one(&wanted, directory, store).is_some()
    });
    languages
}

/// Whether `identity` is what `wanted`, of a language or none, asks for.
fn is_same(wanted: &Assembly, identity: &Assembly, store: Option<&Store>) -> bool {
    let both = |arch: &str| matches!(arch, "amd64" | "arm64");
    let either = store.is_some_and(|s| s.arm64) && both(&wanted.arch) && both(&identity.arch);
    identity.kind == wanted.kind
        && identity.name.eq_ignore_ascii_case(&wanted.name)
        && manifest::version(&identity.version)
            .is_some_and(|v| Some(v) == manifest::version(&wanted.version))
        && identity.token == wanted.token
        && match (language(wanted), language(identity)) {
            (Language::Neutral, Language::Neutral) => true,
            (Language::One(a), Language::One(b)) => a == b,
            _ => false,
        }
        && (identity.arch == wanted.arch || either)
}

/// The names of `directory`'s directories.
fn subdirectories(directory: &Path) -> Vec<String> {
    if !turbonop_mmap::is_local_path(directory) {
        return Vec::new();
    }
    let mut out: Vec<String> = std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .take(MAX_LISTED)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    out.sort();
    out
}

/// The directories an assembly private to an image in `directory` may be
/// in: the image's, or its language's there; or one of the assembly's name
/// in that.
fn private(wanted: &Assembly, directory: &Path) -> Vec<PathBuf> {
    let name = &wanted.name;
    let mut directories = Vec::new();
    if !crate::search::is_relative_name(name) {
        return directories;
    }
    let own = match language(wanted) {
        Language::One(l) if crate::search::is_relative_name(l) => in_any_case(&directory.join(l)),
        Language::One(_) => return directories,
        Language::Neutral | Language::Users => directory.to_path_buf(),
    };
    directories.extend([own.clone(), in_any_case(&own.join(name))]);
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

/// The manifest in the DLL at `path`, if it has one: its first, by any ID.
fn embedded(path: &Path) -> Option<Manifest> {
    let path = &in_any_case(path);
    if !turbonop_mmap::is_local_path(path) || !path.is_file() {
        return None;
    }
    let map = turbonop_mmap::Mmap::open_named(path).ok()?;
    let pe = turbonop_pe_image::ImageFile::parse(&map).ok()?;
    crate::pe::manifest_resource(&pe, None).map(manifest::parse)
}
