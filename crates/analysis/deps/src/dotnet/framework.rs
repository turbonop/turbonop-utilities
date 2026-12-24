//! What .NET Framework gives a program: its runtime, and the file of each
//! assembly its assemblies refer to.
//!
//! As Microsoft's "How the Runtime Locates Assemblies" says, and seen with
//! programs of our own on .NET Framework 4.8:
//!
//! 1. The version, by the program's configuration (`<bindingRedirect>`), a
//!    publisher's policy in the global assembly cache, and `machine.config`.
//! 2. An assembly with a public key: the global assembly cache's. One of
//!    .NET Framework's own is the runtime's version, whichever is asked for.
//! 3. The configuration's `<codeBase>` for that version, or nothing.
//! 4. The program's directory: `Name.dll`, `Name\Name.dll`, then the same in
//!    each `privatePath`; then all of these with `.exe`. The first file
//!    there is the one, or none is: of an assembly with a public key, it
//!    must have that key and exactly that version; of one without, only its
//!    name counts.

use std::path::{Path, PathBuf};

use super::assembly::Identity;
use crate::manifest::{Manifest, Redirect, Version, version};
use crate::{Found, assemblies};

/// The most entries of a directory listed.
const MAX_LISTED: usize = 1 << 12;

/// The keys of .NET Framework's own assemblies.
const FRAMEWORK_KEYS: [&str; 3] = ["b77a5c561934e089", "b03f5f7f11d50a3a", "31bf3856ad364e35"];

/// A runtime of .NET Framework.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Runtime {
    /// 2.0's, which 3.0 and 3.5 have too.
    Two,
    /// 4's.
    Four,
}

impl Runtime {
    /// The one `text` names (`v4.0`, `v2.0.50727`), if this knows it.
    fn named(text: &str) -> Option<Self> {
        match text.trim_start_matches(['v', 'V']).split('.').next()? {
            "4" => Some(Runtime::Four),
            "2" | "1" => Some(Runtime::Two),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Runtime::Two => ".NET Framework 2.0 to 3.5",
            Runtime::Four => ".NET Framework 4",
        }
    }

    fn version_directory(self) -> &'static str {
        match self {
            Runtime::Two => "v2.0.50727",
            Runtime::Four => "v4.0.30319",
        }
    }

    /// The DLLs that are the runtime, in its directory: Windows' own
    /// `mscoree.dll` loads the first.
    pub fn parts(self) -> &'static [&'static str] {
        match self {
            Runtime::Two => &["mscoreei.dll", "mscorwks.dll", "mscorjit.dll"],
            Runtime::Four => &["mscoreei.dll", "clr.dll", "clrjit.dll"],
        }
    }
}

/// What .NET Framework makes of a program's files.
#[derive(Clone, Debug)]
pub(crate) struct Framework {
    pub runtime: Runtime,
    /// Its directory, if it is installed.
    pub directory: Option<PathBuf>,
    /// Where it would be.
    pub looked_in: Option<PathBuf>,
    /// The global assembly caches: each one's directory, and what the names
    /// of its assemblies' directories begin with.
    caches: Vec<(PathBuf, &'static str)>,
    /// The program's directory.
    program: PathBuf,
    configuration: Manifest,
    machine: Vec<Redirect>,
}

/// Where an assembly is looked for: the version it must have, and the files,
/// of which the first that is there is it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Lookup {
    /// What is asked for, once redirected.
    pub wanted: Identity,
    pub places: Vec<(PathBuf, Found)>,
    /// Why they aren't known, if they aren't.
    pub unknown: Option<String>,
}

/// The name of the directory of a processor's: of the runtime, and of the
/// global assembly cache.
fn for_processor(arch: &str) -> (&'static str, &'static str) {
    match arch {
        "x64" => ("Framework64", "GAC_64"),
        "arm64" => ("FrameworkArm64", "GAC_Arm64"),
        _ => ("Framework", "GAC_32"),
    }
}

impl Framework {
    /// For the program in `directory`, whose configuration is at `config`,
    /// and whose metadata is for the runtime `made_for`.
    pub fn new(
        windows: Option<&Path>,
        arch: &str,
        directory: &Path,
        config: Option<&Path>,
        made_for: &str,
    ) -> Self {
        let configuration = config.and_then(assemblies::read).unwrap_or_default();
        let (runtimes, cache) = for_processor(arch);
        let place = |runtime: Runtime| {
            let all = windows?.join("Microsoft.NET").join(runtimes);
            Some(all.join(runtime.version_directory()))
        };
        let installed =
            |runtime: Runtime| place(runtime).filter(|d| d.join(runtime.parts()[1]).is_file());
        let own = Runtime::named(made_for).unwrap_or(Runtime::Four);
        // (The first of those it names that is installed; else its own.)
        let mut named = configuration.runtimes.iter();
        let runtime = named
            .find_map(|r| Runtime::named(r).filter(|r| installed(*r).is_some()))
            .unwrap_or(own);
        let mut caches = Vec::new();
        if let Some(windows) = windows {
            if runtime == Runtime::Four {
                let new = windows.join("Microsoft.NET").join("assembly");
                caches.extend([cache, "GAC_MSIL"].map(|d| (new.join(d), "v4.0_")));
            }
            let old = windows.join("assembly");
            caches.extend([cache, "GAC_MSIL", "GAC"].map(|d| (old.join(d), "")));
        }
        let directory_of_runtime = installed(runtime);
        let machine = directory_of_runtime
            .as_ref()
            .and_then(|d| assemblies::read(&d.join("Config").join("machine.config")));
        Self {
            runtime,
            looked_in: place(runtime),
            directory: directory_of_runtime,
            caches,
            program: directory.to_path_buf(),
            configuration,
            machine: machine.unwrap_or_default().redirects,
        }
    }

    /// Where `wanted` is.
    pub fn look_up(&self, wanted: &Identity) -> Lookup {
        let mut wanted = wanted.clone();
        self.redirect(&mut wanted);
        // (The runtime's own is in its directory.)
        if wanted.name.eq_ignore_ascii_case("mscorlib")
            && let Some(directory) = &self.directory
        {
            return Lookup {
                wanted: Identity {
                    version: [if self.runtime == Runtime::Four { 4 } else { 2 }, 0, 0, 0],
                    ..wanted
                },
                places: vec![(directory.join("mscorlib.dll"), Found::RuntimeDir)],
                unknown: None,
            };
        }
        if wanted.token.is_some()
            && let Some((version, path)) = self.cached(&wanted)
        {
            wanted.version = version;
            return Lookup {
                wanted,
                places: vec![(path, Found::GlobalAssemblyCache)],
                unknown: None,
            };
        }
        let same = |a: &crate::manifest::Assembly| is_of(a, &wanted);
        let base = self
            .configuration
            .code_bases
            .iter()
            .find(|c| same(&c.assembly) && version(&c.version) == Some(wanted.version));
        if let Some(base) = base {
            let place = base.place.replace('\\', "/");
            let inside = crate::search::is_relative_name(&place);
            let unknown = format!(
                "the program's configuration says it is at {}, which isn't below its directory",
                base.place
            );
            return Lookup {
                wanted,
                unknown: (!inside).then_some(unknown),
                places: vec![(self.program.join(place), Found::CodeBase)],
            };
        }
        let places = self.probed(&wanted);
        Lookup {
            wanted,
            places,
            unknown: None,
        }
    }

    /// Puts the version the configurations say in place of `wanted`'s.
    fn redirect(&self, wanted: &mut Identity) {
        let apply = |redirects: &[Redirect], wanted: &mut Identity| {
            let to = redirects.iter().find(|r| {
                is_of(&r.assembly, wanted) && (r.from.0..=r.from.1).contains(&wanted.version)
            });
            if let Some(to) = to.and_then(|r| version(&r.to)) {
                wanted.version = to;
            }
        };
        if wanted.token.is_none() {
            return;
        }
        apply(&self.configuration.redirects, wanted);
        if !self.configuration.without_policies {
            apply(&self.policy(wanted), wanted);
        }
        apply(&self.machine, wanted);
    }

    /// The assemblies named `name` in the global assembly cache with
    /// `wanted`'s language and key: the version, and the directory of each.
    fn all_cached(&self, name: &str, wanted: &Identity) -> Vec<(Version, PathBuf)> {
        let token = wanted.token.as_deref().unwrap_or_default();
        let culture = Some(wanted.culture.as_str())
            .filter(|c| !c.eq_ignore_ascii_case("neutral"))
            .unwrap_or_default();
        let end = format!("_{culture}_{token}").to_lowercase();
        let mut out = Vec::new();
        if !crate::search::is_relative_name(name) || name.contains(['/', '\\']) {
            return out;
        }
        for (cache, prefix) in &self.caches {
            let entries = std::fs::read_dir(cache.join(name)).into_iter().flatten();
            for entry in entries.flatten().take(MAX_LISTED) {
                let own = entry.file_name().to_string_lossy().to_lowercase();
                let found = own
                    .strip_prefix(prefix)
                    .and_then(|n| n.strip_suffix(&end))
                    .and_then(version);
                out.extend(found.map(|v| (v, entry.path())));
            }
        }
        out
    }

    /// `wanted`, in the global assembly cache: its version there, and its
    /// file.
    fn cached(&self, wanted: &Identity) -> Option<(Version, PathBuf)> {
        let all = self.all_cached(&wanted.name, wanted);
        let of_framework = wanted
            .token
            .as_deref()
            .is_some_and(|t| FRAMEWORK_KEYS.contains(&t));
        let exact = all.iter().find(|(v, _)| *v == wanted.version);
        // (The runtime's own version of what is .NET Framework's.)
        let newer = || {
            let newer = all.iter().filter(|(v, _)| *v > wanted.version);
            newer.min_by_key(|(v, _)| *v).filter(|_| of_framework)
        };
        let (version, directory) = exact.or_else(newer)?;
        Some((*version, directory.join(format!("{}.dll", wanted.name))))
    }

    /// The versions the publisher's policy for `wanted` puts in place of
    /// others: `policy.<major>.<minor>.<name>`, the last there is.
    fn policy(&self, wanted: &Identity) -> Vec<Redirect> {
        let [major, minor, ..] = wanted.version;
        let name = format!("policy.{major}.{minor}.{}", wanted.name);
        let all = self.all_cached(&name, wanted);
        let Some((_, directory)) = all.into_iter().max_by_key(|(v, _)| *v) else {
            return Vec::new();
        };
        // (Its one configuration file, whatever its name.)
        let entries = std::fs::read_dir(directory).into_iter().flatten();
        let mut files = entries.flatten().take(MAX_LISTED).map(|e| e.path());
        let config = files.find(|p| p.extension().is_some_and(|e| e != "dll"));
        config
            .and_then(|p| assemblies::read(&p))
            .unwrap_or_default()
            .redirects
    }

    /// The places below the program's directory that `wanted` is looked for
    /// in.
    fn probed(&self, wanted: &Identity) -> Vec<(PathBuf, Found)> {
        let name = &wanted.name;
        if !crate::search::is_relative_name(name) || name.contains(['/', '\\']) {
            return Vec::new();
        }
        let neutral = wanted.culture.is_empty() || wanted.culture.eq_ignore_ascii_case("neutral");
        let own = self.configuration.private_paths.iter();
        // (Only those below it.)
        let own = own
            .map(|p| p.replace('\\', "/"))
            .filter(|p| crate::search::is_relative_name(p));
        let directories: Vec<(PathBuf, Found)> =
            std::iter::once((self.program.clone(), Found::AppDir))
                .chain(own.map(|p| (self.program.join(p), Found::ProbingPath)))
                .map(|(d, how)| {
                    let inside = !neutral && crate::search::is_relative_name(&wanted.culture);
                    (if inside { d.join(&wanted.culture) } else { d }, how)
                })
                .collect();
        let mut out = Vec::new();
        for extension in ["dll", "exe"] {
            for (directory, how) in &directories {
                let file = format!("{name}.{extension}");
                out.push((directory.join(&file), *how));
                out.push((directory.join(name).join(&file), *how));
            }
        }
        out
    }
}

/// Whether a configuration's `assembly` is `identity`, whatever its version.
fn is_of(assembly: &crate::manifest::Assembly, identity: &Identity) -> bool {
    assembly.name.eq_ignore_ascii_case(&identity.name)
        && identity.token.as_deref() == Some(assembly.token.as_str())
}
