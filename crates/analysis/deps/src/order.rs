//! A search order of the user's own, in place of the loader's: which steps a
//! search takes, in which order, and which directories come between them
//! ("what would load if this directory came first"); and its text, which is
//! kept in a file.
//!
//! ```text
//! version 1
//! # A comment.
//! directory C:\test\private
//! directory {program}\plugins
//! system
//! default
//! without path
//! ```
//!
//! A line is one step, the first taken first:
//!
//! - `directory <path>`: that directory. A relative one is from the file's
//!   own; `{program}` is the program's directory, and `{system-root}` the
//!   system's root.
//! - a step of the loader's, by its name ([`Step::of`] lists each format's):
//!   it is taken here, not where the loader would. A module whose own rules
//!   don't have it (a DLL linked with `/DEPENDENTLOADFLAG`, say) still
//!   doesn't take it.
//! - `default`: every step of the loader's that no other line names, in its
//!   order.
//! - `without <step>`: that step is left out.
//!
//! Steps that no line names, in a file without `default`, are left out. What
//! a loader finds without a search stays as it is: a name that is a path (but
//! macOS's, where a directory of the order's is asked for the file's name, as
//! `DYLD_LIBRARY_PATH`'s are), an API set's host, an interpreter.

use std::path::{Path, PathBuf};

use turbonop_image::Format;

/// The version of the text this reads and writes.
pub const VERSION: u32 = 1;
/// The most lines read.
const MAX_LINES: usize = 1 << 12;

/// A step of a loader's search.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    /// PE: the side-by-side assemblies that manifests name.
    Assemblies,
    /// PE, ELF: a library of the name that is loaded already.
    Loaded,
    /// PE: the known DLLs.
    KnownDlls,
    /// PE: `<program>.local`.
    Local,
    /// PE: the loading DLL's own directory, where its flags say so.
    LoadingDll,
    /// PE: the program's directory.
    Program,
    /// PE: the drivers' directory (what the kernel loads: drivers).
    Drivers,
    /// PE: the system directory.
    System,
    /// PE: `System`, 16-bit Windows'.
    System16,
    /// PE: the Windows directory.
    Windows,
    /// The directories given apart from an order ([`Options::dirs`]).
    ///
    /// [`Options::dirs`]: crate::Options::dirs
    Given,
    /// PE: `PATH`'s directories.
    Path,
    /// ELF: `DT_RPATH`s.
    Rpath,
    /// ELF: `DT_RUNPATH`s.
    Runpath,
    /// ELF: `ld.so.cache`, or `ld.so.conf`'s directories.
    Cache,
    /// ELF: the directories built into the loader.
    BuiltIn,
    /// Mach-O: `DYLD_FRAMEWORK_PATH`'s and `DYLD_LIBRARY_PATH`'s directories
    /// ([`Options::environment`]).
    ///
    /// [`Options::environment`]: crate::Options::environment
    Environment,
    /// Mach-O: where the install name says, its run paths tried.
    InstallName,
    /// WebAssembly: beside the module that imports it.
    Beside,
}

impl Step {
    /// The steps of the searches of `format`'s loaders, in their order.
    pub fn of(format: Format) -> &'static [Step] {
        use Step::{
            Assemblies, Beside, BuiltIn, Cache, Drivers, Environment, Given, InstallName,
            KnownDlls, Loaded, LoadingDll, Local, Path, Program, Rpath, Runpath, System, System16,
            Windows,
        };
        match format {
            Format::Pe | Format::Coff => &[
                Assemblies, Loaded, KnownDlls, Local, LoadingDll, Program, Drivers, System,
                System16, Windows, Given, Path,
            ],
            Format::Elf => &[Loaded, Rpath, Given, Runpath, Cache, BuiltIn],
            Format::MachO => &[Environment, InstallName, Given],
            Format::Wasm => &[Beside, Given],
            // (Read as they are, not by a loader of the system.)
            Format::Dex | Format::Class | Format::Jar => &[],
        }
    }

    const ALL: [Step; 19] = [
        Step::Assemblies,
        Step::Loaded,
        Step::KnownDlls,
        Step::Local,
        Step::LoadingDll,
        Step::Program,
        Step::Drivers,
        Step::System,
        Step::System16,
        Step::Windows,
        Step::Given,
        Step::Path,
        Step::Rpath,
        Step::Runpath,
        Step::Cache,
        Step::BuiltIn,
        Step::Environment,
        Step::InstallName,
        Step::Beside,
    ];

    /// Its name, as an order's text has it.
    pub fn name(self) -> &'static str {
        match self {
            Step::Assemblies => "assemblies",
            Step::Loaded => "loaded",
            Step::KnownDlls => "known-dlls",
            Step::Local => "local",
            Step::LoadingDll => "loading-dll",
            Step::Program => "program",
            Step::Drivers => "drivers",
            Step::System => "system",
            Step::System16 => "system16",
            Step::Windows => "windows",
            Step::Given => "given",
            Step::Path => "path",
            Step::Rpath => "rpath",
            Step::Runpath => "runpath",
            Step::Cache => "cache",
            Step::BuiltIn => "built-in",
            Step::Environment => "environment",
            Step::InstallName => "install-name",
            Step::Beside => "beside",
        }
    }

    /// What it is, in a few words.
    pub fn describe(self) -> &'static str {
        match self {
            Step::Assemblies => "the side-by-side assemblies that manifests name",
            Step::Loaded => "a library of that name loaded already",
            Step::KnownDlls => "the known DLLs, from the system directory",
            Step::Local => "<program>.local",
            Step::LoadingDll => "the loading DLL's directory, where it was linked to ask for that",
            Step::Program => "the program's directory",
            Step::Drivers => "the drivers' directory, for a driver",
            Step::System => "the system directory",
            Step::System16 => "the 16-bit system directory",
            Step::Windows => "the Windows directory",
            Step::Given => "the directories given with -L",
            Step::Path => "PATH's directories",
            Step::Rpath => "DT_RPATH: the loading object's, then its loaders'",
            Step::Runpath => "DT_RUNPATH, the loading object's",
            Step::Cache => "ld.so.cache (or ld.so.conf's directories, without one)",
            Step::BuiltIn => "the directories built into the loader",
            Step::Environment => "DYLD_FRAMEWORK_PATH's and DYLD_LIBRARY_PATH's directories",
            Step::InstallName => "where the install name says, by the run paths",
            Step::Beside => "beside the module that imports it",
        }
    }

    /// The step `name` is.
    pub fn named(name: &str) -> Option<Step> {
        Step::ALL.into_iter().find(|s| s.name() == name)
    }
}

/// A line of an order.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Line {
    /// A directory, as written, and what a relative one is from.
    Directory(String, PathBuf),
    Step(Step),
    Without(Step),
    Default,
}

/// A search order (see the module).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Order {
    lines: Vec<Line>,
}

/// Why a text isn't an order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderError {
    /// The line, from 1.
    pub line: usize,
    /// What is wrong with it.
    pub why: String,
}

impl std::fmt::Display for OrderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.why)
    }
}

impl std::error::Error for OrderError {}

/// A step taken: the loader's own, or a directory of the order's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Taken {
    Own(Step),
    Directory(PathBuf),
}

impl Order {
    /// The order `text` is; its relative directories are from `beside`.
    ///
    /// # Errors
    ///
    /// If a line isn't a step, a step is given twice, or there is none.
    pub fn parse(text: &str, beside: &Path) -> Result<Order, OrderError> {
        let mut out = Order::default();
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut last = 0;
        for (i, line) in text.lines().enumerate() {
            let fail = |why: String| Err(OrderError { line: i + 1, why });
            last = i + 1;
            if i >= MAX_LINES {
                return fail(format!("a search order has {MAX_LINES} lines at most"));
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (word, rest) = line
                .split_once(char::is_whitespace)
                .map_or((line, ""), |(w, r)| (w, r.trim()));
            let step = |name: &str| {
                Step::named(name).ok_or_else(|| OrderError {
                    line: i + 1,
                    why: format!(
                        "'{name}' is no step of a search (directory <path>, default, without \
                         <step>, or a loader's: {})",
                        Step::ALL.map(Step::name).join(", ")
                    ),
                })
            };
            let line = match word {
                "version" => {
                    if rest != VERSION.to_string() {
                        return fail(format!(
                            "its version is '{rest}', and this reads version {VERSION}"
                        ));
                    }
                    continue;
                }
                "directory" => {
                    if rest.is_empty() || rest.contains('\0') {
                        return fail("directory needs a path".into());
                    }
                    Line::Directory(rest.to_string(), beside.to_path_buf())
                }
                "without" => Line::Without(step(rest)?),
                _ if !rest.is_empty() => {
                    return fail(format!("'{word}' takes nothing after it"));
                }
                "default" => Line::Default,
                name => Line::Step(step(name)?),
            };
            if out.lines.iter().any(|l| l.names(&line)) {
                return fail(format!("'{}' is given twice", line.text()));
            }
            out.lines.push(line);
        }
        if out.lines.is_empty() {
            return Err(OrderError {
                line: last.max(1),
                why: "a search order needs a step (default: the loader's own)".into(),
            });
        }
        Ok(out)
    }

    /// Its text, without a version or comments: a line each.
    pub fn lines(&self) -> Vec<String> {
        self.lines.iter().map(Line::text).collect()
    }

    /// The first step it names that `format`'s searches don't have.
    pub(crate) fn foreign(&self, format: Format) -> Option<Step> {
        self.lines.iter().find_map(|l| match l {
            Line::Step(s) | Line::Without(s) if !Step::of(format).contains(s) => Some(*s),
            _ => None,
        })
    }

    /// The steps a search takes whose own are `own`; `{program}` and
    /// `{system-root}` are these directories. (One of a system root there
    /// isn't, isn't taken.)
    pub(crate) fn arrange(
        &self,
        own: &[Step],
        program: &Path,
        system_root: Option<&Path>,
    ) -> Vec<Taken> {
        let named = |s: &Step| {
            self.lines
                .iter()
                .any(|l| matches!(l, Line::Step(n) | Line::Without(n) if n == s))
        };
        let mut out = Vec::new();
        for line in &self.lines {
            match line {
                Line::Directory(path, beside) => {
                    let below = |root: &Path, rest: &str| {
                        let rest = rest.trim_start_matches(['/', '\\']);
                        if rest.is_empty() {
                            root.to_path_buf()
                        } else {
                            root.join(rest)
                        }
                    };
                    let at = if let Some(rest) = path.strip_prefix("{program}") {
                        Some(below(program, rest))
                    } else if let Some(rest) = path.strip_prefix("{system-root}") {
                        system_root.map(|r| below(r, rest))
                    } else {
                        Some(beside.join(path))
                    };
                    out.extend(at.map(Taken::Directory));
                }
                Line::Step(s) if own.contains(s) => out.push(Taken::Own(*s)),
                Line::Step(_) | Line::Without(_) => {}
                Line::Default => {
                    out.extend(own.iter().copied().filter(|s| !named(s)).map(Taken::Own));
                }
            }
        }
        out
    }
}

impl Line {
    fn text(&self) -> String {
        match self {
            Line::Directory(path, _) => format!("directory {path}"),
            Line::Step(s) => s.name().to_string(),
            Line::Without(s) => format!("without {}", s.name()),
            Line::Default => "default".to_string(),
        }
    }

    /// Whether `other` says again what this does, or says otherwise of the
    /// same step. (A directory twice does no harm.)
    fn names(&self, other: &Line) -> bool {
        match (self, other) {
            (Line::Step(a) | Line::Without(a), Line::Step(b) | Line::Without(b)) => a == b,
            (Line::Default, Line::Default) => true,
            _ => false,
        }
    }
}

/// A step of a search as it was taken for the image: where it looked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Searched {
    /// The loader's (`None`: a directory of the order given).
    pub step: Option<Step>,
    /// Its directories (or its file: `ld.so.cache`), where it has any.
    pub directories: Vec<PathBuf>,
}

/// The text of an order that searches as `searched` did: each step on a
/// line, its directories in comments, and `default` last, for what other
/// modules' own rules have besides.
pub fn text_of(searched: &[Searched]) -> String {
    use std::fmt::Write as _;
    let mut out = format!(
        "version {VERSION}\n\
         # A search order for hexcavator deps --order: a step a line, the first first.\n\
         # directory <path> searches that directory; without <step> leaves one of the\n\
         # loader's steps out; default is every step of the loader's not named here.\n"
    );
    for s in searched {
        let Some(step) = s.step else {
            for d in &s.directories {
                let _ = writeln!(out, "directory {}", d.display());
            }
            continue;
        };
        if step == Step::Given {
            for d in &s.directories {
                let d = std::path::absolute(d).unwrap_or_else(|_| d.clone());
                let _ = writeln!(out, "directory {}", d.display());
            }
            let _ = writeln!(out, "# {}\n{}", step.describe(), step.name());
            continue;
        }
        let _ = writeln!(out, "# {}", step.describe());
        for d in &s.directories {
            let _ = writeln!(out, "#   {}", d.display());
        }
        let _ = writeln!(out, "{}", step.name());
    }
    out.push_str("# what else a module's own rules have\ndefault\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Order, OrderError> {
        Order::parse(text, Path::new("base"))
    }

    fn arranged(text: &str, own: &[Step]) -> Vec<String> {
        parse(text)
            .unwrap()
            .arrange(own, Path::new("app"), None)
            .into_iter()
            .map(|t| match t {
                Taken::Own(s) => s.name().to_string(),
                Taken::Directory(d) => d.to_string_lossy().replace('\\', "/"),
            })
            .collect()
    }

    #[test]
    fn steps_are_moved_added_and_left_out() {
        use Step::{Given, KnownDlls, Path, Program, System};
        let own = [KnownDlls, Program, System, Given, Path];
        let own = &own[..];
        assert_eq!(
            arranged("default", own),
            ["known-dlls", "program", "system", "given", "path"]
        );
        assert_eq!(
            arranged(
                "version 1\r\n# first\r\ndirectory x y\r\ndefault\r\nwithout path\r\nprogram",
                own
            ),
            ["base/x y", "known-dlls", "system", "given", "program"]
        );
        // No default: only what is named; what a module hasn't, it hasn't.
        assert_eq!(
            arranged("system\nlocal\nprogram", own),
            ["system", "program"]
        );
        assert_eq!(
            arranged(
                "directory {program}/plugins\ndirectory {program}\ndefault",
                &[System]
            ),
            ["app/plugins", "app", "system"]
        );
        // (No system root: nothing of it.)
        assert_eq!(
            arranged("directory {system-root}/opt\nsystem", own),
            ["system"]
        );
    }

    #[test]
    fn what_is_no_order() {
        for (text, line, why) in [
            ("", 1, "needs a step"),
            ("# nothing\n\n", 2, "needs a step"),
            ("version 2\ndefault", 1, "reads version 1"),
            ("default\nsystem32", 2, "no step"),
            ("default\n directory ", 2, "needs a path"),
            ("system\nwithout system", 2, "twice"),
            ("default\ndefault", 2, "twice"),
            ("system now", 1, "nothing after"),
            ("without", 1, "no step"),
        ] {
            let e = parse(text).unwrap_err();
            assert_eq!(e.line, line, "{text:?}: {e}");
            assert!(e.why.contains(why), "{text:?}: {e}");
        }
        assert!(parse(&"directory x\n".repeat(MAX_LINES + 1)).is_err());
    }

    #[test]
    fn text_is_read_again() {
        for format in [Format::Pe, Format::Elf, Format::MachO, Format::Wasm] {
            let searched: Vec<Searched> = [Searched {
                step: None,
                directories: vec!["first".into()],
            }]
            .into_iter()
            .chain(Step::of(format).iter().map(|&s| Searched {
                step: Some(s),
                directories: vec!["d".into()],
            }))
            .collect();
            let text = text_of(&searched);
            let order = parse(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
            assert_eq!(order.foreign(format), None);
            assert_eq!(order.lines()[0], "directory first");
            assert_eq!(order.lines().last().unwrap(), "default");
        }
        for s in Step::ALL {
            assert_eq!(Step::named(s.name()), Some(s));
        }
        assert_eq!(
            parse("cache").unwrap().foreign(Format::Pe),
            Some(Step::Cache)
        );
    }
}
