//! What a program loads when it is run, beside what its files say it would:
//! the one part of all that is asked here that runs anything
//! ([`turbonop_watch`]).

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use turbonop_deps::{Graph, Module, Status};
use turbonop_image::Format;
use turbonop_watch::{Asker, Event, Launch};

pub use turbonop_watch::{Ended, How, MAX_EVENTS};

use crate::Error;

/// How the program is run.
#[derive(Clone, Debug)]
pub struct Launching {
    /// Its arguments.
    pub arguments: Vec<OsString>,
    /// How long it may run: it is ended then.
    pub limit: Duration,
}

/// What its loader did as it ran, and how that compares with the graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    /// The program's arguments.
    pub arguments: Vec<String>,
    /// How long it could run, in seconds.
    pub time_limit: u64,
    /// How it ended.
    pub ended: Ended,
    /// Each library loaded, once, in order.
    pub libraries: Vec<Library>,
    /// What failed, in order.
    pub failures: Vec<Failure>,
    /// The graph's modules, found or known to be missing, that weren't
    /// loaded, and aren't among what failed.
    pub not_seen: Vec<usize>,
    /// Whether more happened than is kept.
    pub more: bool,
    /// What isn't known, and why.
    pub notes: Vec<String>,
}

/// A library that was loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Library {
    /// Its file's name.
    pub name: String,
    /// Its file.
    pub path: PathBuf,
    /// The graph's module it is. (None: found only by running.)
    pub module: Option<usize>,
    /// Whether the graph has that at another place: the search found another
    /// file than the loader did.
    pub elsewhere: bool,
    /// Whether it is the system's.
    pub system: bool,
    /// How it came to be loaded.
    pub how: How,
    /// Who asked for it, if that is known.
    pub by: Option<By>,
    /// What was being loaded by name when it was, if it isn't known to have
    /// been asked for itself.
    pub during: Option<String>,
    /// Whether it was unloaded, and not loaded again.
    pub unloaded: bool,
}

/// Something that failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// What did.
    pub what: Failed,
    /// The library's name, as it was asked for, or its file's; or the
    /// symbol's.
    pub name: String,
    /// Of a symbol: the library it was looked up in.
    pub library: Option<String>,
    /// The graph's module that the library is, or would be.
    pub module: Option<usize>,
    /// Who asked, if that is known.
    pub by: Option<By>,
    /// Why, if that is known.
    pub why: Option<String>,
}

/// What can fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Failed {
    /// Loading a library.
    Load,
    /// Looking a symbol up.
    Lookup,
    /// A library's initializer.
    Initializer,
}

impl Failed {
    /// A word for it.
    pub fn name(self) -> &'static str {
        match self {
            Failed::Load => "load",
            Failed::Lookup => "lookup",
            Failed::Initializer => "initializer",
        }
    }

    /// The one with this [`name`](Failed::name).
    pub fn named(name: &str) -> Option<Failed> {
        [Failed::Load, Failed::Lookup, Failed::Initializer]
            .into_iter()
            .find(|f| f.name() == name)
    }
}

/// Who asked: the first module up the stack that isn't the loader's (on
/// Windows, `ntdll`, `kernelbase`, and `kernel32`), or what the loader names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct By {
    /// Its file's name.
    pub name: String,
    /// The graph's module it is.
    pub module: Option<usize>,
    /// Where in it the call returns to.
    pub rva: Option<u64>,
    /// The function that calls, if the module's code was read for that call.
    pub function: Option<String>,
    /// Whether that is certain, not only likely.
    pub certain: bool,
}

/// A word for how a program ended, and its status, exception, or signal.
pub(super) fn ended_word(ended: Ended) -> (&'static str, Option<u32>) {
    match ended {
        Ended::Exited(status) => ("exited", Some(status)),
        Ended::Crashed(code) => ("crashed", Some(code)),
        Ended::NotStarted(status) => ("not-started", Some(status)),
        Ended::TimeUp => ("time-up", None),
    }
}

/// What [`ended_word`] says it is.
pub(super) fn ended_named(word: &str, status: Option<u32>) -> Option<Ended> {
    Some(match (word, status) {
        ("exited", Some(status)) => Ended::Exited(status),
        ("crashed", Some(code)) => Ended::Crashed(code),
        ("not-started", Some(status)) => Ended::NotStarted(status),
        ("time-up", None) => Ended::TimeUp,
        _ => return None,
    })
}

impl Run {
    /// How it ended, in a sentence.
    pub fn conclusion(&self) -> String {
        // (An exception's code, or a status of the system's, is known by its
        // hexadecimal.)
        let number = |n: u32| match n {
            0..=0xffff => n.to_string(),
            n => format!("{n:#x}"),
        };
        match self.ended {
            Ended::Exited(status) => format!("It ran, and exited with status {}.", number(status)),
            Ended::Crashed(code) if code > 0xffff => {
                format!("It crashed: exception {}.", number(code))
            }
            Ended::Crashed(code) => format!("It crashed: signal {}.", number(code)),
            Ended::NotStarted(status) => {
                format!("Its loader didn't let it start: status {}.", number(status))
            }
            Ended::TimeUp => format!(
                "It was ended after {} seconds, still running: what it would load later isn't \
                 known.",
                self.time_limit
            ),
        }
    }
}

/// Runs `image`, whose dependencies are `graph`.
pub(super) fn run(image: &Path, graph: &Graph, launching: &Launching) -> Result<Run, Error> {
    let refused = |why: &str| Err(Error::Request(format!("{}: {why}", image.display())));
    let format = match graph.modules.first().and_then(|m| m.format) {
        Some(Format::Pe) => turbonop_watch::Format::Pe,
        Some(Format::Elf) => turbonop_watch::Format::Elf,
        Some(Format::MachO) => turbonop_watch::Format::MachO,
        _ => return refused("only a program of this system's own can be run"),
    };
    if !turbonop_watch::can_watch(format) {
        return refused("it is another system's program, which can't be run here");
    }
    if !graph.process.program {
        return refused("a library isn't run: give the program that loads it");
    }
    let watched = turbonop_watch::watch(&Launch {
        program: image,
        arguments: &launching.arguments,
        limit: launching.limit,
    })
    .map_err(|e| Error::NotFound(format!("{}: it couldn't be run: {e}", image.display())))?;
    let arguments = launching.arguments.iter();
    let mut run = Run {
        arguments: arguments
            .map(|a| a.to_string_lossy().into_owned())
            .collect(),
        time_limit: launching.limit.as_secs(),
        ended: watched.ended,
        libraries: Vec::new(),
        failures: Vec::new(),
        not_seen: Vec::new(),
        more: watched.more,
        notes: watched.notes,
    };
    compare(graph, &watched.events, &mut run);
    Ok(run)
}

/// A path to compare: links followed, and, on Windows, in one case.
fn key(path: &Path) -> PathBuf {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if cfg!(windows) {
        path.to_string_lossy().to_lowercase().into()
    } else {
        path
    }
}

/// A library's name to compare: its file's, in one case for Windows.
fn name_key(name: &str, pe: bool) -> String {
    if pe {
        let last = name.rsplit(['\\', '/']).next().unwrap_or(name);
        last.to_ascii_lowercase()
    } else {
        name.rsplit('/').next().unwrap_or(name).to_string()
    }
}

fn file_name(path: &Path) -> String {
    // (Either system's separators: a graph may be another's.)
    let text = path.to_string_lossy();
    let last = text.rsplit(['/', '\\']).next().unwrap_or(&text);
    last.to_string()
}

/// The graph's modules, by their files and by their names.
struct Known<'g> {
    graph: &'g Graph,
    pe: bool,
    by_path: HashMap<PathBuf, usize>,
    by_name: HashMap<String, usize>,
    /// Those paths already made comparable: each asks the disk.
    keys: std::cell::RefCell<HashMap<PathBuf, PathBuf>>,
}

impl<'g> Known<'g> {
    fn new(graph: &'g Graph) -> Known<'g> {
        let pe = graph.modules.first().and_then(|m| m.format) == Some(Format::Pe);
        let mut by_path = HashMap::new();
        let mut by_name = HashMap::new();
        for (i, m) in graph.modules.iter().enumerate() {
            if let Some(path) = m.status.path() {
                by_path.entry(key(path)).or_insert(i);
            }
            // (glibc's, of the processor's level.)
            for (_, path) in &m.by_processor {
                by_path.entry(key(path)).or_insert(i);
            }
            if !matches!(m.status, Status::Assembly { .. } | Status::Framework { .. }) {
                by_name.entry(name_key(&m.name, pe)).or_insert(i);
            }
        }
        Known {
            graph,
            pe,
            by_path,
            by_name,
            keys: std::cell::RefCell::default(),
        }
    }

    fn at(&self, path: &Path) -> Option<usize> {
        let mut keys = self.keys.borrow_mut();
        let key = keys.entry(path.to_path_buf()).or_insert_with(|| key(path));
        self.by_path.get(key).copied()
    }

    fn named(&self, name: &str) -> Option<usize> {
        self.by_name.get(&name_key(name, self.pe)).copied()
    }

    fn by(&self, asker: &Asker) -> By {
        let module = self.at(&asker.module);
        By {
            name: file_name(&asker.module),
            module,
            rva: asker.rva,
            function: module
                .zip(asker.rva)
                .and_then(|(m, rva)| calling(&self.graph.modules[m], rva)),
            certain: asker.certain,
        }
    }
}

/// The function whose call returns to `rva`, by the calls read in the
/// module's code: the call is just before.
fn calling(module: &Module, rva: u64) -> Option<String> {
    /// The longest call instruction.
    const LONGEST: u64 = 8;
    let calls = module.run_time.iter().flat_map(|r| &r.calls);
    calls
        .filter(|c| c.routine.is_some() && (1..=LONGEST).contains(&rva.wrapping_sub(c.address)))
        .max_by_key(|c| c.address)
        .and_then(|c| c.function.clone())
}

/// Whether `path` is of a library of this system's own.
fn is_system(path: &Path) -> bool {
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from);
        root.is_some_and(|r| {
            let (path, root) = (path.to_string_lossy(), r.to_string_lossy());
            let start = path.get(..root.len());
            start.is_some_and(|s| s.eq_ignore_ascii_case(&root))
                && path[root.len()..].starts_with('\\')
        })
    } else {
        ["/lib", "/lib64", "/usr/lib", "/usr/lib64", "/System"]
            .iter()
            .any(|d| path.starts_with(d))
    }
}

/// Puts what happened beside the graph.
fn compare(graph: &Graph, events: &[Event], run: &mut Run) {
    let known = Known::new(graph);
    let mut at: HashMap<&Path, usize> = HashMap::new();
    for event in events {
        match event {
            Event::Loaded(l) => {
                if let Some(&i) = at.get(l.path.as_path()) {
                    run.libraries[i].unloaded = false;
                    continue;
                }
                at.insert(&l.path, run.libraries.len());
                let module = known.at(&l.path);
                run.libraries.push(Library {
                    name: file_name(&l.path),
                    path: l.path.clone(),
                    module,
                    elsewhere: false,
                    system: module.map_or_else(|| is_system(&l.path), |m| graph.modules[m].system),
                    how: l.how,
                    by: l.by.as_ref().map(|a| known.by(a)),
                    during: l.during.clone(),
                    unloaded: false,
                });
            }
            Event::Unloaded(path) => {
                if let Some(&i) = at.get(path.as_path()) {
                    run.libraries[i].unloaded = true;
                }
            }
            Event::LoadFailed { name, by, why } => run.failures.push(Failure {
                what: Failed::Load,
                name: name.clone(),
                library: None,
                module: known.named(name),
                by: by.as_ref().map(|a| known.by(a)),
                why: why.clone(),
            }),
            Event::LookupFailed {
                symbol,
                library,
                by,
            } => run.failures.push(Failure {
                what: Failed::Lookup,
                name: symbol.clone(),
                library: library.clone(),
                module: library.as_ref().and_then(|l| known.named(l)),
                by: by.as_ref().map(|a| known.by(a)),
                why: None,
            }),
            Event::InitializerFailed(path) => run.failures.push(Failure {
                what: Failed::Initializer,
                name: file_name(Path::new(path)),
                library: None,
                module: known.at(Path::new(path)),
                by: None,
                why: None,
            }),
        }
    }
    // Those whose file isn't the graph's: by name, if no other is that module.
    let mut seen = vec![false; graph.modules.len()];
    for m in run.libraries.iter().filter_map(|l| l.module) {
        seen[m] = true;
    }
    for l in &mut run.libraries {
        if l.module.is_none()
            && let Some(m) = known.named(&l.name)
            && !seen[m]
            && m != 0
        {
            seen[m] = true;
            l.module = Some(m);
            l.elsewhere = graph.modules[m].status.path().is_some();
        }
    }
    // (Each module once: two of the graph's can be one file.)
    let files: std::collections::HashSet<usize> =
        run.libraries.iter().filter_map(|l| l.module).collect();
    let failed: std::collections::HashSet<usize> =
        run.failures.iter().filter_map(|f| f.module).collect();
    let is_seen = |m: usize| {
        files.contains(&m)
            || failed.contains(&m)
            || graph.modules[m]
                .status
                .path()
                .and_then(|p| known.at(p))
                .is_some_and(|m| files.contains(&m))
    };
    // (An ELF program's interpreter loads the others: no one loads it.)
    let interpreter = |m: usize| {
        let deps = graph.modules.iter().flat_map(|m| &m.deps);
        deps.filter(|d| d.module == m)
            .any(|d| d.kind == turbonop_deps::DepKind::Interpreter)
    };
    run.not_seen = (1..graph.modules.len())
        .filter(|&m| {
            let status = &graph.modules[m].status;
            status.path().is_some() || matches!(status, Status::Missing { .. })
        })
        .filter(|&m| !is_seen(m) && !interpreter(m))
        .collect();
    if run.libraries.is_empty() && !run.notes.is_empty() {
        // (Nothing is known of what it loaded.)
        run.not_seen.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words() {
        for ended in [
            Ended::Exited(3),
            Ended::Crashed(11),
            Ended::NotStarted(127),
            Ended::TimeUp,
        ] {
            let (word, status) = ended_word(ended);
            assert_eq!(ended_named(word, status), Some(ended));
        }
        assert_eq!(ended_named("time-up", Some(1)), None);
        assert_eq!(ended_named("exited", None), None);
        for what in [Failed::Load, Failed::Lookup, Failed::Initializer] {
            assert_eq!(Failed::named(what.name()), Some(what));
        }
    }
}
