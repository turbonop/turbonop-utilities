//! What a program loads, found as its loader would find it, and what is
//! missing (see [`turbonop_deps`]).

use std::path::{Path, PathBuf};

use serde::{Serialize, Serializer};
use turbonop_deps::process::{Process, Reason};
use turbonop_deps::{Dep, Graph, Import, ImportStatus, Options, Severity, Status};

use crate::{Error, Session};

/// What is asked: the dependencies of `image`.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    /// The program.
    pub image: &'a Path,
    /// The system it is loaded on: a Windows directory, or the root of a
    /// Linux or macOS file system (`None`: this host's, for its own format).
    pub sysroot: Option<&'a Path>,
    /// The program that loads it, where the image is a library.
    pub program: Option<&'a Path>,
    /// Other directories to search.
    pub directories: Vec<PathBuf>,
    /// The processor's level (`x86-64-v3`), for glibc's libraries of a level
    /// (`None`: its machine's baseline).
    pub cpu: Option<&'a str>,
    /// The API set schema (`None`: the system's).
    pub api_sets: Option<&'a Path>,
    /// Whether imports are checked against exports.
    pub symbols: bool,
    /// Whether what system libraries load is read too.
    pub system: bool,
}

impl<'a> Request<'a> {
    /// The dependencies of `image` on this host, its imports checked.
    pub fn of(image: &'a Path) -> Self {
        Self {
            image,
            sysroot: None,
            program: None,
            directories: Vec::new(),
            cpu: None,
            api_sets: None,
            symbols: true,
            system: false,
        }
    }
}

/// The graph of what the program loads. It serializes as its modules (a
/// dependency names one by its index), its problems, its notes, and what its
/// process gets and needs by all its modules' marks.
#[derive(Clone, Debug)]
pub struct Response {
    /// The graph: its first module is the program.
    pub graph: Graph,
}

impl Response {
    /// Whether the program has all it needs to load, as far as was looked:
    /// see [`Response::outcome`].
    pub fn loads(&self) -> bool {
        self.outcome() != Outcome::Fails
    }

    /// Whether the program loads.
    pub fn outcome(&self) -> Outcome {
        let g = &self.graph;
        if g.problems.iter().any(|p| p.severity == Severity::Error) {
            Outcome::Fails
        } else if g
            .process
            .startup
            .iter()
            .any(|&m| g.modules[m].status.is_untold())
        {
            Outcome::Unknown
        } else {
            Outcome::Loads
        }
    }
}

/// Whether a program loads, by what is here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Everything it starts with was found.
    Loads,
    /// Something it needs is missing, or can't be loaded.
    Fails,
    /// Nothing is known to be missing, but not everything was looked for.
    Unknown,
}

impl Outcome {
    /// A word for it (as the JSON has it).
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Loads => "loads",
            Outcome::Fails => "fails",
            Outcome::Unknown => "unknown",
        }
    }
}

/// Finds what `request`'s image loads. Nothing is loaded or run.
///
/// # Errors
///
/// If the image can't be read, or isn't one, or `session` was cancelled.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    session.check()?;
    let options = Options {
        sysroot: request.sysroot.map(Path::to_path_buf),
        program: request.program.map(Path::to_path_buf),
        dirs: request.directories.clone(),
        cpu: request.cpu.map(str::to_string),
        apiset: request.api_sets.map(Path::to_path_buf),
        symbols: request.symbols,
        system: request.system,
        slice: session.slice(),
        ..Options::default()
    };
    let graph = turbonop_deps::analyze(request.image, &options)?;
    Ok(Response { graph })
}

impl Serialize for Response {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let g = &self.graph;
        GraphForm {
            root: 0,
            outcome: self.outcome().name(),
            sysroot: g.sysroot.as_deref().map(text),
            modules: g.modules.iter().enumerate().map(module).collect(),
            problems: g
                .problems
                .iter()
                .map(|p| ProblemForm {
                    severity: match p.severity {
                        Severity::Error => "error",
                        Severity::Warning => "warning",
                    },
                    module: p.module,
                    message: &p.message,
                })
                .collect(),
            notes: &g.notes,
            process: process(g),
        }
        .serialize(serializer)
    }
}

// The serialized form.

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GraphForm<'g> {
    root: usize,
    outcome: &'static str,
    sysroot: Option<String>,
    modules: Vec<ModuleForm<'g>>,
    problems: Vec<ProblemForm<'g>>,
    notes: &'g [String],
    process: ProcessForm<'g>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessForm<'g> {
    program: bool,
    startup: &'g [usize],
    unread: &'g [usize],
    unfollowed: &'g [usize],
    protections: Vec<ProtectionForm<'g>>,
    requirements: Vec<RequirementForm<'g>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProtectionForm<'g> {
    key: &'static str,
    name: &'static str,
    verdict: &'static str,
    /// The verdict, as text says it.
    says: &'static str,
    why: &'g str,
    without: Vec<ReasonForm<'g>>,
    later: Option<&'g str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RequirementForm<'g> {
    key: &'static str,
    name: &'static str,
    needs: &'g str,
    why: &'g str,
    by: Vec<ReasonForm<'g>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReasonForm<'g> {
    module: usize,
    why: &'g str,
    prevents: bool,
    /// The modules by which it comes to be loaded, the program first.
    way: Vec<usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProblemForm<'g> {
    severity: &'static str,
    module: usize,
    message: &'g str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ModuleForm<'g> {
    id: usize,
    name: &'g str,
    status: &'static str,
    path: Option<String>,
    how: Option<&'static str>,
    detail: Option<Detail<'g>>,
    format: Option<&'static str>,
    arch: Option<&'g str>,
    depth: usize,
    system: bool,
    followed: bool,
    exports: usize,
    by_processor: Vec<ByProcessorForm<'g>>,
    deps: Vec<DepForm<'g>>,
    unresolved: Vec<ImportForm<'g>>,
}

/// The file a processor of a level loads in a module's place.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ByProcessorForm<'g> {
    level: &'g str,
    path: String,
}

/// More of some statuses.
#[derive(Serialize)]
#[serde(untagged)]
enum Detail<'g> {
    Tried { tried: Vec<String> },
    Architecture { arch: &'g str },
    Unreadable { why: &'g str },
    ApiSet { host: Option<&'g str>, known: bool },
    HostMissing { host: &'g str, tried: Vec<String> },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DepForm<'g> {
    name: &'g str,
    kind: &'static str,
    module: usize,
    imports: Vec<ImportForm<'g>>,
    missing: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportForm<'g> {
    name: Option<&'g str>,
    ordinal: Option<u16>,
    version: Option<&'g str>,
    weak: bool,
    status: &'static str,
    forwarded_to: Option<&'g str>,
}

fn process(g: &Graph) -> ProcessForm<'_> {
    let Process {
        program,
        startup,
        unread,
        unfollowed,
        protections,
        requirements,
    } = &g.process;
    ProcessForm {
        program: *program,
        startup,
        unread,
        unfollowed,
        protections: protections
            .iter()
            .map(|p| ProtectionForm {
                key: p.key,
                name: p.name,
                verdict: p.verdict.name(),
                says: p.verdict.describe(),
                why: &p.why,
                without: reasons(g, &p.without),
                later: p.later.as_deref(),
            })
            .collect(),
        requirements: requirements
            .iter()
            .map(|r| RequirementForm {
                key: r.key,
                name: r.name,
                needs: &r.needs,
                why: &r.why,
                by: reasons(g, &r.by),
            })
            .collect(),
    }
}

fn reasons<'g>(g: &Graph, list: &'g [Reason]) -> Vec<ReasonForm<'g>> {
    list.iter()
        .map(|r| ReasonForm {
            module: r.module,
            why: &r.why,
            prevents: r.prevents,
            way: g.way_to(r.module),
        })
        .collect()
}

fn text(path: &Path) -> String {
    path.display().to_string()
}

fn texts(paths: &[PathBuf]) -> Vec<String> {
    paths.iter().map(|p| text(p)).collect()
}

fn module((id, m): (usize, &turbonop_deps::Module)) -> ModuleForm<'_> {
    let (status, path, how, detail) = match &m.status {
        Status::Found { path, how } => ("found", Some(text(path)), Some(how.describe()), None),
        Status::Missing { tried } => {
            let tried = texts(tried);
            ("missing", None, None, Some(Detail::Tried { tried }))
        }
        Status::WrongArch { path, arch } => (
            "wrongArch",
            Some(text(path)),
            None,
            Some(Detail::Architecture { arch }),
        ),
        Status::Unreadable { path, why } => (
            "unreadable",
            Some(text(path)),
            None,
            Some(Detail::Unreadable { why }),
        ),
        Status::ApiSet { host, known } => {
            let (host, known) = (host.as_deref(), *known);
            ("apiSet", None, None, Some(Detail::ApiSet { host, known }))
        }
        Status::SharedCache => ("sharedCache", None, None, None),
        Status::Unsearched => ("unsearched", None, None, None),
        Status::Host => ("host", None, None, None),
        Status::ApiSetHostMissing { host, tried } => {
            let tried = texts(tried);
            let detail = Detail::HostMissing { host, tried };
            ("apiSetHostMissing", None, None, Some(detail))
        }
        Status::Assembly { dir } => ("assembly", Some(text(dir)), None, None),
        Status::Unknown { why } => ("unknown", None, None, Some(Detail::Unreadable { why })),
    };
    ModuleForm {
        id,
        name: &m.name,
        status,
        path,
        how,
        detail,
        format: m.format.map(turbonop_image::Format::name),
        arch: m.arch.as_deref(),
        depth: m.depth,
        system: m.system,
        followed: m.followed,
        exports: m.exports,
        by_processor: m
            .by_processor
            .iter()
            .map(|(level, path)| ByProcessorForm {
                level,
                path: text(path),
            })
            .collect(),
        deps: m.deps.iter().map(dep).collect(),
        unresolved: m.unresolved.iter().map(import).collect(),
    }
}

fn dep(d: &Dep) -> DepForm<'_> {
    DepForm {
        name: &d.name,
        kind: d.kind.name(),
        module: d.module,
        imports: d.imports.iter().map(import).collect(),
        missing: d
            .imports
            .iter()
            .filter(|i| i.status.is_missing() && !i.weak)
            .count(),
    }
}

fn import(i: &Import) -> ImportForm<'_> {
    ImportForm {
        name: i.name.as_deref(),
        ordinal: i.ordinal,
        version: i.version.as_deref(),
        weak: i.weak,
        status: match &i.status {
            ImportStatus::Unchecked => "unchecked",
            ImportStatus::Found => "found",
            ImportStatus::Forwarded(_) => "forwarded",
            ImportStatus::Missing => "missing",
            ImportStatus::Broken(_) => "brokenForwarder",
            ImportStatus::Circular(_) => "circularForwarder",
            ImportStatus::Unfollowed(_) => "uncheckedForwarder",
        },
        forwarded_to: match &i.status {
            ImportStatus::Forwarded(to)
            | ImportStatus::Broken(to)
            | ImportStatus::Circular(to)
            | ImportStatus::Unfollowed(to) => Some(to),
            _ => None,
        },
    }
}
