//! What a program loads, found as its loader would find it, and what is
//! missing (see [`turbonop_deps`]).

use std::path::{Path, PathBuf};

use serde::{Serialize, Serializer};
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
    /// Other directories to search.
    pub directories: Vec<PathBuf>,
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
            directories: Vec::new(),
            api_sets: None,
            symbols: true,
            system: false,
        }
    }
}

/// The graph of what the program loads. It serializes as its modules (a
/// dependency names one by its index), its problems, and its notes.
#[derive(Clone, Debug)]
pub struct Response {
    /// The graph: its first module is the program.
    pub graph: Graph,
}

impl Response {
    /// Whether the program has all it needs to load.
    pub fn loads(&self) -> bool {
        !self
            .graph
            .problems
            .iter()
            .any(|p| p.severity == Severity::Error)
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
        dirs: request.directories.clone(),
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
        }
        .serialize(serializer)
    }
}

// The serialized form.

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GraphForm<'g> {
    root: usize,
    sysroot: Option<String>,
    modules: Vec<ModuleForm<'g>>,
    problems: Vec<ProblemForm<'g>>,
    notes: &'g [String],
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
    exports: usize,
    deps: Vec<DepForm<'g>>,
    unresolved: Vec<ImportForm<'g>>,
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
        Status::Assembly { dir } => ("assembly", dir.as_deref().map(text), None, None),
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
        exports: m.exports,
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
        },
        forwarded_to: match &i.status {
            ImportStatus::Forwarded(to) | ImportStatus::Broken(to) => Some(to),
            _ => None,
        },
    }
}
