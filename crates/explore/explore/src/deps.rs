//! What a program loads, found as its loader would find it, and what is
//! missing (see [`turbonop_deps`]).

use std::path::{Path, PathBuf};

use serde::{Serialize, Serializer};
use turbonop_deps::process::{Process, Reason};
use turbonop_deps::{Built, Dep, Exported, Facts, Graph, Import, ImportStatus, Need, Options};
use turbonop_deps::{Severity, Status};
use turbonop_image::{AnyImage, FileType, ImageView as _};
use turbonop_mmap::Mmap;

use crate::{Address, Error, Session};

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
    /// Whether what each module's file says of it is read: its version, when
    /// it was linked, its checksum (of the whole file), its size.
    pub facts: bool,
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
            facts: false,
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
    /// Whether the program that loads the image was given.
    pub program_given: bool,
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
            .any(|&m| g.modules[m].status.is_untold() || g.modules[m].status == Status::Host)
        {
            Outcome::Unknown
        } else {
            Outcome::Loads
        }
    }

    /// Whether it loads, in a sentence.
    pub fn conclusion(&self) -> String {
        let g = &self.graph;
        let format = g.modules[0].format;
        let what = if format == Some(turbonop_image::Format::Wasm) {
            "The module"
        } else if g.process.program {
            "The program"
        } else {
            "The library"
        };
        match self.outcome() {
            Outcome::Loads => format!("{what} loads: everything it starts with was found."),
            Outcome::Fails => {
                let errors = g.problems.iter();
                let errors = errors.filter(|p| p.severity == Severity::Error).count();
                let plural = if errors == 1 { "" } else { "s" };
                if what == "The library" && !self.program_given {
                    return format!(
                        "By what is known without its program (--program), the library doesn't \
                         load: {errors} error{plural}."
                    );
                }
                format!("{what} doesn't load: {errors} error{plural}.")
            }
            Outcome::Unknown => {
                let startup = || g.process.startup.iter();
                let hosts: Vec<&str> = startup()
                    .filter(|&&m| g.modules[m].status == Status::Host)
                    .map(|&m| g.modules[m].name.as_str())
                    .collect();
                if !hosts.is_empty() {
                    return format!(
                        "{what} loads if its host gives it what it imports from {}.",
                        hosts.join(", ")
                    );
                }
                let modules = match startup()
                    .filter(|&&m| g.modules[m].status.is_untold())
                    .count()
                {
                    1 => "1 module wasn't".to_string(),
                    n => format!("{n} modules weren't"),
                };
                format!(
                    "Whether it loads can't be told: nothing is known to be missing, but \
                     {modules} looked for."
                )
            }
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
    if let Ok(data) = Mmap::open(request.image)
        && AnyImage::parse_with(&data, session.slice()).is_ok_and(|i| i.kind() != FileType::Linked)
    {
        return Err(Error::NotFound(format!(
            "{}: not an executable or a shared library: no loader loads it",
            request.image.display()
        )));
    }
    let graph = turbonop_deps::analyze(request.image, &options(session, request)?)?;
    Ok(Response {
        graph,
        program_given: request.program.is_some(),
    })
}

/// What a library exports, and which of the modules loaded use each.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Exports {
    /// The library, by its index in the graph the same request gives.
    pub module: usize,
    /// Its file's name.
    pub name: String,
    /// Its file.
    pub path: Option<String>,
    /// What it exports, in its table's order.
    pub exports: Vec<Export>,
}

/// One symbol a library exports.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Export {
    /// Its name (none: by ordinal only).
    pub name: Option<String>,
    /// Its ordinal (a DLL's).
    pub ordinal: Option<u32>,
    /// Whose it is, if another library's.
    pub forwarded_to: Option<String>,
    /// The names of the modules that use it. (None: none of those read,
    /// though a program can look one up as it runs.)
    pub used_by: Vec<String>,
}

/// Finds what `library` (its name, or its path) exports, of what `request`'s
/// image loads; `None` if it loads none of that name, or it couldn't be read.
///
/// # Errors
///
/// As [`compute`]'s.
pub fn exports(
    session: &Session,
    request: &Request<'_>,
    library: &str,
) -> Result<Option<Exports>, Error> {
    let options = Options {
        exports_of: Some(library.to_string()),
        facts: false,
        ..options(session, request)?
    };
    let graph = turbonop_deps::analyze(request.image, &options)?;
    let Some(found) = graph.exports else {
        return Ok(None);
    };
    let module = &graph.modules[found.module];
    let export = |e: Exported| Export {
        name: e.name,
        ordinal: e.ordinal,
        forwarded_to: e.forward,
        used_by: e
            .used_by
            .iter()
            .map(|&m| graph.modules[m].name.clone())
            .collect(),
    };
    Ok(Some(Exports {
        module: found.module,
        name: module.name.clone(),
        path: module.status.path().map(text),
        exports: found.list.into_iter().map(export).collect(),
    }))
}

fn options(session: &Session, request: &Request<'_>) -> Result<Options, Error> {
    session.check()?;
    Ok(Options {
        sysroot: request.sysroot.map(Path::to_path_buf),
        program: request.program.map(Path::to_path_buf),
        dirs: request.directories.clone(),
        cpu: request.cpu.map(str::to_string),
        apiset: request.api_sets.map(Path::to_path_buf),
        symbols: request.symbols,
        system: request.system,
        facts: request.facts,
        slice: session.slice(),
        ..Options::default()
    })
}

impl Serialize for Response {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let g = &self.graph;
        GraphForm {
            root_module: 0,
            outcome: self.outcome().name(),
            conclusion: self.conclusion(),
            sysroot: g.sysroot.as_deref().map(text),
            modules: g
                .modules
                .iter()
                .zip(g.needs())
                .enumerate()
                .map(|(i, (m, need))| module((i, m), need))
                .collect(),
            cycles: g.cycles(),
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
    root_module: usize,
    outcome: &'static str,
    /// The outcome, in a sentence.
    conclusion: String,
    sysroot: Option<String>,
    modules: Vec<ModuleForm<'g>>,
    /// The modules that load each other round.
    cycles: Vec<Vec<usize>>,
    problems: Vec<ProblemForm<'g>>,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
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
    /// How much the image needs it: `required`, `optional`, `later`.
    need: &'static str,
    system: bool,
    followed: bool,
    export_count: usize,
    by_processor: Vec<ByProcessorForm<'g>>,
    deps: Vec<DepForm<'g>>,
    unresolved: Vec<ImportForm<'g>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    facts: Option<FactsForm<'g>>,
}

/// What a module's file says of it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FactsForm<'g> {
    file: u64,
    vm: Option<u64>,
    preferred_base: Option<Address>,
    own_name: Option<&'g str>,
    version: Option<&'g str>,
    /// Seconds since 1970, UTC.
    link_time: Option<u32>,
    /// Whether the link was reproducible: its time isn't recorded.
    reproducible: bool,
    checksum: Option<ChecksumForm>,
    subsystem: Option<&'g str>,
    symbol_files: &'g [String],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChecksumForm {
    /// 0: none.
    recorded: Address,
    real: Address,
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
    missing_count: usize,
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

fn facts(f: &Facts) -> FactsForm<'_> {
    FactsForm {
        file: f.file_size,
        vm: f.image_size,
        preferred_base: f.preferred_base.map(Address),
        own_name: f.own_name.as_deref(),
        version: f.version.as_deref(),
        link_time: match f.built {
            Some(Built::At(time)) => Some(time),
            Some(Built::Reproducible(_)) | None => None,
        },
        reproducible: matches!(f.built, Some(Built::Reproducible(_))),
        checksum: f.checksum.map(|c| ChecksumForm {
            recorded: Address(u64::from(c.recorded)),
            real: Address(u64::from(c.real)),
        }),
        subsystem: f.subsystem.as_deref(),
        symbol_files: &f.symbols,
    }
}

fn module((id, m): (usize, &turbonop_deps::Module), need: Need) -> ModuleForm<'_> {
    let (status, path, how, detail) = match &m.status {
        Status::Found { path, how } => ("found", Some(text(path)), Some(how.describe()), None),
        Status::Missing { tried } => {
            let tried = texts(tried);
            ("missing", None, None, Some(Detail::Tried { tried }))
        }
        Status::WrongArch { path, arch } => (
            "wrong-architecture",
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
            ("api-set", None, None, Some(Detail::ApiSet { host, known }))
        }
        Status::SharedCache => ("shared-cache", None, None, None),
        Status::Unsearched => ("unsearched", None, None, None),
        Status::Host => ("host", None, None, None),
        Status::ApiSetHostMissing { host, tried } => {
            let tried = texts(tried);
            let detail = Detail::HostMissing { host, tried };
            ("api-set-host-missing", None, None, Some(detail))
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
        format: m.format.map(crate::format_word),
        arch: m.arch.as_deref(),
        depth: m.depth,
        need: need.name(),
        system: m.system,
        followed: m.followed,
        export_count: m.exports,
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
        facts: m.facts.as_ref().map(facts),
    }
}

fn dep(d: &Dep) -> DepForm<'_> {
    DepForm {
        name: &d.name,
        kind: d.kind.name(),
        module: d.module,
        imports: d.imports.iter().map(import).collect(),
        missing_count: d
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
            ImportStatus::Broken(_) => "broken-forwarder",
            ImportStatus::Circular(_) => "circular-forwarder",
            ImportStatus::Unfollowed(_) => "unchecked-forwarder",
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
