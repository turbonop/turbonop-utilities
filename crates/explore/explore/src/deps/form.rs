//! A graph's JSON: what [`super::Response`] serializes as, and what a saved
//! graph is read from ([`super::saved`]).

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize, Serializer};
use turbonop_deps::order::{Searched, Step};
use turbonop_deps::process::{Place, Process, Protection, Reason, Requirement, Ways};
use turbonop_deps::run_time::{Call, Known, Of};
use turbonop_deps::{
    Built, Dep, Facts, Graph, Import, ImportStatus, Need, RunTime, Severity, Status,
};

use super::Response;
use super::run::{self, By, Failure, Library, Run};
use crate::Address;

/// The version of the form a saved graph has: one more when a reader of the
/// last couldn't read it, or would misread it.
pub(super) const GRAPH_VERSION: u32 = 1;

impl Serialize for Response {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let g = &self.graph;
        let ways = g.ways();
        GraphForm {
            graph_version: GRAPH_VERSION,
            root_module: 0,
            outcome: self.outcome().name().into(),
            conclusion: self.conclusion(),
            sysroot: g.sysroot.as_deref().map(text),
            system: SystemForm {
                name: g.system.name.as_deref().map(Cow::from),
                machine: g.system.machine.as_deref().map(Cow::from),
                own: g.system.own,
            },
            program_given: self.program_given,
            saved: self.saved,
            searched: g.searched.iter().map(searched).collect(),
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
                    severity: severity(p.severity).into(),
                    module: p.module,
                    message: (&p.message).into(),
                    symbols: p.symbols.iter().map(Cow::from).collect(),
                })
                .collect(),
            notes: g.notes.iter().map(Cow::from).collect(),
            process: process(g, &ways),
            run: self.run.as_ref().map(ran),
        }
        .serialize(serializer)
    }
}

pub(super) fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Error => "error",
        Severity::Warning => "warning",
    }
}

/// Any member that a reader makes again of the others isn't read
/// (`skip_deserializing`).
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "'de: 'g"))]
pub(super) struct GraphForm<'g> {
    pub graph_version: u32,
    #[serde(skip_deserializing)]
    pub root_module: usize,
    #[serde(skip_deserializing)]
    pub outcome: Cow<'g, str>,
    /// The outcome, in a sentence.
    #[serde(skip_deserializing)]
    pub conclusion: String,
    pub sysroot: Option<String>,
    /// What the system is whose libraries these are.
    #[serde(borrow, default)]
    pub system: SystemForm<'g>,
    /// Whether the program that loads the image was given.
    #[serde(default)]
    pub program_given: bool,
    /// Whether this is of a saved graph, not of the files.
    #[serde(skip_deserializing)]
    pub saved: bool,
    /// Where the image's own libraries were looked for, in order.
    #[serde(borrow, default)]
    pub searched: Vec<SearchedForm<'g>>,
    #[serde(borrow)]
    pub modules: Vec<ModuleForm<'g>>,
    /// The modules that load each other round.
    #[serde(skip_deserializing)]
    pub cycles: Vec<Vec<usize>>,
    #[serde(borrow)]
    pub problems: Vec<ProblemForm<'g>>,
    #[serde(borrow, default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<Cow<'g, str>>,
    #[serde(borrow)]
    pub process: ProcessForm<'g>,
    /// What the program loaded when it was run, if it was.
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    pub run: Option<RunForm<'g>>,
}

/// What a program loaded when it was run.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "'de: 'g"))]
pub(super) struct RunForm<'g> {
    #[serde(borrow)]
    pub arguments: Vec<Cow<'g, str>>,
    /// In seconds.
    pub time_limit: u64,
    /// `exited`, `crashed`, `not-started`, `time-up`.
    #[serde(borrow)]
    pub ended: Cow<'g, str>,
    /// Its status; or, if it crashed, the exception's code, or the signal's
    /// number.
    pub exit_code: Option<u32>,
    /// How it ended, in a sentence.
    #[serde(skip_deserializing)]
    pub conclusion: String,
    #[serde(borrow)]
    pub loaded: Vec<LoadedForm<'g>>,
    #[serde(borrow)]
    pub failures: Vec<FailureForm<'g>>,
    /// The modules, found or missing, that weren't loaded, nor failed to be.
    pub not_seen: Vec<usize>,
    /// Whether this is all that happened.
    pub complete: bool,
    #[serde(borrow, default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<Cow<'g, str>>,
}

/// A library that a program loaded when it was run.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "'de: 'g"))]
pub(super) struct LoadedForm<'g> {
    #[serde(borrow)]
    pub name: Cow<'g, str>,
    pub path: String,
    /// Which of the modules it is (none: found only by running).
    pub module: Option<usize>,
    /// Whether that was found at another place.
    pub elsewhere: bool,
    pub is_system: bool,
    /// How it came to be loaded: `start`, `linked`, `name`, `unknown`.
    #[serde(borrow)]
    pub loaded_how: Cow<'g, str>,
    #[serde(borrow)]
    pub asked_by: Option<AskedByForm<'g>>,
    /// What was being loaded by name then.
    #[serde(borrow)]
    pub loaded_during: Option<Cow<'g, str>>,
    pub unloaded: bool,
}

/// Something that failed as a program ran.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "'de: 'g"))]
pub(super) struct FailureForm<'g> {
    /// `load`, `lookup`, `initializer`.
    #[serde(borrow)]
    pub kind: Cow<'g, str>,
    #[serde(borrow)]
    pub name: Cow<'g, str>,
    #[serde(borrow)]
    pub library: Option<Cow<'g, str>>,
    pub module: Option<usize>,
    #[serde(borrow)]
    pub asked_by: Option<AskedByForm<'g>>,
    #[serde(borrow)]
    pub why: Option<Cow<'g, str>>,
}

/// Who asked for a library, or a symbol.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AskedByForm<'g> {
    #[serde(borrow)]
    pub name: Cow<'g, str>,
    pub module: Option<usize>,
    /// Where the call returns to.
    pub rva: Option<Address>,
    #[serde(borrow)]
    pub function: Option<Cow<'g, str>>,
    /// `certain`, `likely`.
    #[serde(borrow)]
    pub certainty: Cow<'g, str>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SystemForm<'g> {
    /// Its name and version, by its own files.
    #[serde(borrow)]
    pub name: Option<Cow<'g, str>>,
    #[serde(borrow)]
    pub machine: Option<Cow<'g, str>>,
    /// Whether it is the one the search was made on.
    pub own: bool,
}

/// A step of the search.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SearchedForm<'g> {
    /// The loader's, by its name in a search order (none: a directory of
    /// the order given).
    #[serde(borrow)]
    pub step: Option<Cow<'g, str>>,
    /// What it is.
    #[serde(skip_deserializing)]
    pub what: Cow<'g, str>,
    pub directories: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "'de: 'g"))]
pub(super) struct ProcessForm<'g> {
    pub program: bool,
    /// (Graphs saved before there was one are all a process's.)
    #[serde(borrow, default = "of_process")]
    pub place: Cow<'g, str>,
    pub startup: Vec<usize>,
    pub unread: Vec<usize>,
    pub unfollowed: Vec<usize>,
    #[serde(borrow)]
    pub protections: Vec<ProtectionForm<'g>>,
    #[serde(borrow)]
    pub requirements: Vec<RequirementForm<'g>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "'de: 'g"))]
pub(super) struct ProtectionForm<'g> {
    #[serde(borrow)]
    pub key: Cow<'g, str>,
    #[serde(borrow)]
    pub name: Cow<'g, str>,
    #[serde(borrow)]
    pub verdict: Cow<'g, str>,
    /// The verdict, as text says it.
    #[serde(skip_deserializing)]
    pub says: Cow<'g, str>,
    #[serde(borrow)]
    pub why: Cow<'g, str>,
    #[serde(borrow)]
    pub without: Vec<ReasonForm<'g>>,
    #[serde(borrow)]
    pub later: Option<Cow<'g, str>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "'de: 'g"))]
pub(super) struct RequirementForm<'g> {
    #[serde(borrow)]
    pub key: Cow<'g, str>,
    #[serde(borrow)]
    pub name: Cow<'g, str>,
    #[serde(borrow)]
    pub needs: Cow<'g, str>,
    #[serde(borrow)]
    pub why: Cow<'g, str>,
    #[serde(borrow)]
    pub by: Vec<ReasonForm<'g>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ReasonForm<'g> {
    pub module: usize,
    #[serde(borrow)]
    pub why: Cow<'g, str>,
    pub prevents: bool,
    /// The modules by which it comes to be loaded, the program first.
    #[serde(skip_deserializing)]
    pub way: Vec<usize>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ProblemForm<'g> {
    #[serde(borrow)]
    pub severity: Cow<'g, str>,
    pub module: usize,
    #[serde(borrow)]
    pub message: Cow<'g, str>,
    /// The symbols it speaks of, if it speaks of any.
    #[serde(borrow, default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<Cow<'g, str>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "'de: 'g"))]
pub(super) struct ModuleForm<'g> {
    pub id: usize,
    #[serde(borrow)]
    pub name: Cow<'g, str>,
    #[serde(borrow)]
    pub status: Cow<'g, str>,
    pub path: Option<String>,
    #[serde(borrow)]
    pub how: Option<Cow<'g, str>>,
    /// More of its status.
    #[serde(borrow)]
    pub status_detail: Option<Detail<'g>>,
    #[serde(borrow)]
    pub format: Option<Cow<'g, str>>,
    #[serde(borrow)]
    pub arch: Option<Cow<'g, str>>,
    pub depth: usize,
    /// How much the image needs it: `required`, `optional`, `later`.
    #[serde(skip_deserializing)]
    pub need: Cow<'g, str>,
    /// Whether it is a system library.
    pub is_system: bool,
    pub followed: bool,
    pub export_count: usize,
    #[serde(borrow)]
    pub by_processor: Vec<ByProcessorForm<'g>>,
    #[serde(borrow)]
    pub deps: Vec<DepForm<'g>>,
    #[serde(borrow)]
    pub unresolved: Vec<ImportForm<'g>>,
    #[serde(borrow, skip_serializing_if = "Option::is_none")]
    pub facts: Option<FactsForm<'g>>,
    /// What it loads by name as it runs, if that was looked for.
    #[serde(borrow, skip_serializing_if = "Option::is_none")]
    pub run_time: Option<RunTimeForm<'g>>,
}

/// What a module loads, and looks up, by name as it runs.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "'de: 'g"))]
pub(super) struct RunTimeForm<'g> {
    #[serde(borrow)]
    pub calls: Vec<CallForm<'g>>,
    #[serde(borrow)]
    pub uncalled: Vec<Cow<'g, str>>,
    /// Why it couldn't be looked for.
    #[serde(borrow)]
    pub why_unread: Option<Cow<'g, str>>,
}

/// A call that loads a library, finds one, or looks a symbol up; or a name
/// one may be given (`certainty` is `possible`, and there is no `routine`).
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CallForm<'g> {
    /// `loads`, `finds`, `finds-bundle`, `looks-up`.
    #[serde(borrow)]
    pub does: Cow<'g, str>,
    #[serde(borrow)]
    pub routine: Option<Cow<'g, str>>,
    pub address: Address,
    #[serde(borrow)]
    pub function: Option<Cow<'g, str>>,
    #[serde(borrow)]
    pub through: Option<Cow<'g, str>>,
    #[serde(borrow)]
    pub name: Option<Cow<'g, str>>,
    pub ordinal: Option<u16>,
    /// `certain`, `likely`, `possible`, `unknown`.
    #[serde(borrow)]
    pub certainty: Cow<'g, str>,
    pub flags: Option<Address>,
    pub unknown_flags: bool,
    /// What a symbol is looked up in: `call` (what the one at `lookedUpInCall`
    /// gave), `program`, `all`, `unknown`.
    #[serde(borrow)]
    pub looked_up_in: Option<Cow<'g, str>>,
    pub looked_up_in_call: Option<Address>,
    /// The dependency it comes to, by its place in `deps`.
    pub dep: Option<usize>,
}

/// What a module's file says of it.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct FactsForm<'g> {
    pub file: u64,
    pub vm: Option<u64>,
    pub preferred_base: Option<Address>,
    #[serde(borrow)]
    pub own_name: Option<Cow<'g, str>>,
    #[serde(borrow)]
    pub version: Option<Cow<'g, str>>,
    /// Seconds since 1970, UTC.
    pub link_time: Option<u32>,
    /// Whether the link was reproducible: its time isn't recorded.
    pub reproducible: bool,
    pub checksum: Option<ChecksumForm>,
    #[serde(borrow)]
    pub subsystem: Option<Cow<'g, str>>,
    /// Its contents', in hexadecimal.
    #[serde(borrow, default)]
    pub sha256: Option<Cow<'g, str>>,
    /// Where its symbols are, if it has or names any.
    #[serde(borrow)]
    pub symbol_files: Vec<Cow<'g, str>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ChecksumForm {
    /// 0: none.
    pub recorded: Address,
    pub real: Address,
}

/// The file a processor of a level loads in a module's place.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ByProcessorForm<'g> {
    #[serde(borrow)]
    pub level: Cow<'g, str>,
    pub path: String,
}

/// More of some statuses.
#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Detail<'g> {
    /// An API set's host.
    #[serde(borrow, skip_serializing_if = "Option::is_none")]
    pub host: Option<Cow<'g, str>>,
    /// Whether there was a schema to say what an API set's is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_found: Option<bool>,
    /// The paths looked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tried: Option<Vec<String>>,
    /// The version of the .NET assembly found (and its key, where that is
    /// what differs), and the one asked for.
    #[serde(borrow, skip_serializing_if = "Option::is_none")]
    pub version: Option<Cow<'g, str>>,
    #[serde(borrow, skip_serializing_if = "Option::is_none")]
    pub wanted_version: Option<Cow<'g, str>>,
    /// The architecture of the file found.
    #[serde(borrow, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Cow<'g, str>>,
    /// Why it can't be read, or told.
    #[serde(borrow, skip_serializing_if = "Option::is_none")]
    pub why: Option<Cow<'g, str>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "'de: 'g"))]
pub(super) struct DepForm<'g> {
    #[serde(borrow)]
    pub name: Cow<'g, str>,
    #[serde(borrow)]
    pub kind: Cow<'g, str>,
    pub module: usize,
    #[serde(borrow)]
    pub imports: Vec<ImportForm<'g>>,
    #[serde(skip_deserializing)]
    pub missing_count: usize,
    /// How the name of one loaded as the program runs is known: `certain`,
    /// `likely`, `possible`.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub certainty: Option<&'static str>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ImportForm<'g> {
    #[serde(borrow)]
    pub name: Option<Cow<'g, str>>,
    pub ordinal: Option<u16>,
    #[serde(borrow)]
    pub version: Option<Cow<'g, str>>,
    pub weak: bool,
    #[serde(borrow)]
    pub status: Cow<'g, str>,
    #[serde(borrow)]
    pub forwarded_to: Option<Cow<'g, str>>,
}

fn ran(r: &Run) -> RunForm<'_> {
    let (ended, exit_code) = run::ended_word(r.ended);
    RunForm {
        arguments: r.arguments.iter().map(Cow::from).collect(),
        time_limit: r.time_limit,
        ended: ended.into(),
        exit_code,
        conclusion: r.conclusion(),
        loaded: r.libraries.iter().map(loaded).collect(),
        failures: r.failures.iter().map(failure).collect(),
        not_seen: r.not_seen.clone(),
        complete: !r.more,
        notes: r.notes.iter().map(Cow::from).collect(),
    }
}

fn loaded(l: &Library) -> LoadedForm<'_> {
    LoadedForm {
        name: (&l.name).into(),
        path: text(&l.path),
        module: l.module,
        elsewhere: l.elsewhere,
        is_system: l.system,
        loaded_how: l.how.name().into(),
        asked_by: l.by.as_ref().map(asked_by),
        loaded_during: l.during.as_deref().map(Cow::from),
        unloaded: l.unloaded,
    }
}

fn failure(f: &Failure) -> FailureForm<'_> {
    FailureForm {
        kind: f.what.name().into(),
        name: (&f.name).into(),
        library: f.library.as_deref().map(Cow::from),
        module: f.module,
        asked_by: f.by.as_ref().map(asked_by),
        why: f.why.as_deref().map(Cow::from),
    }
}

fn asked_by(by: &By) -> AskedByForm<'_> {
    AskedByForm {
        name: (&by.name).into(),
        module: by.module,
        rva: by.rva.map(Address),
        function: by.function.as_deref().map(Cow::from),
        certainty: if by.certain { "certain" } else { "likely" }.into(),
    }
}

fn searched(s: &Searched) -> SearchedForm<'_> {
    SearchedForm {
        step: s.step.map(|s| s.name().into()),
        what: s
            .step
            .map_or("a directory of the search order", Step::describe)
            .into(),
        directories: texts(&s.directories),
    }
}

fn of_process<'g>() -> Cow<'g, str> {
    Place::Process.name().into()
}

fn process<'g>(g: &'g Graph, ways: &Ways) -> ProcessForm<'g> {
    let Process {
        program,
        place,
        startup,
        unread,
        unfollowed,
        protections,
        requirements,
    } = &g.process;
    ProcessForm {
        program: *program,
        place: place.name().into(),
        startup: startup.clone(),
        unread: unread.clone(),
        unfollowed: unfollowed.clone(),
        protections: protections.iter().map(|p| protection(p, ways)).collect(),
        requirements: requirements.iter().map(|r| requirement(r, ways)).collect(),
    }
}

fn protection<'g>(p: &'g Protection, ways: &Ways) -> ProtectionForm<'g> {
    ProtectionForm {
        key: Cow::Borrowed(&p.key),
        name: Cow::Borrowed(&p.name),
        verdict: p.verdict.name().into(),
        says: p.verdict.describe().into(),
        why: (&p.why).into(),
        without: reasons(&p.without, ways),
        later: p.later.as_deref().map(Cow::from),
    }
}

fn requirement<'g>(r: &'g Requirement, ways: &Ways) -> RequirementForm<'g> {
    RequirementForm {
        key: Cow::Borrowed(&r.key),
        name: Cow::Borrowed(&r.name),
        needs: (&r.needs).into(),
        why: (&r.why).into(),
        by: reasons(&r.by, ways),
    }
}

fn reasons<'g>(list: &'g [Reason], ways: &Ways) -> Vec<ReasonForm<'g>> {
    list.iter()
        .map(|r| ReasonForm {
            module: r.module,
            why: (&r.why).into(),
            prevents: r.prevents,
            way: ways.to(r.module),
        })
        .collect()
}

pub(super) fn text(path: &Path) -> String {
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
        own_name: f.own_name.as_deref().map(Cow::from),
        version: f.version.as_deref().map(Cow::from),
        link_time: match f.built {
            Some(Built::At(time)) => Some(time),
            Some(Built::Reproducible(_)) | None => None,
        },
        reproducible: matches!(f.built, Some(Built::Reproducible(_))),
        checksum: f.checksum.map(|c| ChecksumForm {
            recorded: Address(u64::from(c.recorded)),
            real: Address(u64::from(c.real)),
        }),
        subsystem: f.subsystem.as_deref().map(Cow::from),
        sha256: f.sha256.map(|h| {
            use std::fmt::Write as _;
            h.iter()
                .fold(String::new(), |mut s, b| {
                    let _ = write!(s, "{b:02x}");
                    s
                })
                .into()
        }),
        symbol_files: f.symbols.iter().map(Cow::from).collect(),
    }
}

fn module((id, m): (usize, &turbonop_deps::Module), need: Need) -> ModuleForm<'_> {
    let tried = |tried: &[PathBuf]| Detail {
        tried: Some(texts(tried)),
        ..Detail::default()
    };
    let (status, path, how, detail) = match &m.status {
        Status::Found { path, how } => ("found", Some(text(path)), Some(how.describe()), None),
        Status::Missing { tried: at } => ("missing", None, None, Some(tried(at))),
        Status::WrongArch { path, arch } => (
            "wrong-architecture",
            Some(text(path)),
            None,
            Some(Detail {
                arch: Some(arch.into()),
                ..Detail::default()
            }),
        ),
        Status::WrongVersion {
            path,
            version,
            wanted,
        } => (
            "wrong-version",
            Some(text(path)),
            None,
            Some(Detail {
                version: Some(version.into()),
                wanted_version: Some(wanted.into()),
                ..Detail::default()
            }),
        ),
        Status::Unreadable { path, why } => (
            "unreadable",
            Some(text(path)),
            None,
            Some(Detail {
                why: Some(why.into()),
                ..Detail::default()
            }),
        ),
        Status::ApiSet { host, known } => (
            "api-set",
            None,
            None,
            Some(Detail {
                host: host.as_deref().map(Cow::from),
                schema_found: Some(*known),
                ..Detail::default()
            }),
        ),
        Status::SharedCache => ("shared-cache", None, None, None),
        Status::Unsearched => ("unsearched", None, None, None),
        Status::Host => ("host", None, None, None),
        Status::ApiSetHostMissing { host, tried: at } => (
            "api-set-host-missing",
            None,
            None,
            Some(Detail {
                host: Some(host.into()),
                ..tried(at)
            }),
        ),
        Status::Assembly { dir } => ("assembly", Some(text(dir)), None, None),
        Status::Framework { dir } => ("framework", Some(text(dir)), None, None),
        Status::Unknown { why } => (
            "unknown",
            None,
            None,
            Some(Detail {
                why: Some(why.into()),
                ..Detail::default()
            }),
        ),
    };
    ModuleForm {
        id,
        name: (&m.name).into(),
        status: status.into(),
        path,
        how: how.map(Cow::from),
        status_detail: detail,
        format: m.format.map(|f| crate::format_word(f).into()),
        arch: m.arch.as_deref().map(Cow::from),
        depth: m.depth,
        need: need.name().into(),
        is_system: m.system,
        followed: m.followed,
        export_count: m.exports,
        by_processor: m
            .by_processor
            .iter()
            .map(|(level, path)| ByProcessorForm {
                level: level.into(),
                path: text(path),
            })
            .collect(),
        deps: m
            .deps
            .iter()
            .enumerate()
            .map(|(i, d)| dep(d, m.run_time.as_ref().and_then(|r| r.known(i))))
            .collect(),
        unresolved: m.unresolved.iter().map(import).collect(),
        facts: m.facts.as_ref().map(facts),
        run_time: m.run_time.as_ref().map(run_time),
    }
}

fn run_time(r: &RunTime) -> RunTimeForm<'_> {
    RunTimeForm {
        calls: r.calls.iter().map(call).collect(),
        uncalled: r.uncalled.iter().map(Cow::from).collect(),
        why_unread: r.unread.as_deref().map(Cow::from),
    }
}

fn call(c: &Call) -> CallForm<'_> {
    let (of, of_call) = match c.of {
        None => (None, None),
        Some(Of::Call(at)) => (Some("call"), Some(Address(at))),
        Some(Of::Program) => (Some("program"), None),
        Some(Of::All) => (Some("all"), None),
        Some(Of::Unknown) => (Some("unknown"), None),
    };
    CallForm {
        does: c.does.name().into(),
        routine: c.routine.as_deref().map(Cow::from),
        address: Address(c.address),
        function: c.function.as_deref().map(Cow::from),
        through: c.through.as_deref().map(Cow::from),
        name: c.name.as_deref().map(Cow::from),
        ordinal: c.ordinal,
        certainty: c.known.name().into(),
        flags: c.flags.map(|f| Address(f.into())),
        unknown_flags: c.unknown_flags,
        looked_up_in: of.map(Cow::from),
        looked_up_in_call: of_call,
        dep: c.dep,
    }
}

fn dep(d: &Dep, known: Option<Known>) -> DepForm<'_> {
    DepForm {
        name: (&d.name).into(),
        kind: d.kind.name().into(),
        module: d.module,
        imports: d.imports.iter().map(import).collect(),
        missing_count: d
            .imports
            .iter()
            .filter(|i| i.status.is_missing() && !i.weak)
            .count(),
        certainty: known.map(Known::name),
    }
}

fn import(i: &Import) -> ImportForm<'_> {
    ImportForm {
        name: i.name.as_deref().map(Cow::from),
        ordinal: i.ordinal,
        version: i.version.as_deref().map(Cow::from),
        weak: i.weak,
        status: import_status(&i.status).into(),
        forwarded_to: match &i.status {
            ImportStatus::Forwarded(to)
            | ImportStatus::Broken(to)
            | ImportStatus::Circular(to)
            | ImportStatus::Unfollowed(to) => Some(to.into()),
            ImportStatus::Unchecked | ImportStatus::Found | ImportStatus::Missing => None,
        },
    }
}

/// A word for an import's status.
pub(super) fn import_status(s: &ImportStatus) -> &'static str {
    match s {
        ImportStatus::Unchecked => "unchecked",
        ImportStatus::Found => "found",
        ImportStatus::Forwarded(_) => "forwarded",
        ImportStatus::Missing => "missing",
        ImportStatus::Broken(_) => "broken-forwarder",
        ImportStatus::Circular(_) => "circular-forwarder",
        ImportStatus::Unfollowed(_) => "unchecked-forwarder",
    }
}
