//! What a program loads, found as its loader would find it, and what is
//! missing (see [`turbonop_deps`]).

use std::path::{Path, PathBuf};

use serde::Serialize;
use turbonop_deps::order::Order;
use turbonop_deps::process::Place;
use turbonop_deps::{Exported, Graph, Options, Severity, Status};
use turbonop_image::{AnyImage, FileType, ImageView as _};

use crate::{Error, Session};
use form::text;

pub mod compare;
mod form;
pub mod run;
mod run_time;
mod saved;

/// What is asked: the dependencies of `image`.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    /// The program; or a graph saved ([`Response`]'s JSON), which answers
    /// for itself: nothing is looked for, so that the rest of the request
    /// doesn't count.
    pub image: &'a Path,
    /// The system it is loaded on: a Windows directory, or the root of a
    /// Linux or macOS file system (`None`: this host's, for its own format).
    pub sysroot: Option<&'a Path>,
    /// The program that loads it, where the image is a library.
    pub program: Option<&'a Path>,
    /// Other directories to search.
    pub directories: Vec<PathBuf>,
    /// dyld's environment variables, of a Mach-O image: each one's name and
    /// value ([`turbonop_deps::is_environment`]).
    pub environment: Vec<(String, String)>,
    /// The search order, in place of the loader's (`None`: the loader's).
    pub order: Option<Order>,
    /// The processor's level (`x86-64-v3`), for glibc's libraries of a level
    /// (`None`: its machine's baseline).
    pub cpu: Option<&'a str>,
    /// The API set schema (`None`: the system's).
    pub api_sets: Option<&'a Path>,
    /// Where .NET is installed (`None`: the system's usual place).
    pub dotnet: Option<&'a Path>,
    /// Whether imports are checked against exports.
    pub symbols: bool,
    /// Whether what system libraries load is read too.
    pub system: bool,
    /// Whether what modules load by name as they run (`LoadLibrary`,
    /// `dlopen`), as far as their code shows, is looked for.
    pub run_time: bool,
    /// Whether what that loads in turn is read too (and so is what is loaded
    /// by name).
    pub follow_run_time: bool,
    /// Whether what each module's file says of it is read: its version, when
    /// it was linked, its checksum (of the whole file), its size.
    pub facts: bool,
    /// How to run the program, to see what it loads as well (`None`: nothing
    /// is run). Only for whoever typed the command that asks for it.
    pub run: Option<run::Launching>,
}

impl<'a> Request<'a> {
    /// The dependencies of `image` on this host, its imports checked.
    pub fn of(image: &'a Path) -> Self {
        Self {
            image,
            sysroot: None,
            program: None,
            directories: Vec::new(),
            environment: Vec::new(),
            order: None,
            cpu: None,
            api_sets: None,
            dotnet: None,
            symbols: true,
            system: false,
            run_time: false,
            follow_run_time: false,
            facts: false,
            run: None,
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
    /// Whether the graph is a saved one, not made of the files.
    pub saved: bool,
    /// What the program loaded when it was run, if it was.
    pub run: Option<run::Run>,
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

    /// What a file of bytecode loads, in a sentence: nothing with it, but
    /// native libraries as it runs.
    fn of_bytecode(&self) -> String {
        let g = &self.graph;
        let root = &g.modules[0];
        let calls = root.run_time.iter().flat_map(|r| &r.calls);
        let unknown = calls.filter(|c| c.name.is_none()).count();
        let mut libraries: Vec<usize> = root.deps.iter().map(|d| d.module).collect();
        libraries.sort_unstable();
        libraries.dedup();
        let found = libraries.iter();
        let found = found.filter(|&&m| g.modules[m].status.path().is_some());
        let mut out = match (libraries.len(), found.count()) {
            (0, _) if unknown == 0 => "No call that loads a native library was found.".to_string(),
            (0, _) => "It loads native libraries, by names that aren't known.".to_string(),
            (1, 1) => "It names 1 native library to load, which is here.".to_string(),
            (1, _) => "It names 1 native library to load, which isn't here.".to_string(),
            (n, 0) => format!("It names {n} native libraries to load: none is here."),
            (n, found) if n == found => {
                format!("It names {n} native libraries to load: all are here.")
            }
            (n, found) => format!("It names {n} native libraries to load: {found} of them here."),
        };
        if unknown > 0 && !libraries.is_empty() {
            let (calls, s) = match unknown {
                1 => ("1 call".to_string(), "s"),
                n => (format!("{n} calls"), ""),
            };
            out.push_str(&format!(" {calls} load{s} one whose name isn't known."));
        }
        out
    }

    /// Whether it loads, in a sentence.
    pub fn conclusion(&self) -> String {
        let g = &self.graph;
        let format = g.modules[0].format;
        if matches!(format, Some(turbonop_image::Format::Bytecode(_))) {
            return self.of_bytecode();
        }
        let what = if format == Some(turbonop_image::Format::Wasm) {
            "The module"
        } else if g.process.place == Place::Kernel {
            "The driver"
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

/// Finds what `request`'s image loads. Nothing is loaded or run, unless
/// [`Request::run`] asks for it.
///
/// # Errors
///
/// If the image can't be read, or isn't one (nor a graph saved that can be
/// read), or `session` was cancelled.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    if saved::is_one(request.image) {
        session.check()?;
        if request.run.is_some() {
            return Err(Error::Request(format!(
                "{} is a saved graph, which can't be run",
                request.image.display()
            )));
        }
        let mut found = saved::read(request.image).map_err(Error::Saved)?;
        if let Some(note) = saved_note(&found, request) {
            found.graph.notes.insert(0, note);
        }
        return Ok(found);
    }
    let data = turbonop_member::open(request.image).ok();
    let image = data.as_ref();
    let image = image.and_then(|d| AnyImage::parse_with(d, session.slice()).ok());
    let is_bytecode = image.as_ref().is_some_and(|i| i.bytecode().is_some());
    let is_bitcode = image.is_none()
        && data
            .as_ref()
            .is_some_and(|d| turbonop_image::is_universal_bitcode(d));
    if is_bitcode || image.is_some_and(|i| !is_bytecode && i.kind() != FileType::Linked) {
        return Err(Error::NotFound(format!(
            "{}: not an executable or a shared library: no loader loads it",
            request.image.display()
        )));
    }
    if request.run.is_some() && request.sysroot.is_some() {
        return Err(Error::Request(
            "a program runs on this system, not on --sysroot's".into(),
        ));
    }
    if request.run.is_some() && is_bytecode {
        return Err(Error::Request(
            "a file of bytecode is no program to run: its virtual machine runs it".into(),
        ));
    }
    // (All that bytecode loads, it loads by name.)
    let request = &Request {
        run_time: request.run_time || is_bytecode,
        ..request.clone()
    };
    let graph = analyze(session, request, &options(session, request)?)?;
    let run = match &request.run {
        Some(launching) => {
            session.check()?;
            Some(run::run(request.image, &graph, launching)?)
        }
        None => None,
    };
    Ok(Response {
        graph,
        program_given: request.program.is_some(),
        saved: false,
        run,
    })
}

/// How what is said of a saved graph begins.
const SAVED: &str = "this is a saved graph";

/// What is to be said of a saved graph: whose system it is of, and what of
/// `request` doesn't count.
fn saved_note(found: &Response, request: &Request<'_>) -> Option<String> {
    let given = [
        (request.sysroot.is_some(), "--sysroot"),
        (request.program.is_some(), "--program"),
        (!request.directories.is_empty(), "-L"),
        (!request.environment.is_empty(), "--environment"),
        (request.order.is_some(), "a search order"),
        (request.cpu.is_some(), "--cpu"),
        (request.api_sets.is_some(), "--apiset-schema"),
        (request.dotnet.is_some(), "--dotnet-root"),
        (!request.symbols, "--no-symbols"),
        (request.system, "--system"),
        (
            request.run_time && !found.graph.modules.iter().any(|m| m.run_time.is_some()),
            "--dynamic",
        ),
        (request.follow_run_time, "--follow-dynamic"),
    ];
    let given: Vec<&str> = given.iter().filter(|g| g.0).map(|g| g.1).collect();
    let system = &found.graph.system;
    let mut out = SAVED.to_string();
    if let Some(name) = &system.name {
        out.push_str(&format!(", of {name}"));
        if let Some(machine) = &system.machine {
            out.push_str(&format!(" ({machine})"));
        }
    }
    out.push_str(": the files it names were read when it was made, not now");
    if !given.is_empty() {
        out.push_str(&format!(
            ", so what was asked besides doesn't count ({})",
            given.join(", ")
        ));
    }
    Some(out)
}

/// The JSON of `response`, to be read again on another machine.
///
/// # Errors
///
/// If it can't be written to `out`.
pub fn save(response: &Response, mut out: impl std::io::Write) -> Result<(), Error> {
    let failed = |e: std::io::Error| Error::Write(e);
    serde_json::to_writer(&mut out, &crate::Answer::new(response)).map_err(|e| failed(e.into()))?;
    out.write_all(b"\n").map_err(failed)?;
    out.flush().map_err(failed)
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
    if saved::is_one(request.image) {
        return Err(Error::NotFound(format!(
            "{} is a saved graph, which has what its modules import, not all that each exports",
            request.image.display()
        )));
    }
    let options = Options {
        exports_of: Some(library.to_string()),
        facts: false,
        ..options(session, request)?
    };
    let graph = analyze(session, request, &options)?;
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

/// The graph `request` asks for, with what its modules load by name as they
/// run if it asks for that too.
fn analyze(session: &Session, request: &Request<'_>, options: &Options) -> Result<Graph, Error> {
    // (What is run is compared with all that its files say.)
    if !request.run_time && !request.follow_run_time && request.run.is_none() {
        return Ok(turbonop_deps::analyze(request.image, options)?);
    }
    // (Cancelled, the rest are quick: none is read.)
    let mut stopped = None;
    let mut names = |subject: &turbonop_deps::run_time::Subject<'_>| {
        run_time::names(session, subject).unwrap_or_else(|e| {
            stopped.get_or_insert(e);
            turbonop_deps::RunTime::default()
        })
    };
    let graph = turbonop_deps::analyze_running(request.image, options, &mut names)?;
    match stopped {
        Some(e) => Err(e),
        None => Ok(graph),
    }
}

fn options(session: &Session, request: &Request<'_>) -> Result<Options, Error> {
    session.check()?;
    Ok(Options {
        sysroot: request.sysroot.map(Path::to_path_buf),
        program: request.program.map(Path::to_path_buf),
        dirs: request.directories.clone(),
        environment: request.environment.clone(),
        order: request.order.clone(),
        cpu: request.cpu.map(str::to_string),
        apiset: request.api_sets.map(Path::to_path_buf),
        dotnet: request.dotnet.map(Path::to_path_buf),
        symbols: request.symbols,
        system: request.system,
        follow_run_time: request.follow_run_time,
        facts: request.facts,
        slice: session.slice(),
        ..Options::default()
    })
}
