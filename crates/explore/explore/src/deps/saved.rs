//! A graph saved: read again, on any machine, without its files.
//!
//! It is what `deps --json` gives, and it is untrusted: a file from anywhere.
//! Every index in it is checked, what can be made again is (each need, way,
//! and cycle, whether it loads), and it is no larger, nor deeper, than a
//! graph made here can be.

use std::borrow::Cow;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use turbonop_deps::order::{Searched, Step};
use turbonop_deps::process::{Place, Process, Protection, Reason, Requirement, Verdict};
use turbonop_deps::run_time::{Call, Does, Known, Of};
use turbonop_deps::{
    Built, Checksum, Dep, DepKind, Facts, Found, Graph, Import, ImportStatus, Module, Problem,
    RunTime, Severity, Status, System,
};
use turbonop_image::{BytecodeKind, Format};

use super::Response;
use super::form::{
    AskedByForm, CallForm, Detail, FactsForm, GRAPH_VERSION, GraphForm, ImportForm, ModuleForm,
    ReasonForm, RunForm, RunTimeForm,
};
use super::run::{self, By, Failed, Failure, How, Library, Run};

/// The largest file read.
const MAX_FILE: u64 = 1 << 28;
/// The most modules that load others: as many as a search reads.
const MAX_READ: usize = 4096;
/// The most modules, reasons, and the like.
const MAX_MODULES: usize = 1 << 17;
/// The most protections and requirements.
const MAX_SAID: usize = 256;
/// The most steps of all the ways to the modules that reasons name.
const MAX_WAYS: usize = 1 << 22;

/// Whether the file at `path` is a saved graph's, by its first character:
/// JSON's, which no image has.
pub(super) fn is_one(path: &Path) -> bool {
    // (Only a file: a pipe's start would be gone.)
    if !path.is_file() {
        return false;
    }
    let mut start = Vec::new();
    let read = std::fs::File::open(path).and_then(|f| f.take(64).read_to_end(&mut start));
    let start = start.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&start);
    read.is_ok() && start.trim_ascii_start().starts_with(b"{")
}

/// The graph saved at `path`.
pub(super) fn read(path: &Path) -> Result<Response, String> {
    let fail = |why: String| format!("{}: {why}", path.display());
    let file = std::fs::File::open(path).map_err(|e| fail(e.to_string()))?;
    let mut data = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut data)
        .map_err(|e| fail(e.to_string()))?;
    if data.len() as u64 > MAX_FILE {
        return Err(fail(format!(
            "too large for a saved graph ({MAX_FILE} bytes at most)"
        )));
    }
    parse(&data).map_err(fail)
}

/// The graph `data` is.
pub(super) fn parse(data: &[u8]) -> Result<Response, String> {
    /// What tells which version a file is of, whatever else it has.
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Versioned {
        graph_version: Option<u32>,
    }
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    let not_one = |e: serde_json::Error| format!("not a saved dependency graph: {e}");
    let Versioned { graph_version } = serde_json::from_slice(data).map_err(not_one)?;
    match graph_version {
        Some(GRAPH_VERSION) => {}
        Some(other) => {
            return Err(format!(
                "a saved dependency graph of version {other}: this reads version \
                 {GRAPH_VERSION}"
            ));
        }
        None => {
            return Err(
                "not a saved dependency graph (hexcavator deps --save writes one)".to_string(),
            );
        }
    }
    let form: GraphForm<'_> = serde_json::from_slice(data).map_err(not_one)?;
    let mut response = graph(form).map_err(|why| format!("a damaged dependency graph: {why}"))?;
    response.saved = true;
    Ok(response)
}

fn owned(text: Option<Cow<'_, str>>) -> Option<String> {
    text.map(Cow::into_owned)
}

fn paths(texts: Vec<String>) -> Vec<PathBuf> {
    texts.into_iter().map(PathBuf::from).collect()
}

/// `text`, as `named` reads it; `what` it is, where it isn't one.
fn word<T>(text: &str, what: &str, named: impl Fn(&str) -> Option<T>) -> Result<T, String> {
    named(text).ok_or_else(|| format!("'{text}' is no {what}"))
}

fn graph(form: GraphForm<'_>) -> Result<Response, String> {
    let count = form.modules.len();
    if count == 0 {
        return Err("it has no modules".into());
    }
    if count > MAX_MODULES {
        return Err(format!("{count} modules ({MAX_MODULES} at most)"));
    }
    if form.modules.iter().filter(|m| !m.deps.is_empty()).count() > MAX_READ {
        return Err(format!(
            "more than {MAX_READ} modules that load others, the most a search reads"
        ));
    }
    let said = form.process.protections.len() + form.process.requirements.len();
    if said > MAX_SAID {
        return Err(format!("it says {said} things of its process"));
    }
    let index = |m: usize| {
        if m < count {
            Ok(m)
        } else {
            Err(format!("there is no module {m}"))
        }
    };
    let indexes =
        |list: Vec<usize>| -> Result<Vec<usize>, String> { list.into_iter().map(index).collect() };
    let mut modules = Vec::with_capacity(count);
    for (i, m) in form.modules.into_iter().enumerate() {
        if m.id != i {
            return Err(format!("module {i} says that it is {}", m.id));
        }
        modules.push(module(m, &index)?);
    }
    let reasons = |list: Vec<ReasonForm<'_>>| -> Result<Vec<Reason>, String> {
        list.into_iter()
            .map(|r| {
                Ok(Reason {
                    module: index(r.module)?,
                    why: r.why.into_owned(),
                    prevents: r.prevents,
                })
            })
            .collect()
    };
    let process = Process {
        program: form.process.program,
        place: word(&form.process.place, "place", Place::named)?,
        startup: indexes(form.process.startup)?,
        unread: indexes(form.process.unread)?,
        unfollowed: indexes(form.process.unfollowed)?,
        protections: form
            .process
            .protections
            .into_iter()
            .map(|p| {
                Ok(Protection {
                    verdict: word(&p.verdict, "verdict", Verdict::named)?,
                    key: p.key.into_owned().into(),
                    name: p.name.into_owned().into(),
                    why: p.why.into_owned(),
                    without: reasons(p.without)?,
                    later: owned(p.later),
                })
            })
            .collect::<Result<_, String>>()?,
        requirements: form
            .process
            .requirements
            .into_iter()
            .map(|r| {
                Ok(Requirement {
                    key: r.key.into_owned().into(),
                    name: r.name.into_owned().into(),
                    needs: r.needs.into_owned(),
                    why: r.why.into_owned(),
                    by: reasons(r.by)?,
                })
            })
            .collect::<Result<_, String>>()?,
    };
    let run = form.run.map(|r| ran(r, &index)).transpose()?;
    let graph = Graph {
        modules,
        problems: form
            .problems
            .into_iter()
            .map(|p| {
                Ok(Problem {
                    severity: match &*p.severity {
                        "error" => Severity::Error,
                        "warning" => Severity::Warning,
                        other => return Err(format!("'{other}' is no severity")),
                    },
                    module: index(p.module)?,
                    message: p.message.into_owned(),
                    symbols: p.symbols.into_iter().map(Cow::into_owned).collect(),
                })
            })
            .collect::<Result<_, String>>()?,
        // (What was said of it when it was itself read is said again.)
        notes: form
            .notes
            .into_iter()
            .filter(|n| !n.starts_with(super::SAVED))
            .map(Cow::into_owned)
            .collect(),
        sysroot: form.sysroot.map(PathBuf::from),
        system: System {
            name: owned(form.system.name),
            machine: owned(form.system.machine),
            // (Another's, for all that is known here.)
            own: false,
        },
        searched: form
            .searched
            .into_iter()
            .map(|s| {
                Ok(Searched {
                    step: s
                        .step
                        .map(|s| word(&s, "step of a search", Step::named))
                        .transpose()?,
                    directories: paths(s.directories),
                })
            })
            .collect::<Result<_, String>>()?,
        process,
        exports: None,
    };
    let ways = graph.ways();
    let protections = graph.process.protections.iter().flat_map(|p| &p.without);
    let requirements = graph.process.requirements.iter().flat_map(|r| &r.by);
    let steps: usize = protections
        .chain(requirements)
        .map(|r| ways.length(r.module))
        .sum();
    if steps > MAX_WAYS {
        return Err("more ways to its modules than a search finds".into());
    }
    Ok(Response {
        graph,
        program_given: form.program_given,
        saved: true,
        run,
    })
}

/// What the program loaded when it was run.
fn ran(r: RunForm<'_>, index: &impl Fn(usize) -> Result<usize, String>) -> Result<Run, String> {
    let by = |by: AskedByForm<'_>| {
        Ok::<_, String>(By {
            name: by.name.into_owned(),
            module: by.module.map(index).transpose()?,
            rva: by.rva.map(|a| a.0),
            function: owned(by.function),
            certain: word(&by.certainty, "way to know who asked", |w| match w {
                "certain" => Some(true),
                "likely" => Some(false),
                _ => None,
            })?,
        })
    };
    Ok(Run {
        arguments: r.arguments.into_iter().map(Cow::into_owned).collect(),
        time_limit: r.time_limit,
        ended: word(&r.ended, "way that a program ends", |w| {
            run::ended_named(w, r.exit_code)
        })?,
        libraries: r
            .loaded
            .into_iter()
            .map(|l| {
                Ok(Library {
                    name: l.name.into_owned(),
                    path: l.path.into(),
                    module: l.module.map(index).transpose()?,
                    elsewhere: l.elsewhere,
                    system: l.is_system,
                    how: word(&l.loaded_how, "way to be loaded", How::named)?,
                    by: l.asked_by.map(by).transpose()?,
                    during: owned(l.loaded_during),
                    unloaded: l.unloaded,
                })
            })
            .collect::<Result<_, String>>()?,
        failures: r
            .failures
            .into_iter()
            .map(|f| {
                Ok(Failure {
                    what: word(&f.kind, "thing that fails", Failed::named)?,
                    name: f.name.into_owned(),
                    library: owned(f.library),
                    module: f.module.map(index).transpose()?,
                    by: f.asked_by.map(by).transpose()?,
                    why: owned(f.why),
                })
            })
            .collect::<Result<_, String>>()?,
        not_seen: r
            .not_seen
            .into_iter()
            .map(index)
            .collect::<Result<_, _>>()?,
        more: !r.complete,
        notes: r.notes.into_iter().map(Cow::into_owned).collect(),
    })
}

fn module(
    m: ModuleForm<'_>,
    index: &impl Fn(usize) -> Result<usize, String>,
) -> Result<Module, String> {
    let detail = m.status_detail.unwrap_or_default();
    let Detail {
        host,
        schema_found,
        tried,
        arch,
        why,
        version,
        wanted_version,
    } = detail;
    let (host, arch, why) = (owned(host), owned(arch), owned(why));
    let tried = paths(tried.unwrap_or_default());
    let place = || {
        m.path
            .as_ref()
            .map(PathBuf::from)
            .ok_or_else(|| format!("module {} is {}, but has no path", m.id, m.status))
    };
    let status = match &*m.status {
        "found" => Status::Found {
            path: place()?,
            how: word(m.how.as_deref().unwrap_or(""), "way to find a file", |t| {
                Found::described(t)
            })?,
        },
        "missing" => Status::Missing { tried },
        "wrong-architecture" => Status::WrongArch {
            path: place()?,
            arch: arch.unwrap_or_default(),
        },
        "wrong-version" => Status::WrongVersion {
            path: place()?,
            version: owned(version).unwrap_or_default(),
            wanted: owned(wanted_version).unwrap_or_default(),
        },
        "unreadable" => Status::Unreadable {
            path: place()?,
            why: why.unwrap_or_default(),
        },
        "api-set" => Status::ApiSet {
            host,
            known: schema_found.unwrap_or(false),
        },
        "api-set-host-missing" => Status::ApiSetHostMissing {
            host: host.unwrap_or_default(),
            tried,
        },
        "shared-cache" => Status::SharedCache,
        "unsearched" => Status::Unsearched,
        "host" => Status::Host,
        "assembly" => Status::Assembly { dir: place()? },
        "framework" => Status::Framework { dir: place()? },
        "unknown" => Status::Unknown {
            why: why.unwrap_or_default(),
        },
        _ => return Err(format!("'{}' is no module's status", m.status)),
    };
    let formats = [
        Format::Pe,
        Format::Elf,
        Format::MachO,
        Format::Wasm,
        Format::Coff,
    ];
    let bytecode = BytecodeKind::ALL.map(Format::Bytecode);
    let deps = m.deps.len();
    Ok(Module {
        name: m.name.into_owned(),
        status,
        format: m
            .format
            .map(|f| {
                word(&f, "format", |name| {
                    let mut all = formats.into_iter().chain(bytecode);
                    all.find(|f| crate::format_word(*f) == name)
                })
            })
            .transpose()?,
        arch: owned(m.arch),
        deps: m
            .deps
            .into_iter()
            .map(|d| {
                Ok(Dep {
                    kind: word(&d.kind, "kind of dependency", DepKind::named)?,
                    name: d.name.into_owned(),
                    module: index(d.module)?,
                    imports: imports(d.imports)?,
                })
            })
            .collect::<Result<_, String>>()?,
        unresolved: imports(m.unresolved)?,
        exports: m.export_count,
        by_processor: m
            .by_processor
            .into_iter()
            .map(|p| (p.level.into_owned(), PathBuf::from(p.path)))
            .collect(),
        depth: m.depth,
        followed: m.followed,
        system: m.is_system,
        facts: m.facts.map(facts).transpose()?,
        run_time: m.run_time.map(|r| run_time(r, deps)).transpose()?,
    })
}

/// What a module of so many dependencies loads by name.
fn run_time(r: RunTimeForm<'_>, deps: usize) -> Result<RunTime, String> {
    Ok(RunTime {
        calls: r
            .calls
            .into_iter()
            .map(|c| call(c, deps))
            .collect::<Result<_, String>>()?,
        uncalled: r.uncalled.into_iter().map(Cow::into_owned).collect(),
        unread: owned(r.why_unread),
    })
}

fn call(c: CallForm<'_>, deps: usize) -> Result<Call, String> {
    Ok(Call {
        does: word(&c.does, "thing a call does", Does::named)?,
        routine: owned(c.routine),
        address: c.address.0,
        function: owned(c.function),
        through: owned(c.through),
        name: owned(c.name),
        ordinal: c.ordinal,
        known: word(&c.certainty, "way to know a name", Known::named)?,
        flags: c
            .flags
            .map(|f| u32::try_from(f.0).map_err(|_| format!("{f} is no flags: they have 32 bits")))
            .transpose()?,
        unknown_flags: c.unknown_flags,
        of: match (c.looked_up_in.as_deref(), c.looked_up_in_call) {
            (None, _) => None,
            (Some("call"), Some(at)) => Some(Of::Call(at.0)),
            (Some("program"), _) => Some(Of::Program),
            (Some("all"), _) => Some(Of::All),
            (Some("unknown"), _) => Some(Of::Unknown),
            (Some(other), _) => return Err(format!("'{other}' is nothing to look a symbol up in")),
        },
        dep: match c.dep {
            Some(d) if d >= deps => return Err(format!("a call is of dependency {d} of {deps}")),
            d => d,
        },
    })
}

fn imports(list: Vec<ImportForm<'_>>) -> Result<Vec<Import>, String> {
    list.into_iter()
        .map(|i| {
            let to = owned(i.forwarded_to);
            let to = || to.clone().unwrap_or_default();
            Ok(Import {
                status: match &*i.status {
                    "unchecked" => ImportStatus::Unchecked,
                    "found" => ImportStatus::Found,
                    "forwarded" => ImportStatus::Forwarded(to()),
                    "missing" => ImportStatus::Missing,
                    "broken-forwarder" => ImportStatus::Broken(to()),
                    "circular-forwarder" => ImportStatus::Circular(to()),
                    "unchecked-forwarder" => ImportStatus::Unfollowed(to()),
                    _ => return Err(format!("'{}' is no import's status", i.status)),
                },
                name: owned(i.name),
                ordinal: i.ordinal,
                version: owned(i.version),
                weak: i.weak,
            })
        })
        .collect()
}

fn facts(f: FactsForm<'_>) -> Result<Facts, String> {
    let half = |a: crate::Address| {
        u32::try_from(a.0).map_err(|_| format!("{a} is no checksum: it has 32 bits"))
    };
    Ok(Facts {
        file_size: f.file,
        image_size: f.vm,
        preferred_base: f.preferred_base.map(|a| a.0),
        own_name: owned(f.own_name),
        version: owned(f.version),
        built: match f.link_time {
            Some(time) => Some(Built::At(time)),
            // (The hash that stood for its time isn't saved.)
            None if f.reproducible => Some(Built::Reproducible(0)),
            None => None,
        },
        checksum: f
            .checksum
            .map(|c| {
                Ok::<_, String>(Checksum {
                    recorded: half(c.recorded)?,
                    real: half(c.real)?,
                })
            })
            .transpose()?,
        subsystem: owned(f.subsystem),
        sha256: f
            .sha256
            .map(|h| word(&h, "SHA-256", |h| sha256(h.as_bytes())))
            .transpose()?,
        symbols: f.symbol_files.into_iter().map(Cow::into_owned).collect(),
    })
}

fn sha256(text: &[u8]) -> Option<[u8; 32]> {
    let digit = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut out = [0; 32];
    if text.len() != 64 {
        return None;
    }
    for (o, pair) in out.iter_mut().zip(text.as_chunks::<2>().0) {
        *o = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}
