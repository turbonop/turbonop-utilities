//! Windows: the program is debugged, which is to be told of each library it
//! loads and unloads, and of each message of its loader's.

mod stack;
mod sys;

use std::collections::HashMap;
use std::io;
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::snaps::{self, Said};
use crate::{Asker, Ended, Event, Events, How, Launch, Loaded, Watched};
use stack::Module;
use sys::{Job, NoDialogs, Raw};

/// The kinds of event (`DEBUG_EVENT`'s codes).
mod kind {
    pub(super) const EXCEPTION: u32 = 1;
    pub(super) const CREATE_THREAD: u32 = 2;
    pub(super) const CREATE_PROCESS: u32 = 3;
    pub(super) const EXIT_THREAD: u32 = 4;
    pub(super) const EXIT_PROCESS: u32 = 5;
    pub(super) const LOAD_DLL: u32 = 6;
    pub(super) const UNLOAD_DLL: u32 = 7;
    pub(super) const OUTPUT_DEBUG_STRING: u32 = 8;
}

/// Where an event's own members begin.
const MEMBERS: usize = 16;

/// The breakpoint the loader stops at for a debugger once the program is
/// ready to begin: the 64-bit one's, and the 32-bit one's.
const STATUS_BREAKPOINT: u32 = 0x8000_0003;
const STATUS_WX86_BREAKPOINT: u32 = 0x4000_001F;

/// The most loads that one thread is in the midst of.
const MAX_NESTED: usize = 64;

/// How long the process may take to end once it is told to.
const ENDING: Duration = Duration::from_secs(5);

pub(crate) fn watch(launch: &Launch<'_>) -> io::Result<Watched> {
    let program = std::path::absolute(launch.program)?;
    let job = Job::new()?;
    let mut child = {
        let _quiet = NoDialogs::new();
        Command::new(&program)
            .args(launch.arguments)
            // (Else, being debugged, it would have the heap that checks for
            // errors, and behave unlike itself.)
            .env("_NO_DEBUG_HEAP", "1")
            .stdin(Stdio::null())
            .stdout(io::stderr())
            .stderr(Stdio::inherit())
            .creation_flags(sys::CREATION_FLAGS)
            .spawn()?
    };
    // (It runs nothing until its first event is answered.)
    if let Err(e) = job.assign(&child) {
        let _ = child.kill();
        return Err(e);
    }
    let mut watch = Watch {
        wow64: false,
        modules: Vec::new(),
        threads: HashMap::new(),
        events: Events::default(),
        asked: HashMap::new(),
        breakpoints: 0,
        crashed: None,
        said: false,
        not_in: None,
        program,
        child: &child,
    };
    let result = watch.run(&job, launch.limit);
    let (events, said, wow64) = (watch.events, watch.said, watch.wow64);
    if result.is_err() {
        job.end();
    }
    drop(job);
    let ended = result?;
    // (Its last event is answered: it is ending.)
    let _ = child.wait();
    let mut notes = Vec::new();
    if !said {
        notes.push(
            "the loader gave no messages, so that failed loads and lookups, and who asked for \
             what, aren't known"
                .to_string(),
        );
    } else if wow64 {
        notes.push(
            "in a 32-bit process, who asked is by a chain of frame pointers: likely, not certain"
                .to_string(),
        );
    }
    Ok(Watched {
        events: events.list,
        more: events.more,
        ended,
        notes,
    })
}

/// A load asked for by name, that hasn't ended.
struct Asked {
    name: String,
    by: Option<Asker>,
    /// Whether its library was loaded.
    loaded: bool,
    /// Whether it was by what programs call; and whether that has called the
    /// loader's own function, whose return isn't its own.
    outermost: bool,
    nested: bool,
}

struct Watch<'a> {
    child: &'a Child,
    program: PathBuf,
    /// Whether it is a 32-bit process.
    wow64: bool,
    modules: Vec<Module>,
    /// Each thread's handle.
    threads: HashMap<u32, u64>,
    events: Events,
    /// Each thread's loads by name, the last asked for last.
    asked: HashMap<u32, Vec<Asked>>,
    /// How many of the loader's own breakpoints were met.
    breakpoints: u32,
    crashed: Option<u32>,
    /// Whether the loader said anything.
    said: bool,
    /// The last symbol it said wasn't there: on which thread, its name, and
    /// the library's.
    not_in: Option<(u32, String, String)>,
}

impl Watch<'_> {
    /// Answers the process's events until it ends, or its time is up.
    fn run(&mut self, job: &Job, limit: Duration) -> io::Result<Ended> {
        let start = Instant::now();
        let mut end = start + limit;
        let mut time_up = false;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let event = if left.is_zero() {
                None
            } else {
                sys::wait(left)?
            };
            let Some(event) = event else {
                if time_up {
                    return Err(io::Error::other("the process doesn't end"));
                }
                time_up = true;
                job.end();
                end = Instant::now() + ENDING;
                continue;
            };
            let handled = time_up || self.event(&event);
            let last = event.code() == kind::EXIT_PROCESS;
            sys::go_on(&event, handled)?;
            if last {
                let status = event.u32(MEMBERS);
                return Ok(match self.crashed {
                    _ if time_up => Ended::TimeUp,
                    Some(code) => Ended::Crashed(code),
                    None if !self.begun() => Ended::NotStarted(status),
                    None => Ended::Exited(status),
                });
            }
        }
    }

    /// Whether the program has begun: its libraries loaded, and the loader's
    /// breakpoint met.
    fn begun(&self) -> bool {
        self.breakpoints > u32::from(self.wow64)
    }

    /// Notes what `event` says; whether, if it is an exception, it is the
    /// debugger's own.
    fn event(&mut self, event: &Raw) -> bool {
        let thread = event.thread();
        match event.code() {
            kind::CREATE_PROCESS => {
                let path = event.file(MEMBERS);
                self.threads.insert(thread, event.u64(MEMBERS + 16));
                self.show_messages();
                let path = path.unwrap_or_else(|| self.program.clone());
                self.module(event.u64(MEMBERS + 24), path);
            }
            kind::CREATE_THREAD => {
                self.threads.insert(thread, event.u64(MEMBERS));
            }
            kind::EXIT_THREAD => {
                self.threads.remove(&thread);
                self.asked.remove(&thread);
            }
            kind::LOAD_DLL => {
                let base = event.u64(MEMBERS + 8);
                if let Some(path) = event.file(MEMBERS) {
                    self.loaded(thread, base, path);
                }
            }
            kind::UNLOAD_DLL => {
                let base = event.u64(MEMBERS);
                if let Some(i) = self.modules.iter().position(|m| m.base == base) {
                    let module = self.modules.remove(i);
                    self.events.push(Event::Unloaded(module.path));
                }
            }
            kind::OUTPUT_DEBUG_STRING => self.message(event),
            kind::EXCEPTION => {
                let code = event.u32(MEMBERS);
                let first = event.u32(MEMBERS + 152) != 0;
                if matches!(code, STATUS_BREAKPOINT | STATUS_WX86_BREAKPOINT) && !self.begun() {
                    self.breakpoints += 1;
                    return true;
                }
                if !first {
                    self.crashed = Some(code);
                }
                return false;
            }
            _ => {}
        }
        true
    }

    /// Asks the process's loader for its messages: `FLG_SHOW_LDR_SNAPS`, in
    /// the `NtGlobalFlag` of its environment block, before any of it runs.
    fn show_messages(&mut self) {
        const FLG_SHOW_LDR_SNAPS: u32 = 2;
        let (own, wow64) = sys::environment_blocks(self.child);
        self.wow64 = wow64.is_some();
        for at in [own.map(|p| p + 0xbc), wow64.map(|p| p + 0x68)] {
            let mut flags = [0; 4];
            if let Some(at) = at
                && sys::read(self.child, at, &mut flags)
            {
                sys::write(
                    self.child,
                    at,
                    u32::from_le_bytes(flags) | FLG_SHOW_LDR_SNAPS,
                );
            }
        }
    }

    fn module(&mut self, base: u64, path: PathBuf) {
        let size = stack::size_at(self.child, base).unwrap_or(0);
        self.modules.push(Module::new(base, size, path));
    }

    fn loaded(&mut self, thread: u32, base: u64, path: PathBuf) {
        self.module(base, path.clone());
        let begun = self.begun();
        // (The loader maps libraries on threads of its own too: which load it
        // is of is by its name.)
        let is = |asked: &&mut Asked| !asked.loaded && same_file(&asked.name, &path);
        let mut by = None;
        let mut how = if begun { How::Unknown } else { How::Start };
        let own = self.asked.get_mut(&thread);
        let own = own.and_then(|list| list.iter_mut().rev().find(is));
        let asked = match own {
            Some(a) => Some(a),
            None => self.asked.values_mut().flatten().find(is),
        };
        if let Some(asked) = asked {
            asked.loaded = true;
            by = asked.by.clone();
            // (Else it is the loader's own doing, before the program begins.)
            if begun || by.is_some() {
                how = How::Name;
            }
        }
        let during = if how == How::Unknown {
            let mut all = self.asked.values().filter_map(|list| list.last());
            match (all.next(), all.next()) {
                (Some(one), None) => Some(one.name.clone()),
                _ => None,
            }
        } else {
            None
        };
        self.events.push(Event::Loaded(Loaded {
            path,
            base: Some(base),
            how,
            by,
            during,
        }));
    }

    /// A string the process gave its debugger: of its loader's, or its own.
    fn message(&mut self, event: &Raw) {
        let (at, wide) = (event.u64(MEMBERS), event.u32(MEMBERS + 8) & 0xffff != 0);
        // (Its length counts characters, or, of a wide string, bytes, by who
        // sent it: it is read as far as its end.)
        let length = usize::try_from(event.u32(MEMBERS + 8) >> 16).unwrap_or(0);
        if wide || length == 0 {
            // (The loader's aren't.)
            return;
        }
        let mut bytes = vec![0; length];
        if !sys::read(self.child, at, &mut bytes) {
            return;
        }
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(length);
        let Some(said) = snaps::read(&String::from_utf8_lossy(&bytes[..end])) else {
            return;
        };
        self.said = true;
        self.heard(event.thread(), said);
    }

    /// Who called the loader, on `thread`, which is stopped.
    fn asker(&self, thread: u32) -> Option<Asker> {
        let handle = *self.threads.get(&thread)?;
        stack::asker(self.child, &self.modules, handle, self.wow64)
    }

    /// Notes what the loader said, on `thread`.
    fn heard(&mut self, thread: u32, said: Said) {
        match said {
            Said::Loading { name, outermost } => {
                let list = self.asked.get(&thread);
                // (What programs call begins by calling the other.)
                if !outermost
                    && list
                        .and_then(|l| l.last())
                        .is_some_and(|a| a.outermost && !a.nested)
                {
                    if let Some(a) = self.asked.get_mut(&thread).and_then(|l| l.last_mut()) {
                        a.nested = true;
                    }
                    return;
                }
                let by = self.asker(thread);
                let list = self.asked.entry(thread).or_default();
                if list.len() < MAX_NESTED {
                    list.push(Asked {
                        name,
                        by,
                        loaded: false,
                        outermost,
                        nested: false,
                    });
                }
            }
            Said::Returned { status, outermost } => {
                let Some(list) = self.asked.get_mut(&thread) else {
                    return;
                };
                if list.last().is_none_or(|a| a.outermost != outermost) {
                    return;
                }
                if let Some(asked) = list.pop()
                    && status >= 0x8000_0000
                    // (What the loader asks for itself before the program
                    // begins, and does without.)
                    && (asked.by.is_some() || self.begun())
                {
                    self.events.push(Event::LoadFailed {
                        name: asked.name,
                        by: asked.by,
                        why: Some(status_text(status)),
                    });
                }
            }
            Said::Unable {
                name,
                parent: Some(parent),
                status,
            } => {
                let module = self.modules.iter().find(|m| same_file(&parent, &m.path));
                self.events.push(Event::LoadFailed {
                    name,
                    by: Some(Asker {
                        module: module.map_or_else(|| parent.into(), |m| m.path.clone()),
                        rva: None,
                        certain: true,
                    }),
                    why: status.map(status_text),
                });
            }
            // (Said again, with its status, as the load returns; but not of
            // what the program itself is linked with, as it starts.)
            Said::Unable {
                name,
                parent: None,
                status,
            } => {
                if self.asked.get(&thread).is_none_or(Vec::is_empty) {
                    self.events.push(Event::LoadFailed {
                        name,
                        by: None,
                        why: status.map(status_text),
                    });
                }
            }
            Said::NotIn { symbol, base } => {
                let module = self.modules.iter().find(|m| m.base == base);
                let name = module.and_then(|m| m.path.file_name());
                self.not_in = name.map(|n| (thread, symbol, n.to_string_lossy().into_owned()));
            }
            Said::NoSymbol { symbol, importer } => {
                let library = self
                    .not_in
                    .take()
                    .filter(|(on, of, _)| *on == thread && *of == symbol)
                    .map(|(.., library)| library);
                let by = match importer {
                    Some(importer) => {
                        let module = self.modules.iter().find(|m| same_file(&importer, &m.path));
                        Some(Asker {
                            module: module.map_or_else(|| importer.into(), |m| m.path.clone()),
                            rva: None,
                            certain: true,
                        })
                    }
                    None => self.asker(thread),
                };
                if by.is_some() || self.begun() {
                    self.events.push(Event::LookupFailed {
                        symbol,
                        library,
                        by,
                    });
                }
            }
            Said::InitializerFailed(path) => {
                self.events.push(Event::InitializerFailed(path));
            }
            Said::Other => {}
        }
    }
}

/// A status, with what it means, if it is one that loading ends with.
fn status_text(status: u32) -> String {
    let means = match status {
        0xc000_0135 => "not found",
        0xc000_0139 => "a symbol it imports isn't in the library it names",
        0xc000_0138 => "an ordinal it imports isn't in the library it names",
        0xc000_0142 => "its initializer failed",
        0xc000_007b => "not a library for this process",
        0xc000_0022 => "access denied",
        0xc000_0034 | 0xc000_003a => "no such path",
        _ => return format!("status {status:#x}"),
    };
    format!("{means} ({status:#x})")
}

/// Whether `path` is of the file `name` asks for: a name, or a path, whose
/// extension, if it has none, is `.dll`.
fn same_file(name: &str, path: &Path) -> bool {
    let last = |text: &str| {
        let last = text.rsplit(['\\', '/']).next().unwrap_or(text);
        last.trim_end_matches('.').to_ascii_lowercase()
    };
    let Some(file) = path.file_name() else {
        return false;
    };
    let (asked, file) = (last(name), last(&file.to_string_lossy()));
    asked == file || (!asked.contains('.') && file.strip_suffix(".dll") == Some(&asked))
}
