//! Runs a program, and records what its loader does as it runs: each library
//! it loads, and who asked for it; the loads and the lookups of symbols that
//! fail; and the initializers that do.
//!
//! **This runs the program.** It is the only crate of ours that does what a
//! file says to do, so nothing calls it unless whoever typed the command asked
//! for that by name.
//!
//! What it learns it is told by the system, by documented means that change
//! nothing on the machine, only in the process started:
//!
//! - Windows: a debugger's events, for each library loaded and unloaded; and
//!   the loader's own messages (`FLG_SHOW_LDR_SNAPS`, "show loader snaps"),
//!   asked for in the new process's own environment block before it runs. (The
//!   usual way, `gflags`, sets it in the registry, for every process of the
//!   name.) The caller is by the thread's stack, as the message is given.
//! - Linux: `LD_DEBUG`, glibc's. (Another C library keeps no such log.)
//! - macOS: `DYLD_PRINT_LIBRARIES`, dyld's.
//!
//! The process, and all that it starts, ends when the watch does: when the
//! program exits, when its time is up, or when this process ends, however it
//! does (on macOS, unless it is killed). It reads nothing from standard input,
//! and what it writes goes to standard error, so that an answer on standard
//! output stays one.

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

// (What each platform says is read, and tested, on every platform.)
#[cfg_attr(not(unix), allow(dead_code))]
mod dyld;
#[cfg_attr(not(unix), allow(dead_code))]
mod glibc;
#[cfg_attr(not(all(windows, target_pointer_width = "64")), allow(dead_code))]
mod snaps;
#[cfg(unix)]
mod unix;
#[cfg(all(windows, target_pointer_width = "64"))]
mod windows;

/// The most events kept: a program can load, or fail to, without end.
pub const MAX_EVENTS: usize = 1 << 16;

/// What is to be run.
#[derive(Clone, Debug)]
pub struct Launch<'a> {
    /// The program, by a path to it (not a name to look for).
    pub program: &'a Path,
    /// Its arguments.
    pub arguments: &'a [OsString],
    /// How long it may run.
    pub limit: Duration,
}

/// What the loader did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watched {
    /// What happened, in order.
    pub events: Vec<Event>,
    /// Whether there was more than [`MAX_EVENTS`] of it, which isn't kept.
    pub more: bool,
    /// How the program ended.
    pub ended: Ended,
    /// What wasn't, or can't be, recorded: sentences.
    pub notes: Vec<String>,
}

/// How a program ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// It exited, with this status.
    Exited(u32),
    /// A fault, or something else that it didn't handle, ended it: Windows'
    /// exception code, or a signal's number.
    Crashed(u32),
    /// Its loader ended it before it began, with this status: Windows'
    /// `NTSTATUS`, or the exit status of a Unix loader.
    NotStarted(u32),
    /// Its time was up, and it was ended.
    TimeUp,
}

/// Something the loader did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// It loaded a library.
    Loaded(Loaded),
    /// It unloaded one: its path.
    Unloaded(PathBuf),
    /// It didn't load one.
    LoadFailed {
        /// Its name, as it was asked for.
        name: String,
        /// Who asked.
        by: Option<Asker>,
        /// Why, if that is known: a status, or what was wrong.
        why: Option<String>,
    },
    /// It didn't find a symbol.
    LookupFailed {
        /// Its name, or `#` and its ordinal.
        symbol: String,
        /// The library it was looked up in, if that is known. (glibc's log
        /// doesn't tell that from the one whose file needs it.)
        library: Option<String>,
        /// Who asked.
        by: Option<Asker>,
    },
    /// A library's initializer said that it failed: its name.
    InitializerFailed(String),
}

/// A library loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// Its file.
    pub path: PathBuf,
    /// Where it was put.
    pub base: Option<u64>,
    /// How it came to be.
    pub how: How,
    /// Who asked for it: by name, or by what it was linked with.
    pub by: Option<Asker>,
    /// The library being loaded by name when it was, whose own needs, or
    /// theirs, it would be: if one was, and no other.
    pub during: Option<String>,
}

/// How a library came to be loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum How {
    /// Before the program began.
    Start,
    /// A module's file names it, so that it was loaded with that one.
    Linked,
    /// By name, as the program ran.
    Name,
    /// It isn't known.
    Unknown,
}

impl How {
    /// A word for it.
    pub fn name(self) -> &'static str {
        match self {
            How::Start => "start",
            How::Linked => "linked",
            How::Name => "name",
            How::Unknown => "unknown",
        }
    }

    /// The one with this [`name`](How::name).
    pub fn named(name: &str) -> Option<How> {
        [How::Start, How::Linked, How::Name, How::Unknown]
            .into_iter()
            .find(|h| h.name() == name)
    }
}

/// Who asked for something: a module's code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asker {
    /// The module's file.
    pub module: PathBuf,
    /// Where in it the call returns to, from the module's start, if that is
    /// known.
    pub rva: Option<u64>,
    /// Whether that is certain: from unwind data, or the loader's own word;
    /// not from a chain of frame pointers.
    pub certain: bool,
}

/// Whether [`watch`] can run a program of `format` here.
pub fn can_watch(format: Format) -> bool {
    match format {
        Format::Pe => cfg!(all(windows, target_pointer_width = "64")),
        Format::Elf => cfg!(target_os = "linux"),
        Format::MachO => cfg!(target_os = "macos"),
    }
}

/// A program's format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Windows'.
    Pe,
    /// Linux's.
    Elf,
    /// macOS's.
    MachO,
}

/// Runs `launch`'s program, and says what its loader did.
///
/// # Errors
///
/// If it can't be started, or can't be watched: it isn't left running.
pub fn watch(launch: &Launch<'_>) -> io::Result<Watched> {
    #[cfg(all(windows, target_pointer_width = "64"))]
    return windows::watch(launch);
    #[cfg(unix)]
    return unix::watch(launch);
    #[cfg(not(any(unix, all(windows, target_pointer_width = "64"))))]
    {
        let _ = launch;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "programs can't be run here",
        ))
    }
}

/// Events, as many as are kept.
#[derive(Default)]
struct Events {
    list: Vec<Event>,
    more: bool,
}

impl Events {
    fn push(&mut self, event: Event) {
        if self.list.len() < MAX_EVENTS {
            self.list.push(event);
        } else {
            self.more = true;
        }
    }
}
