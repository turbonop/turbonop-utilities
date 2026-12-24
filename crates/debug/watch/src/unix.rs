//! Linux and macOS: the program is run with its loader's log asked for by the
//! environment, in a file of its own.

// Two system calls that the standard library has no function for: to end a
// group of processes, and to have the program end if this process does.
#![allow(unsafe_code)]

use std::fs::File;
use std::io::{self, Read as _};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::{Ended, Event, Launch, Watched};

/// The largest log read, and written: a program can load without end.
const MAX_LOG: u64 = 1 << 28;

/// A directory of this watch's own, removed with it.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Scratch> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let mut tries = 0;
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!("turbonop-watch-{}-{n}", std::process::id());
            let path = std::env::temp_dir().join(name);
            // (A new one: never another's, nor a link to one.)
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(Scratch(std::path::absolute(path)?)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 100 => tries += 1,
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The program, and what it started, which end when this is dropped.
struct Running(Child);

impl Running {
    fn end(&mut self) {
        // (Its group is of its own ID; until it is waited for, that is no
        // other's.)
        if let Ok(id) = i32::try_from(self.0.id()) {
            // SAFETY: no pointers.
            unsafe { libc::kill(-id, libc::SIGKILL) };
        }
        let _ = self.0.kill();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.end();
        let _ = self.0.wait();
    }
}

pub(crate) fn watch(launch: &Launch<'_>) -> io::Result<Watched> {
    let program = std::path::absolute(launch.program)?;
    let directory = std::env::current_dir()?;
    let scratch = Scratch::new()?;
    let log = scratch.0.join("log");
    let mut command = Command::new(&program);
    command
        .args(launch.arguments)
        .stdin(Stdio::null())
        .stdout(io::stderr())
        .stderr(Stdio::inherit())
        .process_group(0);
    if cfg!(target_os = "macos") {
        command
            .env("DYLD_PRINT_LIBRARIES", "1")
            .env("DYLD_PRINT_TO_FILE", &log);
    } else {
        command
            .env("LD_DEBUG", "files,libs")
            .env("LD_DEBUG_OUTPUT", &log);
    }
    #[cfg(target_os = "linux")]
    {
        let ending = || {
            // SAFETY: a system call without pointers, which may be made
            // between fork and exec.
            unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
            Ok(())
        };
        // SAFETY: `ending` makes one system call, and nothing else.
        unsafe { command.pre_exec(ending) };
    }
    let mut running = Running(command.spawn()?);
    let log = if cfg!(target_os = "macos") {
        log
    } else {
        // (glibc puts the process's ID after the name.)
        scratch.0.join(format!("log.{}", running.0.id()))
    };
    let (status, too_large) = wait(&mut running, launch.limit, &log)?;
    let mut notes = Vec::new();
    if too_large {
        notes.push(format!(
            "its loader's log grew past {MAX_LOG} bytes: the program was ended then"
        ));
    }
    let mut bytes = Vec::new();
    match File::open(&log) {
        Ok(file) => {
            file.take(MAX_LOG).read_to_end(&mut bytes)?;
        }
        Err(_) => notes.push(
            if cfg!(target_os = "macos") {
                "dyld printed nothing, as for a program that is protected (of the system, or with \
                 the hardened runtime): what it loaded isn't known"
            } else {
                "its loader kept no log, as only glibc's does, and not of a program that is linked \
                 statically or gains privileges: what it loaded isn't known"
            }
            .to_string(),
        ),
    }
    let text = String::from_utf8_lossy(&bytes);
    let (events, begun) = if cfg!(target_os = "macos") {
        if !bytes.is_empty() {
            notes.push(
                "dyld says only what it loaded: who asked, and what failed, isn't known"
                    .to_string(),
            );
        }
        (crate::dyld::read(&text, &program), true)
    } else {
        let read = crate::glibc::read(&text, &directory);
        (read.events, read.begun)
    };
    let failed = |e: &Event| matches!(e, Event::LoadFailed { .. } | Event::LookupFailed { .. });
    let ended = match status {
        None => Ended::TimeUp,
        Some(status) => match (status.code(), status.signal()) {
            // (What glibc's loader ends with, if it can't start a program.)
            (Some(127), _) if !begun && events.list.iter().any(failed) => Ended::NotStarted(127),
            (Some(code), _) => Ended::Exited(u32::try_from(code).unwrap_or(0)),
            (None, signal) => {
                Ended::Crashed(signal.and_then(|s| u32::try_from(s).ok()).unwrap_or(0))
            }
        },
    };
    Ok(Watched {
        events: events.list,
        more: events.more,
        ended,
        notes,
    })
}

/// Waits for the program to exit, and ends it if it doesn't in `limit`
/// (`None`), or its log, at `log`, is too large (`true`).
fn wait(
    running: &mut Running,
    limit: Duration,
    log: &Path,
) -> io::Result<(Option<std::process::ExitStatus>, bool)> {
    let start = Instant::now();
    let mut pause = Duration::from_millis(1);
    loop {
        if let Some(status) = running.0.try_wait()? {
            return Ok((Some(status), false));
        }
        let left = limit.saturating_sub(start.elapsed());
        let large = std::fs::metadata(log).is_ok_and(|m| m.len() > MAX_LOG);
        if left.is_zero() || large {
            running.end();
            running.0.wait()?;
            return Ok((None, large));
        }
        std::thread::sleep(pause.min(left));
        pause = (pause * 2).min(Duration::from_millis(50));
    }
}
