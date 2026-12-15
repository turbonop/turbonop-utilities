//! turbonop-link's engine: a PE/COFF linker that accepts what `link.exe`
//! accepts and does the same, on every core (see `docs/turbonop-link.md`).
//!
//! The phases: the command line ([`args`], [`config`]); the inputs read
//! and their symbols resolved, libraries searched as `link.exe` searches
//! them ([`resolve`], [`object`]); what stays and where ([`layout`]); the
//! image written ([`write`]); all of it in order ([`link`]).

#![forbid(unsafe_code)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod address;
pub mod args;
mod bad_fixup;
mod base_address;
mod checksum;
mod coff_records;
pub mod command;
pub mod config;
pub mod diagnostic;
mod directives;
mod dos_stub;
mod eh_continuation;
mod exp;
mod export_files;
mod exports;
mod fixed_tie_sort;
mod global_names;
mod guard;
mod hot_patch;
mod icf;
mod identity;
mod ilk;
mod image_headers;
mod implib;
mod incremental;
pub mod index;
pub mod inputs;
mod layout;
pub mod link;
mod link_exe;
mod load_config;
mod loading;
pub mod ltcg;
mod manifest;
mod merge;
pub mod object;
pub mod options;
mod output;
pub mod output_paths;
mod own_code;
mod patch;
pub mod paths;
mod pdb;
mod pdb_sources;
mod pdb_units;
mod reads;
mod repro;
pub mod resolve;
mod resources;
mod rich;
mod stripped;
mod subsections;
mod type_records;
mod warm;
mod write;

/// What a link sets for the whole process, from its command line: the
/// threads (`/TURBONOP:threads`, else [`default_threads`]: no environment
/// variable says otherwise) and `/TIME+`'s detail (the PDB's phases too).
pub fn start(config: &config::Config) {
    turbonop_par::ignore_environment();
    if let Some(n) = config.turbonop.threads {
        turbonop_par::set_threads(n);
    } else if let (Ok(n), Some(cores)) = (
        std::thread::available_parallelism(),
        turbonop_process::cores(),
    ) {
        turbonop_par::set_threads(default_threads(n.get(), cores));
    }
    turbonop_pdb_write::set_timing(config.time_detail);
}

/// The threads a link runs when none are asked for, `available` of them
/// available on a machine of `cores`: every one without simultaneous
/// multithreading; with it, a quarter of the share that are a core's
/// second (or later) thread fewer. A link is bound by memory and soft
/// faults, which a core's sibling threads share, so the siblings cost CPU
/// for little time. chrome.dll on a 16-core, 32-thread ThreadRipper 1950X,
/// 12 paired links each against 32 threads: 28 took the same time
/// (−0.02 ± 0.11 s of 13.7) for 11.4 s less CPU (of 167) and 109 MiB less
/// commit; 26 took 0.13 ± 0.09 s more (twice so) for 13.8 s less CPU;
/// 30 took 0.37 s less in an earlier sweep, for 6 s less CPU. 28 is what
/// this gives there.
pub fn default_threads(available: usize, cores: turbonop_process::Cores) -> usize {
    if cores.physical == 0 || cores.physical >= cores.logical {
        return available;
    }
    let siblings = available * (cores.logical - cores.physical) / cores.logical;
    (available - siblings / 4).max(1)
}

/// Writes `text` to the output as link.exe writes its messages: each line
/// ending with CR LF (its output is text), a last line ended too.
pub fn say(text: &str) {
    use std::io::Write;
    let mut shown = text.replace("\r\n", "\n").replace('\n', "\r\n");
    if !shown.ends_with("\r\n") {
        shown.push_str("\r\n");
    }
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(shown.as_bytes());
    let _ = out.flush();
}

/// What gives back the memory the program freed and its allocator keeps,
/// on the thread that calls it (`turbonop_global_alloc::give_back_freed`):
/// set by the program's `main`, which names its allocator (this library
/// names none). Run on every thread before the PDB's merge makes its
/// records (what its numbering freed given back first).
pub static GIVE_BACK_FREED: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

/// What the program does once its link is known to take a while: set by its
/// `main` (what would cost a short link too much: a thread is 1% of a small
/// program's).
pub static LINK_IS_LONG: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

/// The link takes a while (see [`LINK_IS_LONG`]).
pub(crate) fn link_is_long() {
    if let Some(told) = LINK_IS_LONG.get() {
        told();
    }
}

/// Writes a line to the error output (`/TIME`, `/VERBOSE`).
pub fn tell(line: &str) {
    use std::io::Write;
    if TELL_ON_OUTPUT.load(std::sync::atomic::Ordering::Relaxed) {
        // (Each line marked, on the output with the messages: in the order
        // written, which two pipes wouldn't keep.)
        let mut text = Vec::with_capacity(line.len() + 2);
        for l in line.split('\n') {
            text.push(TOLD);
            text.extend_from_slice(l.as_bytes());
            text.push(b'\n');
        }
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(&text);
        let _ = out.flush();
        return;
    }
    let mut text = line.to_owned();
    text.push('\n');
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(text.as_bytes());
    let _ = err.flush();
}

/// Set in a worker whose parent passes its output on: [`tell`]'s lines go
/// to the output too, each after [`TOLD`], and the parent writes them to
/// its error output. One pipe keeps them in order with [`say`]'s.
pub static TELL_ON_OUTPUT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// What starts a line of the error output that a worker writes to its
/// output (see [`TELL_ON_OUTPUT`]).
pub const TOLD: u8 = 0x02;

/// `n` (a count or size the link computed) as a `u32`: an image and what
/// it holds are smaller than 4 GB.
#[track_caller]
pub(crate) fn n32(n: usize) -> u32 {
    u32::try_from(n).expect("an image and its parts are under 4 GB")
}

/// `n` (a count the link computed) as a `u16`.
#[track_caller]
pub(crate) fn n16(n: usize) -> u16 {
    u16::try_from(n).expect("fewer than 65536")
}

/// The low 32 bits of `v` (a relocation's addition wraps, as the
/// processor's does).
pub(crate) fn low32(v: u64) -> u32 {
    u32::try_from(v & 0xFFFF_FFFF).expect("masked to 32 bits")
}
