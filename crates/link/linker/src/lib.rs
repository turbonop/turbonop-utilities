//! turbonop-link's engine: a PE/COFF linker that accepts what `link.exe`
//! accepts and does the same, on every core (see `docs/turbonop-link.md`).
//!
//! The phases: the command line ([`args`], [`config`]); the inputs read
//! and their symbols resolved, libraries searched as `link.exe` searches
//! them ([`resolve`], [`object`]); what stays and where ([`layout`]); the
//! image written ([`write`]); all of it in order ([`link`]).

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod args;
pub mod c2;
pub mod config;
pub mod env;
pub mod exp;
pub mod exports;
pub mod guard;
pub mod icf;
pub mod implib;
pub mod inputs;
pub mod layout;
pub mod link;
pub mod ltcg;
pub mod manifest;
pub mod msqsort;
pub mod object;
pub mod output;
pub mod pdb;
pub mod resolve;
pub mod resources;
pub mod rich;
pub mod write;

/// Writes `text` to the output as link.exe writes its messages: each line
/// ending with CR LF (its output is text), a last line ended too. (To the
/// link's sink, when a server set one: [`env::set_link`].)
pub fn say(text: &str) {
    use std::io::Write;
    let mut shown = text.replace("\r\n", "\n").replace('\n', "\r\n");
    if !shown.ends_with("\r\n") {
        shown.push_str("\r\n");
    }
    if env::to_sink(env::Stream::Out, shown.as_bytes()) {
        return;
    }
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(shown.as_bytes());
    let _ = out.flush();
}

/// Writes a line to the error output (`/TIME`, `/VERBOSE`): to the link's
/// sink, when a server set one.
pub fn tell(line: &str) {
    use std::io::Write;
    let mut text = line.to_owned();
    text.push('\n');
    if env::to_sink(env::Stream::Err, text.as_bytes()) {
        return;
    }
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(text.as_bytes());
    let _ = err.flush();
}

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
