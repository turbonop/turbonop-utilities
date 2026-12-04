//! What a link takes from its process, given per link where one process
//! links again and again (a warm link server): the environment variables
//! a link reads (`LIB`, `PATH`, `TURBOLINK_C2`) and where its output goes.
//!
//! A one-shot link sets nothing: variables are the process's and output
//! is its standard output and error. A server sets them around each link
//! ([`set_link`]); its links run one at a time.

use std::ffi::OsString;
use std::sync::{Mutex, PoisonError};

/// Which output: standard output, or standard error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Out,
    Err,
}

/// Where a link's output goes.
pub type Sink = Box<dyn FnMut(Stream, &[u8]) + Send>;

/// The current link's environment and sink, when a server set them.
struct Link {
    vars: Vec<(String, OsString)>,
    sink: Sink,
}

static LINK: Mutex<Option<Link>> = Mutex::new(None);

/// Sets the next links' environment variables (`vars`, as their client
/// had them) and where their output goes; `None` to go back to the
/// process's own.
pub fn set_link(link: Option<(Vec<(String, OsString)>, Sink)>) {
    *LINK.lock().unwrap_or_else(PoisonError::into_inner) =
        link.map(|(vars, sink)| Link { vars, sink });
}

/// Environment variable `name`, as the link has it.
pub fn var_os(name: &str) -> Option<OsString> {
    if let Some(link) = &*LINK.lock().unwrap_or_else(PoisonError::into_inner) {
        return link
            .vars
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone());
    }
    std::env::var_os(name)
}

/// Writes `bytes` to the link's sink, if a server set one (else returns
/// false: the caller writes to the process's own stream).
pub(crate) fn to_sink(stream: Stream, bytes: &[u8]) -> bool {
    if let Some(link) = &mut *LINK.lock().unwrap_or_else(PoisonError::into_inner) {
        (link.sink)(stream, bytes);
        return true;
    }
    false
}
