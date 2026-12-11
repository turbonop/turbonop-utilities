//! Where a link's input files' bytes come from: each file mapped, and left
//! mapped until the link is done (everything a link refers to lives as
//! long as the link's data, so the bytes are handed out as `'static`); then
//! given back before the process says so (see [`quiesce`] and
//! `turbonop_mmap::release_all`), so that a build may rewrite them at once.

use std::path::Path;

/// The bytes of the file at `path`, mapped (`turbonop_mmap::open_static`).
pub fn read(path: &Path) -> std::io::Result<&'static [u8]> {
    turbonop_mmap::open_static(path)
}

/// Waits for every thread that may still read an input (those warming
/// them, and hashing precompiled headers): once it returns, the link
/// reads no input again, and `turbonop_mmap::release_all` may give them
/// back.
pub fn quiesce() {
    crate::warm::join_all();
}

/// Begins giving the inputs back (on threads of their own), once the link
/// reads none of them again: [`exit_given_back`] waits for them.
///
/// # Safety
///
/// Nothing reads an input's bytes after this, on any thread (threads
/// that might are joined first, as by [`quiesce`]).
#[allow(unsafe_code, reason = "the inputs' mappings given up early")]
pub unsafe fn give_back_early() {
    quiesce();
    // SAFETY: the caller's promise; the threads that read inputs joined.
    unsafe { turbonop_mmap::release_all_in_background() };
}

/// Ends the process with `code`, the link done: its inputs given back first
/// (unmapped and closed, so that a build may rewrite them as soon as it
/// hears), then `mark` written to its output and error output (the sign a
/// waiting parent reads), then the exit. A large link's memory is freed by
/// the system after.
#[allow(unsafe_code, reason = "the inputs' mappings given up at the end")]
pub fn exit_given_back(code: i32, mark: &[u8]) -> ! {
    use std::io::Write;
    quiesce();
    // SAFETY: the link is over: `run` returned (every frame that read an
    // input gone), the threads that read inputs joined (`quiesce`; a
    // library's index build joined when its library was dropped; the
    // rest scoped, or joined by the link). After this, nothing reads an
    // input: the mark's writes, then the exit (no destructors run).
    unsafe { turbonop_mmap::release_all() };
    let _ = std::io::stdout().lock().write_all(mark);
    let _ = std::io::stdout().lock().flush();
    let _ = std::io::stderr().lock().write_all(mark);
    let _ = std::io::stderr().lock().flush();
    std::process::exit(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes are the file's.
    #[test]
    fn a_file_read_is_its_bytes() {
        let dir = std::env::temp_dir().join(format!("turbonop-link-inputs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.obj");
        std::fs::write(&p, b"bytes").unwrap();
        assert_eq!(read(&p).unwrap(), b"bytes");
        assert!(read(&dir.join("missing.obj")).is_err());
    }
}
