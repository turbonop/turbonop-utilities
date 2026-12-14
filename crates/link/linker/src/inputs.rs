//! Where a link's input files' bytes come from: each file mapped, and left
//! mapped until the process ends (everything a link refers to lives as
//! long as the link's data, so the bytes are handed out as `'static`).
//!
//! They are not unmapped before the exit, as lld doesn't unmap them:
//! unmapping a large link's inputs while its other threads run costs each
//! of them flushes of its address translations (chrome.dll's 16 GB took
//! 15 s of the processors, 1.3 s of the wall), where the system's own
//! teardown, after the last thread, costs less. So a worker's inputs stay
//! mapped (and, on Windows, can't be truncated or deleted) for the few
//! seconds the system takes to tear it down after it says it is done.

use std::path::Path;

/// The bytes of the file at `path`, mapped (`turbonop_mmap::open_static`).
pub fn read(path: &Path) -> std::io::Result<&'static [u8]> {
    turbonop_mmap::open_static(path)
}

/// Ends the process with `code`, the link done: `mark` written to its
/// output and error output (the sign a waiting parent reads), then the
/// exit, its memory and its inputs' mappings taken back by the system
/// after (see the module's comment).
pub fn exit_done(code: i32, mark: &[u8]) -> ! {
    use std::io::Write;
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
