//! Where a link's input files' bytes come from.
//!
//! A one-shot link maps each file and leaves it mapped until the process
//! ends. A warm link server ([`keep_inputs`]) reads each file whole and
//! closes it: it holds no file open between links, so a compiler can write
//! an object or a type server the server has read. It keeps what it read,
//! keyed by the file's path, size and last write time, and reads a file
//! again only when one of those has changed.
//!
//! Bytes are handed out as `'static`, as everything a link refers to lives
//! as long as the link's data. A changed file's old bytes stay too, since
//! links before may still refer to them. The cache counts what it holds,
//! so that a server can end and start afresh past a limit
//! ([`kept_bytes`]).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::SystemTime;

/// A file as the cache last read it: its size, last write time, and bytes.
struct Kept {
    len: u64,
    modified: Option<SystemTime>,
    bytes: &'static [u8],
}

/// The files kept, by path.
struct Cache {
    files: Mutex<turbonop_hash::Map<PathBuf, Kept>>,
    bytes: AtomicU64,
}

static CACHE: OnceLock<Cache> = OnceLock::new();

/// From now on, input files are read and kept rather than mapped (for a
/// process that links again and again).
pub fn keep_inputs() {
    CACHE.get_or_init(|| Cache {
        files: Mutex::new(turbonop_hash::Map::default()),
        bytes: AtomicU64::new(0),
    });
}

/// Whether input files are kept ([`keep_inputs`]): this process links
/// again and again.
pub fn keeping() -> bool {
    CACHE.get().is_some()
}

/// How many bytes of input files are kept (0 when they are mapped).
pub fn kept_bytes() -> u64 {
    CACHE.get().map_or(0, |c| c.bytes.load(Ordering::Relaxed))
}

/// The bytes of the file at `path`: mapped, or (with [`keep_inputs`]) as
/// kept, read again if it changed.
pub fn read(path: &Path) -> std::io::Result<&'static [u8]> {
    let Some(cache) = CACHE.get() else {
        let map = turbonop_mmap::Mmap::open(path)?;
        return Ok(&Box::leak(Box::new(map))[..]);
    };
    let meta = std::fs::metadata(path)?;
    let (len, modified) = (meta.len(), meta.modified().ok());
    let key = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    if let Some(k) = cache
        .files
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
        && k.len == len
        && k.modified == modified
        && modified.is_some()
    {
        return Ok(k.bytes);
    }
    // (Read with the lock released: files are read at once.)
    let data = std::fs::read(path)?;
    let bytes: &'static [u8] = Box::leak(data.into_boxed_slice());
    cache.bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
    cache
        .files
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(
            key,
            Kept {
                len,
                modified,
                bytes,
            },
        );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Kept bytes are the file's, again while it is unchanged, and new once
    /// it changes; the file isn't held open.
    #[test]
    fn kept_until_changed() {
        keep_inputs();
        let dir = std::env::temp_dir().join(format!("turbonop-link-inputs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.obj");
        std::fs::write(&p, b"first").unwrap();
        let a = read(&p).unwrap();
        assert_eq!(a, b"first");
        assert!(std::ptr::eq(a, read(&p).unwrap()));
        // (Rewritable while kept: nothing holds it open.)
        std::fs::write(&p, b"second, longer").unwrap();
        assert_eq!(read(&p).unwrap(), b"second, longer");
        assert_eq!(a, b"first");
        assert!(kept_bytes() >= 19);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
