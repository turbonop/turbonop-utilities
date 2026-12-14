//! Whether a file is the one the last link read, by its time and size.

use std::path::Path;

/// A file's stamp: its size, its last write time and, on Windows, its
/// creation time, or elsewhere its status change time and its inode (each
/// time in nanoseconds since 1970). A file rewritten, or replaced by
/// another moved into its place, has another.
pub type Stamp = [u64; 4];

/// The stamp of the file at `path`, if it can be trusted: written, and come
/// to be there (a copy keeps the time its original was written), before
/// `started` (the link's start) by more than the coarsest file times' grain,
/// so that it can't have changed since the link read it.
pub fn stamp(path: &Path, started: std::time::SystemTime) -> Option<Stamp> {
    let s = stamp_of(path)?;
    let last = s[1].max(since_1970(s[2]));
    let last = std::time::UNIX_EPOCH + std::time::Duration::from_nanos(last);
    (last + std::time::Duration::from_secs(2) <= started).then_some(s)
}

/// A stamp's creation time as nanoseconds since 1970 (Windows counts it in
/// 100 ns since 1601); elsewhere its status change time, which is so.
fn since_1970(time: u64) -> u64 {
    /// 1601 to 1970, in 100 ns.
    const YEARS: u64 = 116_444_736_000_000_000;
    if cfg!(windows) {
        time.saturating_sub(YEARS).saturating_mul(100)
    } else {
        time
    }
}

/// A library's stamp, as [`stamp`]: none for a thin library, whose
/// members' files change without it (its members are then hashed, as a
/// library's just written are).
pub fn library_stamp(path: &Path, started: std::time::SystemTime) -> Option<Stamp> {
    use std::io::Read;
    let s = stamp(path, started)?;
    let mut magic = [0u8; 8];
    std::fs::File::open(path)
        .ok()?
        .read_exact(&mut magic)
        .ok()?;
    (&magic != turbonop_archive::THIN_MAGIC).then_some(s)
}

/// The stamp of the file at `path` (see [`Stamp`]), however recent (an
/// output's, just written).
pub fn stamp_of(path: &Path) -> Option<Stamp> {
    let m = std::fs::metadata(path).ok()?;
    if !m.is_file() {
        return None;
    }
    let nanos = |t: std::time::SystemTime| -> Option<u64> {
        u64::try_from(t.duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos()).ok()
    };
    let written = m.modified().ok()?;
    #[cfg(windows)]
    let (a, b) = {
        use std::os::windows::fs::MetadataExt;
        (m.creation_time(), 0)
    };
    #[cfg(unix)]
    let (a, b) = {
        use std::os::unix::fs::MetadataExt;
        (
            u64::try_from(m.ctime())
                .unwrap_or(0)
                .wrapping_mul(1_000_000_000)
                .wrapping_add(u64::try_from(m.ctime_nsec()).unwrap_or(0)),
            m.ino(),
        )
    };
    #[cfg(not(any(windows, unix)))]
    let (a, b) = (0, 0);
    Some([m.len(), nanos(written)?, a, b])
}

#[cfg(test)]
mod tests {
    use super::super::tests::side_dir;
    use super::*;

    /// A file's stamp is trusted only once it is older than the link by
    /// more than file times' grain; another write, or another file moved
    /// into its place, gives another stamp.
    #[test]
    fn a_files_stamp_tells_a_rewrite() {
        use std::time::{Duration, SystemTime};
        let dir = side_dir("stamp");
        let p = dir.join("a.obj");
        std::fs::write(&p, b"one").unwrap();
        // (Just written: not trusted.)
        assert_eq!(stamp(&p, SystemTime::now()), None);
        let then = SystemTime::now() - Duration::from_secs(60);
        let set = |p: &std::path::Path, t: SystemTime| {
            std::fs::File::options()
                .write(true)
                .open(p)
                .unwrap()
                .set_modified(t)
                .unwrap();
        };
        set(&p, then);
        // (Come to be there just now, though written a minute ago, as a copy
        // is: not trusted either, but by a link that starts later.)
        assert_eq!(stamp(&p, SystemTime::now()), None);
        let later = || SystemTime::now() + Duration::from_secs(10);
        let a = stamp(&p, later()).unwrap();
        assert_eq!(stamp(&p, later()), Some(a));
        assert_eq!(a[0], 3);
        // (Rewritten, its time set back: the same size, the same time; on
        // Windows the creation time is the same too, so only another
        // size or time tells it. A file moved into its place does.)
        std::fs::write(&p, b"two!").unwrap();
        set(&p, then);
        assert_ne!(stamp(&p, later()), Some(a));
        let q = dir.join("b.obj");
        std::fs::write(&q, b"one").unwrap();
        set(&q, then);
        std::thread::sleep(Duration::from_millis(20));
        let moved_in = dir.join("c.obj");
        std::fs::write(&moved_in, b"one").unwrap();
        set(&moved_in, then);
        std::fs::rename(&moved_in, &p).unwrap();
        let b = stamp(&p, later()).unwrap();
        assert_eq!(b[..2], a[..2]);
        assert_ne!(b, a);
        // (Not a file: none.)
        assert_eq!(stamp(&dir, later()), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
