//! Writing an output file (the image, the PDB) at once.

use std::io;
use std::path::Path;

/// Below this, a file is written with one write.
#[cfg(windows)]
const MAPPED_MIN: usize = 8 << 20;

/// Writes `bytes` to `path`, replacing it. A large file is written on
/// every core, through views (written at offsets from many threads, NTFS
/// would zero-fill ahead of each write out of order; a view's pages are
/// the file cache's). A file that is there already is written over in
/// place, its cached pages reused (a new file's pages are taken from the
/// standby list, whose lock all the threads then wait on: 0.9 s for a
/// 1 GB PDB); where it can't be (another process has it open), a new file
/// is written beside it and renamed into its place. Where neither can be
/// done, it is written with one write.
pub fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    #[cfg(windows)]
    if bytes.len() >= MAPPED_MIN {
        let len = bytes.len() as u64;
        let copy = |mut out: turbonop_mmap::Output| -> io::Result<()> {
            out.views(8 << 20).map(|mut views| {
                turbonop_par::for_each_chunk_mut(&mut views, 1, |vs| {
                    for v in vs.iter_mut() {
                        let at = usize::try_from(v.offset()).unwrap_or(usize::MAX);
                        let len = v.len();
                        v.copy_from_slice(&bytes[at..at + len]);
                    }
                });
            })
        };
        if path.is_file()
            && let Ok(out) = turbonop_mmap::Output::open_existing(path, len)
            && copy(out).is_ok()
        {
            return Ok(());
        }
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".turbolink-{}.tmp", std::process::id()));
        let temp = path.with_file_name(name);
        // (A file of this name left by an earlier process of this id.)
        let _ = std::fs::remove_file(&temp);
        // (Where a file can't be mapped, a compressed directory or a file
        // system that can't, it is written as below.)
        if let Ok(out) = turbonop_mmap::Output::create_new(&temp, len) {
            let replaced = copy(out).and_then(|()| std::fs::rename(&temp, path));
            if replaced.is_ok() {
                return Ok(());
            }
            let _ = std::fs::remove_file(&temp);
        }
    }
    std::fs::write(path, bytes)
}
