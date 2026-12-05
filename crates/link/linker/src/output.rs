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
    write_by(path, bytes.len(), &mut |views| {
        turbonop_par::for_each_chunk_mut(views, 1, |vs| {
            for (at, v) in vs.iter_mut() {
                let len = v.len();
                v.copy_from_slice(&bytes[*at..*at + len]);
            }
        });
    })
}

/// Writes `bytes` to `path` as [`write`] does, but a page the file has
/// already, the same, isn't written again (an incremental relink's image,
/// most of it what the last link wrote: its pages not dirtied, not written
/// back to the disk).
pub fn write_changed(path: &Path, bytes: &[u8]) -> io::Result<()> {
    const PAGE: usize = 4096;
    write_by(path, bytes.len(), &mut |views| {
        turbonop_par::for_each_chunk_mut(views, 1, |vs| {
            for (at, v) in vs.iter_mut() {
                let len = v.len();
                let new = &bytes[*at..*at + len];
                for (dst, src) in v.chunks_mut(PAGE).zip(new.chunks(PAGE)) {
                    if dst != src {
                        dst.copy_from_slice(src);
                    }
                }
            }
        });
    })
}

/// What writes a file's bytes into views of it: (offset, bytes).
pub type Fill<'a> = dyn FnMut(&mut [(usize, &mut [u8])]) + 'a;

/// Writes a file of `len` bytes to `path`, as [`write`] does, its bytes
/// written by `fill` into views of it: (offset, bytes), each starting at a
/// multiple of 8 MB, covering the file (each byte of them to be written).
/// So a file can be written straight into its place, never built whole in
/// memory first.
pub fn write_by(path: &Path, len: usize, fill: &mut Fill<'_>) -> io::Result<()> {
    #[cfg(windows)]
    if len >= MAPPED_MIN {
        let mut into = |mut out: turbonop_mmap::Output| -> io::Result<()> {
            let mut views = out.views(VIEW)?;
            let mut parts: Vec<(usize, &mut [u8])> = views
                .iter_mut()
                .map(|v| {
                    (
                        usize::try_from(v.offset()).unwrap_or(usize::MAX),
                        &mut v[..],
                    )
                })
                .collect();
            fill(&mut parts);
            Ok(())
        };
        if path.is_file()
            && let Ok(out) = turbonop_mmap::Output::open_existing(path, len as u64)
            && into(out).is_ok()
        {
            return Ok(());
        }
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".turbonop-link-{}.tmp", std::process::id()));
        let temp = path.with_file_name(name);
        // (A file of this name left by an earlier process of this id.)
        let _ = std::fs::remove_file(&temp);
        // (Where a file can't be mapped, a compressed directory or a file
        // system that can't, it is written as below.)
        if let Ok(out) = turbonop_mmap::Output::create_new(&temp, len as u64) {
            let replaced = into(out).and_then(|()| std::fs::rename(&temp, path));
            if replaced.is_ok() {
                return Ok(());
            }
            let _ = std::fs::remove_file(&temp);
        }
    }
    let mut bytes = vec![0u8; len];
    let mut parts: Vec<(usize, &mut [u8])> = bytes
        .chunks_mut(VIEW)
        .enumerate()
        .map(|(i, c)| (i * VIEW, c))
        .collect();
    fill(&mut parts);
    drop(parts);
    // (Where it can't be written over, a program just run whose image the
    // system still has mapped (`ERROR_USER_MAPPED_FILE`): written beside
    // it and renamed into its place.)
    std::fs::write(path, &bytes).or_else(|e| {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".turbonop-link-{}.tmp", std::process::id()));
        let temp = path.with_file_name(name);
        let replaced = std::fs::write(&temp, &bytes).and_then(|()| std::fs::rename(&temp, path));
        if replaced.is_err() {
            let _ = std::fs::remove_file(&temp);
            return Err(e);
        }
        Ok(())
    })
}

/// The size of a view of an output (a multiple of 64 KB, where a view can
/// start, and of 1 MB).
const VIEW: usize = 8 << 20;

/// Updates the file `path` in place: its length `len`, then `writes` (each
/// an offset and bytes) in order (the last, an update's superblock, last).
pub fn write_updates(
    path: &Path,
    len: u64,
    writes: &[turbonop_pdb_write::msf::Write],
) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
    if f.metadata()?.len() < len {
        f.set_len(len)?;
    }
    for w in writes {
        f.seek(SeekFrom::Start(w.offset))?;
        f.write_all(&w.bytes)?;
    }
    f.flush()
}
