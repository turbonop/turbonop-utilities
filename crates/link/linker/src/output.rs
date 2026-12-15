//! Writing an output file (the image, the PDB) at once.

use std::io;
use std::path::Path;

/// Below this, a file is written with one write.
#[cfg(windows)]
const MAPPED_MIN: usize = 8 << 20;

/// What a temporary's name has after its output's.
const TEMPORARY: &str = ".turbonop-link";

/// The file beside `path` that what is to be there is written to first, its
/// name free.
///
/// On Windows each output's has one name, so that what a link stopped before
/// its end left there (chrome.dll's PDB's is gigabytes) is removed by the
/// next link of it, with no directory searched. One that another link is
/// writing, held open so that it can't be removed, stays, and this link's is
/// named for its process. (Elsewhere an open file can be removed: each is
/// named for its process, and one left behind stays.)
fn temporary(path: &Path) -> std::path::PathBuf {
    let named = |more: &str| {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(format!("{TEMPORARY}{more}.tmp"));
        path.with_file_name(name)
    };
    let free = |temp: &Path| match std::fs::remove_file(temp) {
        Ok(()) => true,
        Err(e) => e.kind() == io::ErrorKind::NotFound,
    };
    if cfg!(windows) {
        let temp = named("");
        if free(&temp) {
            return temp;
        }
    }
    // (A file of this name is one left by an earlier process of this id.)
    let temp = named(&format!("-{}", std::process::id()));
    free(&temp);
    temp
}

/// Writes the file `path`, `bytes`: over the old one, its beginning last, so
/// that what a link stopped meanwhile leaves is no image, library or map, and
/// isn't taken for a whole one. If they can't all be written (a full disk),
/// nothing is left there.
///
/// Where it can't be written over (a program just run, whose image the system
/// still has mapped), it is written beside it and renamed into its place. (Not
/// always: that takes longer than all else done to write a small file. One
/// that is read-only is refused: on some systems a rename would replace it.)
pub fn write_whole(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let refused = match std::fs::File::create(path) {
        Ok(file) => {
            let written = write_beginning_last(&file, bytes);
            drop(file);
            if written.is_err() && path.is_file() {
                let _ = std::fs::remove_file(path);
            }
            return written;
        }
        Err(e) => e,
    };
    if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && !m.permissions().readonly()) {
        return Err(refused);
    }
    let temp = temporary(path);
    let replaced = std::fs::write(&temp, bytes).and_then(|()| std::fs::rename(&temp, path));
    if replaced.is_err() {
        let _ = std::fs::remove_file(&temp);
        return Err(refused);
    }
    Ok(())
}

/// Writes `bytes` to `file`, empty, its first page after the rest. (To what
/// is no file, a device or a pipe, in order.)
fn write_beginning_last(mut file: &std::fs::File, bytes: &[u8]) -> io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    const BEGINNING: usize = 4096;
    if bytes.len() <= BEGINNING || !file.metadata().is_ok_and(|m| m.is_file()) {
        return file.write_all(bytes);
    }
    let (beginning, rest) = bytes.split_at(BEGINNING);
    file.seek(SeekFrom::Start(BEGINNING as u64))?;
    file.write_all(rest)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(beginning)
}

/// A file written before the end of its link, all but its beginning (made
/// only at the end: a map's header, which has the image's time stamp), to
/// its temporary. Put in its place, its beginning written, by
/// [`HeldFile::finish`]; given up (its temporary removed) if dropped
/// unfinished, so that a link that fails leaves the last one as it was.
pub struct HeldFile {
    temp: std::path::PathBuf,
    file: Option<std::fs::File>,
    /// How long its beginning is.
    beginning: usize,
    /// Whether it is in its place (its temporary gone).
    placed: bool,
}

impl HeldFile {
    /// `parts`, one after the other, written to `path`'s temporary after
    /// room for a beginning of `beginning` bytes.
    pub fn write(path: &Path, beginning: usize, parts: &[Vec<u8>]) -> io::Result<HeldFile> {
        use std::io::{Seek, SeekFrom, Write};
        let temp = temporary(path);
        let file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        let held = HeldFile {
            temp,
            file: Some(file),
            beginning,
            placed: false,
        };
        if let Some(mut file) = held.file.as_ref() {
            let len: usize = parts.iter().map(Vec::len).sum();
            file.set_len((beginning + len) as u64)?;
            file.seek(SeekFrom::Start(beginning as u64))?;
            for part in parts {
                file.write_all(part)?;
            }
        }
        Ok(held)
    }

    /// The file put in `path`, `beginning` written first. Whether it could
    /// be: not if `beginning` isn't as long as the room left for it, or
    /// what is at `path` is read-only or no file (or the file system says
    /// no). What it couldn't be is to be written as [`write_whole`] does.
    pub fn finish(mut self, path: &Path, beginning: &[u8]) -> bool {
        use std::io::{Seek, SeekFrom, Write};
        // (Not over what isn't a file, or is read-only: as [`write_whole`]
        // refuses that, where a rename might replace it.)
        let replaceable = match std::fs::symlink_metadata(path) {
            Ok(m) => m.is_file() && !m.permissions().readonly(),
            Err(e) => e.kind() == io::ErrorKind::NotFound,
        };
        let Some(mut file) = self.file.take() else {
            return false;
        };
        if beginning.len() != self.beginning || !replaceable {
            return false;
        }
        let written = file
            .seek(SeekFrom::Start(0))
            .and_then(|_| file.write_all(beginning));
        drop(file);
        self.placed = written.is_ok() && std::fs::rename(&self.temp, path).is_ok();
        self.placed
    }
}

impl Drop for HeldFile {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.placed {
            let _ = std::fs::remove_file(&self.temp);
        }
    }
}

/// Why the image at `path` couldn't be replaced, if it couldn't: on Windows,
/// a program that is running, say. (Elsewhere a file that is in use can be.)
pub fn cannot_replace(path: &Path) -> Option<io::Error> {
    if !cfg!(windows) || !path.is_file() {
        return None;
    }
    std::fs::OpenOptions::new().write(true).open(path).err()
}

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
    // (A large one straight from its bytes, unbuffered, where they're
    // aligned as such a write needs (a large allocation's are): no copy
    // into a mapping, nor its pages' faults. chrome.dll's 473 MB took 1.8 s
    // of CPU copied.)
    #[cfg(windows)]
    if bytes.len() >= MAPPED_MIN
        && bytes.as_ptr().align_offset(UNBUFFERED_ALIGN) == 0
        && write_unbuffered(path, bytes).is_ok()
    {
        return Ok(());
    }
    write_by(path, bytes.len(), &mut |views| {
        turbonop_par::for_each_chunk_mut(views, 1, |vs| {
            for (at, v) in vs.iter_mut() {
                let len = v.len();
                v.copy_from_slice(&bytes[*at..*at + len]);
            }
        });
    })
}

/// [`write`]'s large file: `bytes` (aligned for an unbuffered write) written
/// as they are, on every core, through a temporary put in its place.
#[cfg(windows)]
fn write_unbuffered(path: &Path, bytes: &[u8]) -> io::Result<()> {
    const PART: usize = 8 << 20;
    let writer = PartWriter::create(path, bytes.len().next_multiple_of(UNBUFFERED_ALIGN), PART)?;
    match writer
        .write_from(bytes)
        .and_then(|()| writer.first.set_len(bytes.len() as u64))
    {
        Ok(()) => writer.finish(),
        Err(e) => {
            writer.abandon();
            Err(e)
        }
    }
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
        let temp = temporary(path);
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
    write_whole(path, &bytes)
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

/// A file written by parts, unbuffered, on every core: each worker with a
/// handle of its own and a buffer aligned for unbuffered writes, filling a
/// part into it and writing it at its offset. Written beside its place and
/// renamed into it ([`PartWriter::finish`]).
///
/// Through a mapping (as [`write_by`] writes), each of the file's pages
/// is a fault, then a modified page written back: 6 GB took 39 s of CPU,
/// 37 of them the kernel's; written so, 3.5 s, in the same time (a
/// ThreadRipper's ReFS Dev Drive, 2026-12-10).
pub struct PartWriter {
    temp: std::path::PathBuf,
    path: std::path::PathBuf,
    first: std::fs::File,
    len: usize,
    part: usize,
}

/// The most parts written at once: a disk is as busy with these (16 of
/// 8 MB: chrome.dll's 6.7 GB PDB in 1.95 s on 16, as on 128), and more
/// only contend in the drivers below (BitLocker's, 7.7 s of the system's
/// processors spinning for a lock with 128).
const MOST_WRITERS: usize = 16;

/// The alignment of an unbuffered write's offset, length and buffer: a
/// page's, a multiple of every disk's sector.
const UNBUFFERED_ALIGN: usize = 4096;

impl PartWriter {
    /// A new file of `len` bytes for `path`, to be written in parts of
    /// `part` bytes (a multiple of 4096, as `len` must be).
    pub fn create(path: &Path, len: usize, part: usize) -> io::Result<PartWriter> {
        if !len.is_multiple_of(UNBUFFERED_ALIGN) || !part.is_multiple_of(UNBUFFERED_ALIGN) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let temp = temporary(path);
        let first = Self::open(&temp, true)?;
        let writer = PartWriter {
            temp,
            path: path.to_path_buf(),
            first,
            len,
            part,
        };
        match writer.first.set_len(len as u64) {
            Ok(()) => Ok(writer),
            Err(e) => {
                writer.abandon();
                Err(e)
            }
        }
    }

    #[cfg(windows)]
    fn open(path: &Path, create: bool) -> io::Result<std::fs::File> {
        use std::os::windows::fs::OpenOptionsExt;
        /// `FILE_FLAG_NO_BUFFERING`.
        const NO_BUFFERING: u32 = 0x2000_0000;
        /// `FILE_SHARE_READ` and `FILE_SHARE_WRITE`: not to be removed by
        /// another link while it's open (see [`temporary`]).
        const SHARE: u32 = 1 | 2;
        let mut o = std::fs::File::options();
        o.write(true).custom_flags(NO_BUFFERING).share_mode(SHARE);
        if create {
            o.create_new(true);
        }
        o.open(path)
    }

    #[cfg(not(windows))]
    fn open(_: &Path, _: bool) -> io::Result<std::fs::File> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// Writes the parts `which` (all of them, if `None`), on every core:
    /// `fill(i, dst)` writes part `i`'s bytes into `dst`, its length.
    pub fn write(
        &self,
        which: Option<&[usize]>,
        fill: &(dyn Fn(usize, &mut [u8]) + Sync),
    ) -> io::Result<()> {
        let count = which.map_or(self.len.div_ceil(self.part), <[usize]>::len);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let workers = turbonop_par::threads().min(MOST_WRITERS).min(count);
        let failed: std::sync::Mutex<Option<io::Error>> = std::sync::Mutex::new(None);
        turbonop_par::on_threads(workers, &|| {
            if let Err(e) = self.work(which, &next, count, fill) {
                *failed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(e);
            }
        });
        match failed
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// One worker's share of [`PartWriter::write`]: parts taken one by
    /// one until none are left.
    #[cfg(windows)]
    fn work(
        &self,
        which: Option<&[usize]>,
        next: &std::sync::atomic::AtomicUsize,
        count: usize,
        fill: &(dyn Fn(usize, &mut [u8]) + Sync),
    ) -> io::Result<()> {
        use std::os::windows::fs::FileExt;
        let handle = Self::open(&self.temp, false)?;
        let mut raw = vec![0u8; self.part + UNBUFFERED_ALIGN];
        let skip = raw.as_ptr().align_offset(UNBUFFERED_ALIGN);
        let buffer = &mut raw[skip..skip + self.part];
        loop {
            let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if k >= count {
                return Ok(());
            }
            let i = which.map_or(k, |w| w[k]);
            let at = i * self.part;
            let len = self.part.min(self.len - at);
            let dst = &mut buffer[..len];
            fill(i, dst);
            let mut done = 0;
            while done < len {
                let n = handle.seek_write(&dst[done..], (at + done) as u64)?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                done += n;
            }
        }
    }

    /// Writes `bytes` (the file's, but for the padding to its length; at
    /// an address aligned as an unbuffered write needs) on every core,
    /// straight from them: the last part, past their end, through a buffer.
    #[cfg(windows)]
    fn write_from(&self, bytes: &[u8]) -> io::Result<()> {
        use std::os::windows::fs::FileExt;
        let count = self.len.div_ceil(self.part);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let workers = turbonop_par::threads().min(MOST_WRITERS).min(count);
        let failed: std::sync::Mutex<Option<io::Error>> = std::sync::Mutex::new(None);
        let work = || -> io::Result<()> {
            let handle = Self::open(&self.temp, false)?;
            let mut raw: Vec<u8> = Vec::new();
            loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= count {
                    return Ok(());
                }
                let at = i * self.part;
                let len = self.part.min(self.len - at);
                let src: &[u8] = if at + len <= bytes.len() {
                    &bytes[at..at + len]
                } else {
                    raw.resize(len + UNBUFFERED_ALIGN, 0);
                    let skip = raw.as_ptr().align_offset(UNBUFFERED_ALIGN);
                    let dst = &mut raw[skip..skip + len];
                    let n = bytes.len() - at;
                    dst[..n].copy_from_slice(&bytes[at..]);
                    dst[n..].fill(0);
                    dst
                };
                let mut done = 0;
                while done < len {
                    let n = handle.seek_write(&src[done..], (at + done) as u64)?;
                    if n == 0 {
                        return Err(io::Error::from(io::ErrorKind::WriteZero));
                    }
                    done += n;
                }
            }
        };
        turbonop_par::on_threads(workers, &|| {
            if let Err(e) = work() {
                *failed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(e);
            }
        });
        failed
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map_or(Ok(()), Err)
    }

    #[cfg(not(windows))]
    fn work(
        &self,
        _: Option<&[usize]>,
        _: &std::sync::atomic::AtomicUsize,
        _: usize,
        _: &(dyn Fn(usize, &mut [u8]) + Sync),
    ) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// The file put in its place.
    pub fn finish(self) -> io::Result<()> {
        let PartWriter {
            temp, path, first, ..
        } = self;
        drop(first);
        std::fs::rename(&temp, &path).inspect_err(|_| {
            let _ = std::fs::remove_file(&temp);
        })
    }

    /// The file given up (its temporary removed).
    pub fn abandon(self) {
        let PartWriter { temp, first, .. } = self;
        drop(first);
        let _ = std::fs::remove_file(&temp);
    }
}

/// An image written before the end of its link, its bytes then freed: in
/// its temporary (not yet in its place), but for the pages kept to be
/// changed (its PDB's GUID and age, known once the PDB is written; its
/// checksum, kept as its words' sum and updated as they change). Put in
/// its place by [`Held::finish`]; given up (its temporary removed) if
/// dropped unfinished, so that a link that fails leaves the last image
/// as it was.
pub struct Held {
    writer: Option<PartWriter>,
    len: usize,
    /// The pages kept: each its offset, and a buffer holding a page
    /// aligned for an unbuffered write (at `.2`).
    pages: Vec<(usize, Vec<u8>, usize)>,
    /// The CheckSum field's offset and the sum of the image's words.
    checksum: Option<(usize, u64)>,
}

/// The size of a page of a [`Held`] image.
const HELD_PAGE: usize = UNBUFFERED_ALIGN;

impl Held {
    /// Writes `bytes` (a large file's, aligned as an unbuffered write
    /// needs) as [`write`] does, on every core, to `path`'s temporary,
    /// keeping the pages holding `keep`'s bytes (and the bytes beside
    /// them, for their words) and, if `checksum`, the CheckSum field's.
    #[cfg(windows)]
    pub fn write(
        path: &Path,
        bytes: &[u8],
        keep: Option<std::ops::Range<usize>>,
        checksum: bool,
    ) -> io::Result<Held> {
        if bytes.len() < MAPPED_MIN || bytes.as_ptr().align_offset(UNBUFFERED_ALIGN) != 0 {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        let mut wanted: Vec<usize> = Vec::new();
        let field = checksum.then(|| crate::checksum::checksum_offset(bytes));
        for r in keep.into_iter().chain(field.map(|f| f..f + 4)) {
            let (start, end) = (r.start.saturating_sub(1), (r.end + 1).min(bytes.len()));
            wanted.extend((start / HELD_PAGE)..end.div_ceil(HELD_PAGE));
        }
        wanted.sort_unstable();
        wanted.dedup();
        let pages = wanted
            .into_iter()
            .map(|p| {
                let at = p * HELD_PAGE;
                let mut raw = vec![0u8; 2 * HELD_PAGE];
                let skip = raw.as_ptr().align_offset(UNBUFFERED_ALIGN);
                let n = HELD_PAGE.min(bytes.len() - at);
                raw[skip..skip + n].copy_from_slice(&bytes[at..at + n]);
                (at, raw, skip)
            })
            .collect();
        const PART: usize = 8 << 20;
        let writer =
            PartWriter::create(path, bytes.len().next_multiple_of(UNBUFFERED_ALIGN), PART)?;
        let (written, sum) = turbonop_par::join(
            || writer.write_from(bytes),
            || field.map(|_| crate::checksum::checksum_sum(bytes)),
        );
        if let Err(e) = written {
            writer.abandon();
            return Err(e);
        }
        Ok(Held {
            writer: Some(writer),
            len: bytes.len(),
            pages,
            checksum: field.zip(sum),
        })
    }

    #[cfg(not(windows))]
    pub fn write(
        _: &Path,
        _: &[u8],
        _: Option<std::ops::Range<usize>>,
        _: bool,
    ) -> io::Result<Held> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// The kept page holding byte `at`, and `at`'s offset in it.
    fn page(&mut self, at: usize) -> (&mut [u8], usize) {
        let i = self
            .pages
            .iter()
            .position(|p| p.0 <= at && at < p.0 + HELD_PAGE)
            .expect("a kept page");
        let (start, raw, skip) = &mut self.pages[i];
        (&mut raw[*skip..*skip + HELD_PAGE], at - *start)
    }

    /// The image's bytes at `range` (kept).
    pub fn read(&mut self, range: std::ops::Range<usize>) -> Vec<u8> {
        range
            .map(|at| {
                let (page, i) = self.page(at);
                page[i]
            })
            .collect()
    }

    /// The image's bytes at `at` changed to `new` (kept, with the bytes
    /// beside them), its checksum's sum with them.
    pub fn patch(&mut self, at: usize, new: &[u8]) {
        let words = (at & !1)..((at + new.len() + 1) & !1).min(self.len);
        let old = crate::checksum::checksum_words(&self.read(words.clone()));
        for (k, &b) in new.iter().enumerate() {
            let (page, i) = self.page(at + k);
            page[i] = b;
        }
        let now = crate::checksum::checksum_words(&self.read(words));
        if let Some((_, sum)) = &mut self.checksum {
            *sum = *sum - old + now;
        }
    }

    /// The image put in its place: its checksum set, its kept pages
    /// written, its length set.
    #[cfg(windows)]
    pub fn finish(mut self) -> io::Result<()> {
        use std::os::windows::fs::FileExt;
        if let Some((field, sum)) = self.checksum.take() {
            let value = crate::checksum::checksum_folded(sum, self.len).to_le_bytes();
            for (k, &b) in value.iter().enumerate() {
                let (page, i) = self.page(field + k);
                page[i] = b;
            }
        }
        let writer = self.writer.take().expect("not finished");
        let result = (|| {
            for (at, raw, skip) in &self.pages {
                let page = &raw[*skip..*skip + HELD_PAGE];
                let mut done = 0;
                while done < HELD_PAGE {
                    let n = writer.first.seek_write(&page[done..], (at + done) as u64)?;
                    if n == 0 {
                        return Err(io::Error::from(io::ErrorKind::WriteZero));
                    }
                    done += n;
                }
            }
            writer.first.set_len(self.len as u64)
        })();
        match result {
            Ok(()) => writer.finish(),
            Err(e) => {
                writer.abandon();
                Err(e)
            }
        }
    }

    #[cfg(not(windows))]
    pub fn finish(self) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(w) = self.writer.take() {
            w.abandon();
        }
    }
}

/// A file written by parts at any offsets, from any thread, as its
/// contents are made (a PDB's: [`turbonop_pdb_write::Ahead`]), growing as
/// they come: on Windows unbuffered, each part filled into a buffer
/// aligned for that (kept for the next); elsewhere through the system's
/// cache. At most [`MOST_WRITERS`] parts at once. Written beside its
/// place and renamed into it ([`GrowingWriter::finish`]); given up (its
/// temporary removed) if dropped unfinished.
pub struct GrowingWriter {
    temp: std::path::PathBuf,
    path: std::path::PathBuf,
    /// The handle that sets its length (closed to rename it).
    first: std::sync::Mutex<Option<std::fs::File>>,
    /// Handles and buffers kept for the next part.
    spare: std::sync::Mutex<(Vec<std::fs::File>, Vec<Vec<u8>>)>,
    /// Parts being written, at most [`MOST_WRITERS`].
    busy: (std::sync::Mutex<usize>, std::sync::Condvar),
    /// The file's length, as set.
    len: std::sync::Mutex<u64>,
    finished: std::sync::atomic::AtomicBool,
}

/// How far a [`GrowingWriter`]'s file grows at once past what is written.
const GROW_BY: u64 = 256 << 20;

impl GrowingWriter {
    /// A new, empty file for `path`.
    pub fn create(path: &Path) -> io::Result<GrowingWriter> {
        let temp = temporary(path);
        let first = Self::open(&temp, true)?;
        Ok(GrowingWriter {
            temp,
            path: path.to_path_buf(),
            first: std::sync::Mutex::new(Some(first)),
            spare: std::sync::Mutex::new((Vec::new(), Vec::new())),
            busy: (std::sync::Mutex::new(0), std::sync::Condvar::new()),
            len: std::sync::Mutex::new(0),
            finished: std::sync::atomic::AtomicBool::new(false),
        })
    }

    #[cfg(windows)]
    fn open(path: &Path, create: bool) -> io::Result<std::fs::File> {
        PartWriter::open(path, create)
    }

    #[cfg(not(windows))]
    fn open(path: &Path, create: bool) -> io::Result<std::fs::File> {
        let mut o = std::fs::File::options();
        o.write(true);
        if create {
            o.create_new(true);
        }
        o.open(path)
    }

    fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Writes `len` bytes at `at` (multiples of 4096), `fill` putting them
    /// in the buffer given.
    fn write_part(&self, at: u64, len: usize, fill: &mut dyn FnMut(&mut [u8])) -> io::Result<()> {
        if !len.is_multiple_of(UNBUFFERED_ALIGN) || !at.is_multiple_of(UNBUFFERED_ALIGN as u64) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        {
            let (count, freed) = &self.busy;
            let mut n = Self::lock(count);
            while *n >= MOST_WRITERS {
                n = freed
                    .wait(n)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            *n += 1;
        }
        let (handle, raw) = {
            let mut spare = Self::lock(&self.spare);
            (spare.0.pop(), spare.1.pop())
        };
        let result = (|| -> io::Result<(std::fs::File, Vec<u8>)> {
            let handle = match handle {
                Some(h) => h,
                None => Self::open(&self.temp, false)?,
            };
            let mut raw = raw.unwrap_or_default();
            if raw.len() < len + UNBUFFERED_ALIGN {
                raw.resize(len + UNBUFFERED_ALIGN, 0);
            }
            let skip = raw.as_ptr().align_offset(UNBUFFERED_ALIGN);
            let dst = &mut raw[skip..skip + len];
            fill(dst);
            {
                let mut set = Self::lock(&self.len);
                let end = at + len as u64;
                if *set < end {
                    let mut to = end + GROW_BY;
                    if let Some(f) = &*Self::lock(&self.first)
                        && f.set_len(to).is_err()
                    {
                        // (No room for so much: for this part, then.)
                        to = end;
                        f.set_len(to)?;
                    }
                    *set = to;
                }
            }
            write_all_at(&handle, dst, at)?;
            Ok((handle, raw))
        })();
        let back = result.map(|(h, raw)| {
            let mut spare = Self::lock(&self.spare);
            spare.0.push(h);
            spare.1.push(raw);
        });
        {
            let (count, freed) = &self.busy;
            *Self::lock(count) -= 1;
            freed.notify_one();
        }
        back
    }

    /// The file, `len` bytes long, put in its place (every part written:
    /// none is written after).
    pub fn finish(&self, len: u64) -> io::Result<()> {
        self.finished
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let spare = std::mem::take(&mut *Self::lock(&self.spare));
        drop(spare);
        let first = Self::lock(&self.first).take();
        let r = match first {
            Some(f) => f.set_len(len),
            None => Ok(()),
        }
        .and_then(|()| std::fs::rename(&self.temp, &self.path));
        if r.is_err() {
            let _ = std::fs::remove_file(&self.temp);
        }
        r
    }
}

impl Drop for GrowingWriter {
    fn drop(&mut self) {
        if !self.finished.load(std::sync::atomic::Ordering::Relaxed) {
            let spare = std::mem::take(&mut *Self::lock(&self.spare));
            drop(spare);
            drop(Self::lock(&self.first).take());
            let _ = std::fs::remove_file(&self.temp);
        }
    }
}

impl turbonop_pdb_write::Sink for GrowingWriter {
    fn write(&self, at: u64, len: usize, fill: &mut dyn FnMut(&mut [u8])) -> io::Result<()> {
        self.write_part(at, len, fill)
    }
}

/// Writes all of `bytes` at `at` in `file`.
fn write_all_at(file: &std::fs::File, bytes: &[u8], at: u64) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0;
        while done < bytes.len() {
            let n = file.seek_write(&bytes[done..], at + done as u64)?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            done += n;
        }
        Ok(())
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(bytes, at)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (file, bytes, at);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

/// Whether a PDB may be written to `path`: not over a file that is
/// something else, as link.exe refuses. (One whose start isn't written yet,
/// as a link that was stopped leaves it, is written over.)
pub(crate) fn may_write_over(path: &Path) -> bool {
    use std::io::Read;
    const MAGIC: &[u8] = b"Microsoft C/C++ ";
    let Ok(mut file) = std::fs::File::open(path) else {
        return true;
    };
    let mut start = [0u8; MAGIC.len()];
    match file.read_exact(&mut start) {
        Ok(()) => start == MAGIC || start == [0; MAGIC.len()],
        // (An empty file: nothing to lose.)
        Err(_) => file.metadata().is_ok_and(|m| m.len() == 0),
    }
}

/// link.exe's LNK1201, about the PDB (or stripped PDB) at `path`.
pub(crate) fn cannot_write_pdb(path: &Path) -> crate::diagnostic::Diagnostic {
    crate::diagnostic::Diagnostic::error(
        crate::diagnostic::Code::CANNOT_WRITE_PDB,
        format!(
            "can't write the PDB '{}': is the disk full, the path wrong, or the file protected?",
            crate::paths::full_path(path)
        ),
    )
}

#[cfg(test)]
mod whole_tests {
    use super::*;

    fn directory(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("turbonop-link-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// A small output replaces what was there, shorter or longer, whole;
    /// nothing is left beside it.
    #[test]
    fn a_small_output_is_written_whole() {
        let dir = directory("whole");
        let p = dir.join("a.lib");
        for len in [0, 1, 4096, 4097, 20_000, 5000, 3] {
            let bytes: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            write_whole(&p, &bytes).unwrap();
            assert_eq!(std::fs::read(&p).unwrap(), bytes);
            // (An image's way, too.)
            write(&p, &bytes).unwrap();
            assert_eq!(std::fs::read(&p).unwrap(), bytes);
        }
        assert_eq!(names(&dir), ["a.lib"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file that is read-only is refused, and stays.
    #[test]
    fn a_read_only_output_stays() {
        let dir = directory("read-only");
        let p = dir.join("a.lib");
        std::fs::write(&p, b"old").unwrap();
        let was = std::fs::metadata(&p).unwrap().permissions();
        let mut read_only = was.clone();
        read_only.set_readonly(true);
        std::fs::set_permissions(&p, read_only).unwrap();
        assert!(write_whole(&p, b"new").is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"old");
        assert_eq!(names(&dir), ["a.lib"]);
        std::fs::set_permissions(&p, was).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A held file is its beginning and its parts once finished, over what
    /// was there; nothing is left beside it.
    #[test]
    fn a_held_file_is_put_in_its_place() {
        let dir = directory("held-file");
        let p = dir.join("a.map");
        std::fs::write(&p, b"the last link's map, longer than the new one").unwrap();
        let parts = vec![b"one\r\n".to_vec(), Vec::new(), b"two\r\n".to_vec()];
        let held = HeldFile::write(&p, 4, &parts).unwrap();
        assert!(held.finish(&p, b"head"));
        assert_eq!(std::fs::read(&p).unwrap(), b"headone\r\ntwo\r\n");
        assert_eq!(names(&dir), ["a.map"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A held file given up, or whose beginning isn't as long as its room,
    /// leaves what was there as it was, and nothing beside it.
    #[test]
    fn a_held_file_given_up_leaves_the_last() {
        let dir = directory("held-file-given-up");
        let p = dir.join("a.map");
        std::fs::write(&p, b"old").unwrap();
        drop(HeldFile::write(&p, 4, &[b"new".to_vec()]).unwrap());
        assert_eq!(std::fs::read(&p).unwrap(), b"old");
        assert_eq!(names(&dir), ["a.map"]);
        let held = HeldFile::write(&p, 4, &[b"new".to_vec()]).unwrap();
        assert!(!held.finish(&p, b"longer"));
        assert_eq!(std::fs::read(&p).unwrap(), b"old");
        assert_eq!(names(&dir), ["a.map"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A held file isn't put over a read-only file (which stays).
    #[test]
    fn a_held_file_leaves_a_read_only_file() {
        let dir = directory("held-file-read-only");
        let p = dir.join("a.map");
        std::fs::write(&p, b"old").unwrap();
        let was = std::fs::metadata(&p).unwrap().permissions();
        let mut read_only = was.clone();
        read_only.set_readonly(true);
        std::fs::set_permissions(&p, read_only).unwrap();
        let held = HeldFile::write(&p, 4, &[b"new".to_vec()]).unwrap();
        assert!(!held.finish(&p, b"head"));
        assert_eq!(std::fs::read(&p).unwrap(), b"old");
        assert_eq!(names(&dir), ["a.map"]);
        std::fs::set_permissions(&p, was).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The null device takes an output, and nothing is made of its name.
    #[test]
    fn an_output_to_a_device_goes_there() {
        let device = if cfg!(windows) { "NUL" } else { "/dev/null" };
        write_whole(Path::new(device), b"bytes").unwrap();
        if cfg!(unix) {
            assert!(!std::fs::symlink_metadata(device).unwrap().is_file());
        }
    }

    /// What a stopped link left beside an output is replaced by the next
    /// link of it; but what another link is writing isn't.
    #[test]
    #[cfg(windows)]
    fn what_a_stopped_link_left_is_replaced() {
        let dir = directory("left");
        let p = dir.join("a.pdb");
        let first = PartWriter::create(&p, UNBUFFERED_ALIGN, UNBUFFERED_ALIGN).unwrap();
        let temp = first.temp.clone();
        let name = |p: &Path| p.file_name().unwrap().to_str().unwrap().to_owned();
        // Being written: another name.
        let second = PartWriter::create(&p, UNBUFFERED_ALIGN, UNBUFFERED_ALIGN).unwrap();
        assert_ne!(second.temp, temp);
        let mut both = vec![name(&temp), name(&second.temp)];
        both.sort();
        assert_eq!(names(&dir), both);
        second.abandon();
        // Stopped: its file stays, and is the next link's.
        drop(first);
        assert_eq!(names(&dir), [name(&temp)]);
        let next = PartWriter::create(&p, UNBUFFERED_ALIGN, UNBUFFERED_ALIGN).unwrap();
        assert_eq!(next.temp, temp);
        next.finish().unwrap();
        assert_eq!(names(&dir), ["a.pdb"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// (Unbuffered writes: Windows'.)
#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// A large file written straight from its (aligned) bytes, its length
    /// no multiple of a page: the file is its bytes, over one there was.
    #[test]
    fn a_large_file_written_unbuffered_is_its_bytes() {
        let dir = std::env::temp_dir().join(format!("turbonop-link-output-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.dll");
        std::fs::write(&p, b"the last link's").unwrap();
        let len = MAPPED_MIN + (8 << 20) + 513;
        let mut backing = vec![0u8; len + UNBUFFERED_ALIGN];
        let skip = backing.as_ptr().align_offset(UNBUFFERED_ALIGN);
        let bytes = &mut backing[skip..skip + len];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::try_from(i % 251).unwrap();
        }
        write_unbuffered(&p, bytes).unwrap();
        assert!(std::fs::read(&p).unwrap() == bytes);
        // ([`write`] takes the same way, for such bytes.)
        bytes[len - 1] = 7;
        write(&p, bytes).unwrap();
        assert!(std::fs::read(&p).unwrap() == bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An image held: written at once, then changed where it was kept
    /// (across a page's end, at an odd offset), is the image changed and
    /// written whole, its checksum the same; one dropped unfinished leaves
    /// the last as it was.
    #[test]
    fn a_held_image_changed_is_the_image_changed() {
        let dir = std::env::temp_dir().join(format!("turbonop-link-held-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.dll");
        std::fs::write(&p, b"the last link's").unwrap();
        let len = MAPPED_MIN + (1 << 20) + 513;
        let mut backing = vec![0u8; len + UNBUFFERED_ALIGN];
        let skip = backing.as_ptr().align_offset(UNBUFFERED_ALIGN);
        let bytes = &mut backing[skip..skip + len];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::try_from(i * 7 % 253).unwrap();
        }
        // (Its PE header at 0x80: its CheckSum at 0x80 + 88, zero.)
        bytes[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80 + 88..0x80 + 92].fill(0);
        let at = 3 * HELD_PAGE - 7;
        let held = Held::write(&p, bytes, Some(at..at + 20), true).unwrap();
        drop(held);
        assert_eq!(std::fs::read(&p).unwrap(), b"the last link's");
        let mut held = Held::write(&p, bytes, Some(at..at + 20), true).unwrap();
        let new: Vec<u8> = (0..20u8).map(|b| b ^ 0xA5).collect();
        held.patch(at, &new[..16]);
        held.patch(at + 16, &new[16..]);
        held.finish().unwrap();
        bytes[at..at + 20].copy_from_slice(&new);
        let sum = crate::checksum::checksum(bytes);
        bytes[0x80 + 88..0x80 + 92].copy_from_slice(&sum.to_le_bytes());
        assert!(std::fs::read(&p).unwrap() == bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
