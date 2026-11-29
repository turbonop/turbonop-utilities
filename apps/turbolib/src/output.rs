//! Writing the library file: straight from the members' bytes (mapped
//! inputs, or the members folding made, whose larger section data is still
//! the inputs') into the file, in order, with no copy of the whole library
//! in memory.
//!
//! On Windows, a library of 4 MiB or more is written through writable views
//! of the new file, which several threads fill at once, each member from a
//! mapped input read from its file into the view (see `write_mapped`). A
//! file written with `WriteFile` at offsets from many threads (its length
//! set first, or written out of order) is zero-filled by NTFS up to each
//! write (its valid data length): that made writing 1 GiB take 1.2 to
//! 1.4 s against 0.3 s in order. A smaller library, or one that can't be
//! mapped, is written in order by one thread, the bytes first copied into
//! chunks on every thread; elsewhere each large piece is written straight
//! from its bytes (or copied from its file by the kernel).
//!
//! The library is written to a file beside the output and renamed over it
//! once it is complete, so the output is never half-written, and an input
//! that is also the output (`lib x.lib a.obj` updates `x.lib`) can stay
//! mapped while the new one is written.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use turbonop_archive::write::Layout;

/// A member to write: its bytes, and the pieces those leave out (each one's
/// offset in the member, and its bytes, in order; see
/// `turbonop_coff::Skeleton`).
#[derive(Clone, Copy, Debug)]
pub struct Bytes<'a> {
    pub data: &'a [u8],
    pub holes: &'a [(usize, &'a [u8])],
}

impl Bytes<'_> {
    /// The member's length.
    fn len(&self) -> usize {
        self.data.len() + self.holes.iter().map(|h| h.1.len()).sum::<usize>()
    }
}

/// The output is copied, on every thread, into chunks of this size, which
/// one thread then writes in order (Windows).
#[cfg_attr(unix, allow(dead_code))]
const CHUNK: usize = 4 << 20;

/// The mapped inputs whose bytes the pieces may be: each one's bytes and
/// the file they are mapped from, so that the kernel can copy a piece from
/// the file to the output (`copy_file_range` on Linux) without the mapping
/// being faulted in, or its pages counted in the process's memory.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sources<'a> {
    /// By address.
    maps: &'a [(&'a [u8], &'a File)],
}

impl<'a> Sources<'a> {
    /// None: every piece is written from its bytes.
    pub const NONE: Sources<'static> = Sources { maps: &[] };

    /// `maps`, sorted by address (see [`Sources::sort`]).
    pub fn new(maps: &'a [(&'a [u8], &'a File)]) -> Self {
        debug_assert!(maps.is_sorted_by_key(|m| m.0.as_ptr() as usize));
        Sources { maps }
    }

    /// Sorts `maps` as [`Sources::new`] wants them, and drops duplicates.
    pub fn sort(maps: &mut Vec<(&[u8], &File)>) {
        maps.sort_by_key(|m| m.0.as_ptr() as usize);
        maps.dedup_by_key(|m| m.0.as_ptr() as usize);
    }

    /// The file holding `piece`, and its offset there.
    #[cfg_attr(not(unix), allow(dead_code))]
    fn find(&self, piece: &[u8]) -> Option<(&'a File, u64)> {
        let at = piece.as_ptr() as usize;
        let i = self
            .maps
            .partition_point(|m| m.0.as_ptr() as usize <= at)
            .checked_sub(1)?;
        let (bytes, file) = self.maps[i];
        let start = bytes.as_ptr() as usize;
        let offset = at - start;
        (offset + piece.len() <= bytes.len()).then_some((file, offset as u64))
    }
}

/// Copies `len` bytes of `from` at `offset` to `to` (at its position),
/// within the kernel where it can (`std::io::copy` between files is
/// `copy_file_range`, or `sendfile`, on Linux).
#[cfg(unix)]
fn copy_range(from: &File, offset: u64, len: u64, to: &File) -> io::Result<()> {
    use std::io::{Read, Seek};
    let mut f = from;
    f.seek(io::SeekFrom::Start(offset))?;
    let copied = io::copy(&mut Read::take(f, len), &mut &*to)?;
    if copied != len {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    Ok(())
}

/// Writes `pieces` in order, each large one straight from its input file
/// (copied by the kernel, from file to file, when `sources` has it) or its
/// bytes (the kernel's copy is the only one), and runs of small ones
/// (headers, padding) gathered first. On Linux this is faster than copying
/// chunks on every thread and writing those: writing `libclangSema.a`
/// folded (1.45 GB, its inputs in the page cache) took 0.32 to 0.35 s this
/// way against 0.38 to 0.63 s.
#[cfg(unix)]
fn write_direct(file: &File, pieces: &[&[u8]], sources: Sources<'_>) -> io::Result<()> {
    const SMALL: usize = 64 << 10;
    let mut buf: Vec<u8> = Vec::with_capacity(SMALL);
    for &p in pieces {
        if p.len() >= SMALL {
            if !buf.is_empty() {
                io::Write::write_all(&mut &*file, &buf)?;
                buf.clear();
            }
            match sources.find(p) {
                Some((from, offset)) => copy_range(from, offset, p.len() as u64, file)?,
                None => io::Write::write_all(&mut &*file, p)?,
            }
        } else {
            if buf.len() + p.len() > SMALL {
                io::Write::write_all(&mut &*file, &buf)?;
                buf.clear();
            }
            buf.extend_from_slice(p);
        }
    }
    io::Write::write_all(&mut &*file, &buf)
}

/// `pieces`, in order, cut into chunks of `CHUNK` bytes (the last may be
/// shorter): each chunk the pieces' parts it holds.
#[cfg(not(unix))]
fn chunks<'a>(pieces: &[&'a [u8]]) -> Vec<Vec<&'a [u8]>> {
    let mut out: Vec<Vec<&[u8]>> = vec![Vec::new()];
    let mut room = CHUNK;
    for &p in pieces {
        let mut p = p;
        while !p.is_empty() {
            if room == 0 {
                out.push(Vec::new());
                room = CHUNK;
            }
            let n = room.min(p.len());
            out.last_mut().expect("a chunk").push(&p[..n]);
            p = &p[n..];
            room -= n;
        }
    }
    out
}

/// How many chunks are in memory at once, at most (copied or being
/// copied, and waiting to be written): bounded whatever the number of
/// threads, so that many turbolib processes on a machine of many cores
/// don't each hold a buffer per thread.
#[cfg_attr(unix, allow(dead_code))]
const IN_FLIGHT: usize = 12;

/// Writes `chunks` in order on this thread, while up to `IN_FLIGHT - 1`
/// other threads copy the chunks ahead into buffers (reused: at most
/// `IN_FLIGHT` of them are ever made).
#[cfg(not(unix))]
fn write_chunked(file: &File, chunks: &[Vec<&[u8]>]) -> io::Result<()> {
    use std::sync::{Condvar, Mutex};
    struct State {
        /// The chunks copied and not yet written, by number.
        ready: std::collections::BTreeMap<usize, Vec<u8>>,
        /// Buffers written, to reuse.
        free: Vec<Vec<u8>>,
        /// The next chunk to give a copier, and the next to write.
        next: usize,
        written: usize,
        failed: bool,
    }
    let copiers = turbonop_par::threads()
        .min(IN_FLIGHT - 1)
        .min(chunks.len().saturating_sub(1));
    let fill = |buf: &mut Vec<u8>, parts: &[&[u8]]| {
        buf.clear();
        for p in parts {
            buf.extend_from_slice(p);
        }
    };
    if copiers < 2 {
        let mut buf = Vec::with_capacity(CHUNK);
        for parts in chunks {
            fill(&mut buf, parts);
            io::Write::write_all(&mut &*file, &buf)?;
        }
        return Ok(());
    }
    let state = Mutex::new(State {
        ready: std::collections::BTreeMap::new(),
        free: Vec::new(),
        next: 0,
        written: 0,
        failed: false,
    });
    let changed = Condvar::new();
    let lock = || {
        state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    std::thread::scope(|scope| {
        for _ in 0..copiers {
            scope.spawn(|| {
                loop {
                    // A chunk no further ahead of the writer than the
                    // buffers allow.
                    let (i, mut buf) = {
                        let mut s = lock();
                        while !s.failed && s.next < chunks.len() && s.next - s.written >= IN_FLIGHT
                        {
                            s = changed
                                .wait(s)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                        if s.failed || s.next >= chunks.len() {
                            return;
                        }
                        let i = s.next;
                        s.next += 1;
                        (i, s.free.pop().unwrap_or_else(|| Vec::with_capacity(CHUNK)))
                    };
                    fill(&mut buf, &chunks[i]);
                    lock().ready.insert(i, buf);
                    changed.notify_all();
                }
            });
        }
        let mut result = Ok(());
        for i in 0..chunks.len() {
            let buf = {
                let mut s = lock();
                loop {
                    if let Some(b) = s.ready.remove(&i) {
                        break b;
                    }
                    s = changed
                        .wait(s)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            };
            result = io::Write::write_all(&mut &*file, &buf);
            let mut s = lock();
            s.written = i + 1;
            s.free.push(buf);
            s.failed |= result.is_err();
            drop(s);
            changed.notify_all();
            if result.is_err() {
                break;
            }
        }
        result
    })
}

/// The smallest output written through mappings (Windows); a smaller one
/// is written by one thread.
#[cfg(windows)]
const MAPPED_MIN: u64 = 4 << 20;

/// The size of each view of the output that a thread fills (Windows).
#[cfg(windows)]
const VIEW: usize = 8 << 20;

/// The most threads that fill the output's views (Windows). Measured on a
/// 16-core Threadripper 1950X writing clangSema.lib (984 MiB) this way:
/// 0.44 s on 32 threads with 4.9 s of CPU (most of it waiting on the
/// kernel's page list lock), 0.49 s on 8 with 2.5 s, 0.60 s on 4 with
/// 1.7 s.
#[cfg(windows)]
const WRITERS: usize = 8;

/// The smallest piece read from its input file into the output's view
/// rather than copied from the input's mapping (Windows).
#[cfg(windows)]
const READ_MIN: usize = 64 << 10;

/// Writes `pieces`, in order, into `out` (as long as they are), through
/// views of it that every thread fills at once, each view let go as soon
/// as it is full. A piece from `sources` is read from its input file
/// straight into the view (the kernel's copy from the file cache: the
/// input's mapping is never faulted in); the rest are copied.
#[cfg(windows)]
#[allow(clippy::cast_possible_truncation)] // offsets within a view, which is in memory
fn write_mapped(
    out: &mut turbonop_mmap::Output,
    pieces: &[&[u8]],
    sources: Sources<'_>,
) -> io::Result<()> {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let mut starts = Vec::with_capacity(pieces.len() + 1);
    let mut at = 0u64;
    for p in pieces {
        starts.push(at);
        at += p.len() as u64;
    }
    starts.push(at);
    if at != out.len() {
        return Err(io::Error::other("the pieces aren't the output's length"));
    }
    let fill = |view: &mut turbonop_mmap::ViewMut<'_>| -> io::Result<()> {
        let lo = view.offset();
        let hi = lo + view.len() as u64;
        let mut i = starts.partition_point(|&s| s <= lo).saturating_sub(1);
        while i < pieces.len() && starts[i] < hi {
            let (from, to) = (starts[i].max(lo), starts[i + 1].min(hi));
            if from < to {
                let piece = pieces[i];
                let part = &piece[(from - starts[i]) as usize..(to - starts[i]) as usize];
                let dst = &mut view[(from - lo) as usize..(to - lo) as usize];
                match sources.find(part) {
                    Some((file, offset)) if part.len() >= READ_MIN => {
                        turbonop_mmap::read_exact_at(file, dst, offset)?;
                    }
                    _ => dst.copy_from_slice(part),
                }
            }
            i += 1;
        }
        Ok(())
    };
    let views = out.views(VIEW)?;
    // (More threads than WRITERS fill no faster: their page faults and
    // unmappings wait on the kernel's locks.)
    let threads = turbonop_par::threads().min(WRITERS).min(views.len());
    if threads < 2 {
        for mut v in views {
            fill(&mut v)?;
        }
        return Ok(());
    }
    let views: Vec<Mutex<Option<turbonop_mmap::ViewMut<'_>>>> =
        views.into_iter().map(|v| Mutex::new(Some(v))).collect();
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let error: Mutex<Option<io::Error>> = Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(slot) = views.get(i) else {
                        return;
                    };
                    let view = slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    let Some(mut view) = view else {
                        continue;
                    };
                    let result = fill(&mut view);
                    // Unmapped now, on this thread.
                    drop(view);
                    if let Err(e) = result {
                        stop.store(true, Ordering::Relaxed);
                        error
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get_or_insert(e);
                    }
                }
            });
        }
    });
    match error
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Writes the library `layout` describes, with each member's bytes from
/// `members`, to a new file beside `path`, and returns that file's path.
/// `padding` is the byte after an odd-sized member. Pieces in `sources`
/// are copied from their files where the system can.
pub fn write_beside(
    path: &Path,
    layout: &Layout<'_>,
    members: &[Bytes<'_>],
    padding: u8,
    sources: Sources<'_>,
) -> io::Result<Temp> {
    let headers: Vec<[u8; 60]> = (0..members.len()).map(|i| layout.header(i)).collect();
    let pad = [padding];
    let mut pieces: Vec<&[u8]> = vec![layout.head()];
    let mut at = layout.head().len() as u64;
    let mut misplaced = false;
    for (i, m) in members.iter().enumerate() {
        misplaced |= at != layout.offset(i);
        pieces.push(&headers[i]);
        pieces.extend(turbonop_coff::skeleton_parts(m.data, m.holes));
        if m.len() & 1 == 1 {
            pieces.push(&pad);
        }
        at += layout.span(i);
    }
    if misplaced || at != layout.size() {
        return Err(io::Error::other("members not where the layout puts them"));
    }
    write_pieces_from_beside(path, &pieces, sources)
}

/// Writes the GNU or BSD archive `layout` describes, with each member's
/// bytes from `members` as parts in order (none for a thin archive's: a
/// member folding rewrote is mostly its input's bytes), to a new file
/// beside `path`, and returns that file's path.
pub fn write_unix_parts_beside(
    path: &Path,
    layout: &turbonop_archive::unix::Layout,
    members: &[Vec<&[u8]>],
    sources: Sources<'_>,
) -> io::Result<Temp> {
    let mut pieces = Vec::new();
    unix_pieces(layout, members, &mut pieces)?;
    write_pieces_from_beside(path, &pieces, sources)
}

/// The pieces of the GNU or BSD archive `layout` describes, with each
/// member's bytes from `members` as parts in order, appended to `pieces`.
pub fn unix_pieces<'a>(
    layout: &'a turbonop_archive::unix::Layout,
    members: &[Vec<&'a [u8]>],
    pieces: &mut Vec<&'a [u8]>,
) -> io::Result<()> {
    const NEWLINES: &[u8; 8] = &[b'\n'; 8];
    pieces.push(layout.head());
    let mut at = layout.head().len() as u64;
    for (i, m) in members.iter().enumerate() {
        if at != layout.offset(i) {
            return Err(io::Error::other("members not where the layout puts them"));
        }
        let header = layout.header(i);
        pieces.push(header);
        let data = layout.data_size(i);
        if data > 0 {
            if data != m.iter().map(|p| p.len() as u64).sum::<u64>() {
                return Err(io::Error::other("a member isn't the size laid out"));
            }
            pieces.extend(m.iter().copied());
        }
        // (The padding is at most 7 bytes.)
        let pad = usize::try_from(layout.span(i) - header.len() as u64 - data).unwrap_or(8);
        pieces.push(&NEWLINES[..pad.min(8)]);
        at += layout.span(i);
    }
    if at != layout.size() {
        return Err(io::Error::other("members not where the layout puts them"));
    }
    Ok(())
}

/// Writes `pieces`, in order, to a new file beside `path`, and returns
/// that file's path.
pub fn write_pieces_beside(path: &Path, pieces: &[&[u8]]) -> io::Result<Temp> {
    write_pieces_from_beside(path, pieces, Sources::NONE)
}

/// [`write_pieces_beside`], the pieces from `sources` copied from their
/// files where the system can.
pub fn write_pieces_from_beside(
    path: &Path,
    pieces: &[&[u8]],
    sources: Sources<'_>,
) -> io::Result<Temp> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".turbolib-{}.tmp", std::process::id()));
    let temp = Temp {
        path: Some(path.with_file_name(name)),
    };
    #[cfg(windows)]
    {
        let total: u64 = pieces.iter().map(|p| p.len() as u64).sum();
        if total >= MAPPED_MIN {
            // (A file of this name left by an earlier process of this id.)
            let _ = std::fs::remove_file(temp.path());
            // Where it can't be mapped (a compressed directory, a file
            // system that can't), it is written as below.
            if let Ok(mut out) = turbonop_mmap::Output::create_new(temp.path(), total) {
                let result = write_mapped(&mut out, pieces, sources);
                drop(out);
                return result.map(|()| temp);
            }
        }
    }
    let file = File::create(temp.path())?;
    #[cfg(unix)]
    let result = write_direct(&file, pieces, sources);
    #[cfg(not(unix))]
    let result = {
        let _ = sources;
        write_chunked(&file, &chunks(pieces))
    };
    // (A full disk shows as a write's error: NTFS allocates as it writes.)
    drop(file);
    // On an error, dropping `temp` removes the file.
    result.map(|()| temp)
}

/// A library written beside its output. Dropped before it has replaced
/// the output (an error, or a panic unwinding), it is removed, so nothing
/// is left half-written.
#[derive(Debug)]
pub struct Temp {
    path: Option<PathBuf>,
}

impl Temp {
    /// Where it is.
    pub fn path(&self) -> &Path {
        self.path
            .as_deref()
            .expect("a Temp's path until it replaces")
    }

    /// Puts the written library in `path`'s place, tried once: given back
    /// if that fails (it is then still beside the output).
    pub fn replace_once(mut self, path: &Path) -> Result<(), Temp> {
        let from = self.path.take().expect("replaced once");
        match std::fs::rename(&from, path) {
            Ok(()) => Ok(()),
            Err(_) => Err(Temp { path: Some(from) }),
        }
    }

    /// Puts the written library in `path`'s place. Another process holding
    /// the output open (a virus scanner, a linker, an editor) makes the
    /// rename fail for a moment: it is tried again for up to `RETRY`.
    /// A read-only output isn't, as `lib.exe` doesn't replace one either.
    pub fn replace(mut self, path: &Path) -> io::Result<()> {
        let from = self.path.take().expect("replaced once");
        let result = retry(
            RETRY,
            || std::fs::rename(&from, path),
            || !std::fs::metadata(path).is_ok_and(|m| m.permissions().readonly()),
        );
        if result.is_err() {
            let _ = std::fs::remove_file(&from);
        }
        result
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        if let Some(p) = &self.path {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// How long a rename onto an output another process holds open is tried.
pub const RETRY: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether `e` is what Windows says while another process has a file open
/// without sharing it for deletion, or a scanner has it locked: access
/// denied (5), a sharing violation (32), a lock violation (33).
fn transient(e: &io::Error) -> bool {
    cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32 | 33))
}

/// `f`, tried again while it fails transiently and `worth` says so, for
/// up to `limit`, waiting 10 ms, then longer, up to 250 ms, between tries.
fn retry(
    limit: std::time::Duration,
    mut f: impl FnMut() -> io::Result<()>,
    worth: impl Fn() -> bool,
) -> io::Result<()> {
    let start = std::time::Instant::now();
    let mut wait = std::time::Duration::from_millis(10);
    loop {
        match f() {
            Err(e) if transient(&e) && worth() && start.elapsed() + wait <= limit => {
                std::thread::sleep(wait);
                wait = (wait * 2).min(std::time::Duration::from_millis(250));
            }
            r => return r,
        }
    }
}

#[cfg(test)]
mod tests;
