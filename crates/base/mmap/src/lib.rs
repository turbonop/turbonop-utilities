//! Read-only memory mapping of files (and, on Windows, writable mappings
//! of a new file: [`Output`]).
//!
//! On Windows and Unix the file is mapped (with the `memmap2` crate);
//! elsewhere, such as WebAssembly, it is read into memory. Either way the
//! result is a `&[u8]` that the parsers borrow.
//!
//! # Caveat
//!
//! The bytes of a mapping can change if another process modifies the file
//! while it is mapped. On Windows we hold the file open without write sharing,
//! which prevents that; on Unix there is no way to prevent it. Parsers must
//! therefore never assume that two reads of the same location agree (they
//! should read each location once and work with the value). And on Unix,
//! if another process truncates the file while it is mapped, reading a page
//! past its new end raises SIGBUS, which ends the process. Doing that takes
//! a local process able to write the file, which could do worse; so we
//! accept it.

// The `unsafe` calls are `memmap2::MmapOptions::map`, unsafe only because
// of the caveat above, and `map_mut` for `Output` (a file this process
// created and holds without sharing: see there); and [`open_static`]'s
// slice of a mapping it leaks.
#![allow(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

use std::fmt;
use std::fs::File;
use std::io;
use std::ops::Deref;
use std::path::Path;

pub use turbonop_core::Source;

/// Windows' `FILE_SHARE_READ`: other handles may read the file.
#[cfg(windows)]
const FILE_SHARE_READ: u32 = 0x1;

/// Windows' `FILE_SHARE_WRITE`: other handles may write the file.
#[cfg(windows)]
const FILE_SHARE_WRITE: u32 = 0x2;

/// The fewest bytes [`Mmap::prefetch`] reads at once: a page.
#[cfg(any(windows, unix))]
const MIN_PREFETCH_CHUNK: usize = 4096;

/// A read-only view of a file's contents.
pub struct Mmap {
    inner: Inner,
}

enum Inner {
    Owned(Box<[u8]>),
    #[cfg(any(windows, unix))]
    Mapped {
        map: memmap2::Mmap,
        // Held so that, on Windows, other processes cannot open the file for
        // writing while it is mapped (and lent out by `file`).
        file: File,
    },
}

impl Mmap {
    /// Maps the file at `path`.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let open = || {
            let file = open_read_only(path)?;
            let len = file.metadata()?.len();
            Self::of_file(file, len)
        };
        // (A directory's error is the system's own otherwise: Windows denies
        // access to it, and Linux has no such device.)
        open().map_err(|error| {
            if path.is_dir() {
                io::Error::new(io::ErrorKind::IsADirectory, "it is a directory")
            } else {
                error
            }
        })
    }

    /// Maps the file at `path`, letting this process write it through
    /// another handle while it is mapped (in places the mapping's reader
    /// knows aren't read meanwhile, or are rewritten with the same bytes):
    /// a state file updated in place. Other processes may write it too, so
    /// only the program's own files are opened so.
    pub fn open_updatable(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = open_updatable(path.as_ref())?;
        let len = file.metadata()?.len();
        Self::of_file(file, len)
    }

    /// Maps the open `file`, `len` bytes long.
    fn of_file(file: File, len: u64) -> io::Result<Self> {
        let len = usize::try_from(len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "file is too large to map on this host",
            )
        })?;
        if len == 0 {
            // Zero-length mappings are an error on some systems.
            return Ok(Self::from(Vec::new()));
        }
        Self::map(file, len)
    }

    /// Maps the file at `path` when the path came from a file's contents
    /// (a PDB path an image records, a split DWARF file a unit names, a
    /// source map URL), not from the user: a hostile file could name a
    /// network share (which Windows would connect to, offering the user's
    /// credentials), a device, or a FIFO (whose opening blocks). Only a
    /// local regular file is opened (see [`is_local_path`]).
    pub fn open_named(path: impl AsRef<Path>) -> io::Result<Self> {
        let (file, len) = open_named_checked(path.as_ref())?;
        Self::of_file(file, len)
    }

    #[cfg(any(windows, unix))]
    fn map(file: File, len: usize) -> io::Result<Self> {
        // SAFETY: the mapping is read-only, so we never write through it. The
        // file changing underneath us (see the crate caveat) can change what
        // we read, but parsers treat the bytes as untrusted input anyway.
        let map = unsafe { memmap2::MmapOptions::new().len(len).map(&file)? };
        Ok(Self {
            inner: Inner::Mapped { map, file },
        })
    }

    #[cfg(not(any(windows, unix)))]
    fn map(mut file: File, len: usize) -> io::Result<Self> {
        use std::io::Read;
        let mut data = Vec::with_capacity(len);
        file.read_to_end(&mut data)?;
        Ok(Self::from(data))
    }

    /// The file's bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match &self.inner {
            Inner::Owned(data) => data,
            #[cfg(any(windows, unix))]
            Inner::Mapped { map, .. } => map,
        }
    }

    /// Whether the data is mapped from a file (as opposed to held in memory).
    #[inline]
    pub fn is_mapped(&self) -> bool {
        !matches!(self.inner, Inner::Owned(_))
    }

    /// The file mapped, opened for reading (none for data held in memory):
    /// for copying its bytes elsewhere within the kernel (`copy_file_range`)
    /// without faulting the mapping in. Its position is the caller's to
    /// set; the mapping doesn't use it.
    #[inline]
    pub fn file(&self) -> Option<&File> {
        match &self.inner {
            Inner::Owned(_) => None,
            #[cfg(any(windows, unix))]
            Inner::Mapped { file, .. } => Some(file),
        }
    }

    /// Starts reading the mapped file into the system's cache, from its
    /// start, on `threads` threads, `chunk` bytes per read: so that a
    /// parser reading the mapping finds its pages in memory instead of
    /// faulting them in one by one. Many reads in flight at once keep a
    /// fast drive busy (one thread's page faults use a fraction of it).
    /// The reads stop when the returned [`Prefetch`] is dropped. For data
    /// held in memory, there is nothing to read.
    pub fn prefetch(&self, threads: usize, chunk: usize) -> io::Result<Prefetch> {
        // (Where nothing is mapped, as on WebAssembly, nothing is read.)
        #[cfg(not(any(windows, unix)))]
        let _ = (threads, chunk);
        match &self.inner {
            Inner::Owned(_) => Ok(Prefetch::done(self.len() as u64)),
            #[cfg(any(windows, unix))]
            Inner::Mapped { file, .. } => {
                Prefetch::start(file.try_clone()?, self.len() as u64, threads, chunk)
            }
        }
    }
}

/// Reads of a file into the system's cache, running ahead of its parser
/// (see [`Mmap::prefetch`]). Dropping it stops them.
pub struct Prefetch {
    state: std::sync::Arc<PrefetchState>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

struct PrefetchState {
    len: u64,
    /// The next chunk's offset to claim.
    #[cfg_attr(not(any(windows, unix)), allow(dead_code))]
    next: std::sync::atomic::AtomicU64,
    /// Bytes read so far.
    read: std::sync::atomic::AtomicU64,
    stop: std::sync::atomic::AtomicBool,
    error: std::sync::Mutex<Option<io::Error>>,
}

impl Prefetch {
    /// Shared state for reading a file of `len` bytes, `done` of them read.
    fn state(len: u64, done: u64) -> std::sync::Arc<PrefetchState> {
        std::sync::Arc::new(PrefetchState {
            len,
            next: std::sync::atomic::AtomicU64::new(done),
            read: std::sync::atomic::AtomicU64::new(done),
            stop: std::sync::atomic::AtomicBool::new(false),
            error: std::sync::Mutex::new(None),
        })
    }

    fn done(len: u64) -> Self {
        Self {
            state: Self::state(len, len),
            threads: Vec::new(),
        }
    }

    #[cfg(any(windows, unix))]
    fn start(file: File, len: u64, threads: usize, chunk: usize) -> io::Result<Self> {
        use std::sync::atomic::Ordering;
        let shared = Self::state(len, 0);
        let file = std::sync::Arc::new(file);
        let chunk = chunk.max(MIN_PREFETCH_CHUNK);
        let mut handles = Vec::with_capacity(threads.max(1));
        for _ in 0..threads.max(1) {
            let state = std::sync::Arc::clone(&shared);
            let file = std::sync::Arc::clone(&file);
            let thread = std::thread::Builder::new().spawn(move || {
                let mut buf = vec![0u8; chunk];
                loop {
                    if state.stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let at = state.next.fetch_add(chunk as u64, Ordering::Relaxed);
                    if at >= state.len {
                        return;
                    }
                    // (At most `chunk`, which is a `usize`.)
                    let want = usize::try_from((state.len - at).min(chunk as u64)).unwrap_or(chunk);
                    if let Err(e) = read_at(&file, &mut buf[..want], at) {
                        let mut slot = state
                            .error
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        slot.get_or_insert(e);
                        state.stop.store(true, Ordering::Relaxed);
                        return;
                    }
                    state.read.fetch_add(want as u64, Ordering::Relaxed);
                }
            });
            // (Fewer threads than asked for read as much.)
            match thread {
                Ok(thread) => handles.push(thread),
                Err(e) if handles.is_empty() => return Err(e),
                Err(_) => break,
            }
        }
        Ok(Self {
            state: shared,
            threads: handles,
        })
    }

    /// Bytes read so far.
    pub fn bytes_read(&self) -> u64 {
        self.state.read.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Waits for the reads to finish; returns the bytes read, or the first
    /// read's error.
    pub fn wait(mut self) -> io::Result<u64> {
        for t in std::mem::take(&mut self.threads) {
            let _ = t.join();
        }
        if let Some(e) = self
            .state
            .error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            return Err(e);
        }
        Ok(self.bytes_read())
    }
}

impl Drop for Prefetch {
    fn drop(&mut self) {
        self.state
            .stop
            .store(true, std::sync::atomic::Ordering::Relaxed);
        for t in std::mem::take(&mut self.threads) {
            let _ = t.join();
        }
    }
}

impl fmt::Debug for Prefetch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prefetch")
            .field("len", &self.state.len)
            .field("read", &self.bytes_read())
            .finish()
    }
}

/// Reads exactly `buf.len()` bytes at `offset`, without moving a shared
/// file position (so that threads can read one handle at once).
#[cfg(windows)]
fn read_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_read(buf, offset)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

impl From<Vec<u8>> for Mmap {
    fn from(data: Vec<u8>) -> Self {
        Self {
            inner: Inner::Owned(data.into_boxed_slice()),
        }
    }
}

/// The bytes of the file at `path`, mapped ([`Mmap::open`]), for the rest
/// of the process: the mapping is never given back (the system takes it
/// back when the process ends; on Windows, the file can't be truncated or
/// deleted until then).
pub fn open_static(path: impl AsRef<Path>) -> io::Result<&'static [u8]> {
    let map: &'static Mmap = Box::leak(Box::new(Mmap::open(path)?));
    Ok(map.as_slice())
}

impl Deref for Mmap {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for Mmap {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for Mmap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mmap")
            .field("len", &self.len())
            .field("mapped", &self.is_mapped())
            .finish()
    }
}

/// Drops `path`'s pages from the system's file cache, if this host can,
/// so that the next read of it comes from the disk (for measuring reads).
/// Returns whether it could (a file that isn't there is an error,
/// everywhere). On Windows, opening a file unbuffered purges
/// its cached pages (when no other process has it mapped).
pub fn evict_from_cache(path: &Path) -> io::Result<bool> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        /// Windows' `FILE_FLAG_NO_BUFFERING`: reads and writes bypass the
        /// file cache.
        const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_NO_BUFFERING)
            .open(path)?;
        drop(file);
        Ok(true)
    }
    #[cfg(not(windows))]
    {
        // (Nothing to drop it with here; but a file that isn't there is
        // an error, as on Windows.)
        std::fs::metadata(path)?;
        Ok(false)
    }
}

/// A new file written through mappings of it, so that many threads can
/// write it at once (Windows). Writing a file at offsets from many threads
/// is slow there: NTFS zero-fills a file up to each write past its valid
/// data length, which a write out of order is; through a mapping, the
/// pages are the file cache's, written to the disk later, in any order.
///
/// The file is created here, held without sharing for as long as this
/// lives (no other process can open it, to write it or to truncate it),
/// and its length set before it is mapped; its views are disjoint, and
/// each is lent out once.
#[cfg(windows)]
pub struct Output {
    file: File,
    len: u64,
}

/// A writable view of part of an [`Output`]: its bytes, and where they
/// are in the file. Dropping it unmaps it (its pages stay in the file
/// cache until the system writes them).
#[cfg(windows)]
pub struct ViewMut<'f> {
    map: memmap2::MmapMut,
    offset: u64,
    _file: std::marker::PhantomData<&'f mut Output>,
}

#[cfg(windows)]
impl Output {
    /// Creates the file at `path`, which must not exist, `len` bytes long
    /// (zeros until written). A file that would be compressed or sparse
    /// (its directory's attributes) is refused, as writing a view of one
    /// can fail on a full disk with no way to report it but a crash: the
    /// file is removed again and an error returned.
    pub fn create_new(path: &Path, len: u64) -> io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(path)?;
        Self::sized(file, len).inspect_err(|_| {
            let _ = std::fs::remove_file(path);
        })
    }

    /// Opens the file at `path`, which must exist, to be written whole
    /// again, `len` bytes long: in place, so that its pages in the file
    /// cache are written over rather than new ones taken (taking millions
    /// of pages from the standby list contends on its lock). Fails if any
    /// other handle has it open (a running image, a debugger's PDB), or if
    /// it is compressed or sparse (see [`Output::create_new`]); the file
    /// is then as it was, unless its length couldn't be set.
    pub fn open_existing(path: &Path, len: u64) -> io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(path)?;
        Self::sized(file, len)
    }

    /// `file` as an output of `len` bytes, unless it is compressed or
    /// sparse.
    fn sized(file: File, len: u64) -> io::Result<Self> {
        use std::os::windows::fs::MetadataExt;
        /// Windows' `FILE_ATTRIBUTE_SPARSE_FILE`.
        const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x200;
        /// Windows' `FILE_ATTRIBUTE_COMPRESSED`.
        const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x800;
        let metadata = file.metadata()?;
        if metadata.file_attributes() & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED)
            != 0
        {
            return Err(io::Error::other("a compressed or sparse file"));
        }
        // (NTFS allocates the clusters here: a full disk is this error,
        // not a failed write to a view.)
        file.set_len(len)?;
        Ok(Self { file, len })
    }

    /// The file's length.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the file is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The whole file as views of `size` bytes each (the last one
    /// shorter), in order. `size` is rounded up to a multiple of 64 KiB
    /// (where Windows lets a view start). None for an empty file.
    pub fn views(&mut self, size: usize) -> io::Result<Vec<ViewMut<'_>>> {
        /// Windows' allocation granularity: where a view may start.
        const GRANULE: usize = 64 << 10;
        // (Saturated: a size past the largest multiple is larger than any
        // file.)
        let size = size.max(1).div_ceil(GRANULE).saturating_mul(GRANULE);
        let mut out = Vec::new();
        let mut offset = 0u64;
        while offset < self.len {
            let len = usize::try_from((self.len - offset).min(size as u64))
                .map_err(|_| io::Error::other("a view too large"))?;
            // SAFETY: the file is this process's alone (created here,
            // without sharing: see the type), and stays this long while
            // the views live (they borrow `self` mutably). The views don't
            // overlap, and each is made once, so no two references reach
            // the same bytes.
            let map = unsafe {
                memmap2::MmapOptions::new()
                    .offset(offset)
                    .len(len)
                    .map_mut(&self.file)?
            };
            out.push(ViewMut {
                map,
                offset,
                _file: std::marker::PhantomData,
            });
            offset += len as u64;
        }
        Ok(out)
    }
}

#[cfg(windows)]
impl ViewMut<'_> {
    /// Where the view starts in the file.
    pub fn offset(&self) -> u64 {
        self.offset
    }
}

#[cfg(windows)]
impl Deref for ViewMut<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.map
    }
}

#[cfg(windows)]
impl std::ops::DerefMut for ViewMut<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.map
    }
}

#[cfg(windows)]
impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Output").field("len", &self.len).finish()
    }
}

#[cfg(windows)]
impl fmt::Debug for ViewMut<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ViewMut")
            .field("offset", &self.offset)
            .field("len", &self.map.len())
            .finish()
    }
}

/// Reads exactly `buf.len()` bytes of `file` at `offset`, without moving
/// a shared file position (so that threads can read one handle at once).
#[cfg(any(windows, unix))]
pub fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    read_at(file, buf, offset)
}

/// The local regular file at `path` (one a file names: see
/// [`Mmap::open_named`]), opened, and its length.
fn open_named_checked(path: &Path) -> io::Result<(File, u64)> {
    if !is_local_path(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a local file's path",
        ));
    }
    // A regular file before it's opened (a FIFO's open blocks; a
    // device's can do anything)...
    if !std::fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    // ...and what was opened, checked by its handle, not its path again
    // (which another process could have pointed elsewhere since): what
    // is mapped is what was checked. (On Unix, opened without blocking:
    // a FIFO swapped in since opens at once, and is refused here.)
    let file = open_named_read_only(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok((file, meta.len()))
}

/// A file read by range, as its parts are asked for (a [`Source`]): for
/// files too large to read whole where nothing can be mapped (WebAssembly).
/// Natively, files are mapped instead ([`Mmap`]).
pub struct ReadFile {
    file: std::sync::Mutex<File>,
    len: u64,
}

impl ReadFile {
    /// Opens the file at `path`.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = open_read_only(path.as_ref())?;
        let len = file.metadata()?.len();
        Ok(Self {
            file: std::sync::Mutex::new(file),
            len,
        })
    }

    /// Opens the file at `path` when the path came from a file's contents
    /// (see [`Mmap::open_named`]).
    pub fn open_named(path: impl AsRef<Path>) -> io::Result<Self> {
        let (file, len) = open_named_checked(path.as_ref())?;
        Ok(Self {
            file: std::sync::Mutex::new(file),
            len,
        })
    }

    /// The whole file, read (for what reads a file's bytes rather than its
    /// parts).
    pub fn read_all(&self) -> io::Result<Mmap> {
        let mut data =
            vec![0u8; usize::try_from(self.len).map_err(|_| io::Error::other("too large"))?];
        if self.fill(0, &mut data) {
            Ok(Mmap::from(data))
        } else {
            Err(io::Error::other("the file changed while it was read"))
        }
    }
}

impl Source for ReadFile {
    fn len(&self) -> u64 {
        self.len
    }

    fn fill(&self, offset: u64, buf: &mut [u8]) -> bool {
        use std::io::{Read, Seek, SeekFrom};
        let Ok(mut file) = self.file.lock() else {
            return false;
        };
        file.seek(SeekFrom::Start(offset)).is_ok() && file.read_exact(buf).is_ok()
    }
}

impl fmt::Debug for ReadFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadFile").field("len", &self.len).finish()
    }
}

/// Whether `path` (one a file names) is a plain local path: not a network
/// share or a device or kernel namespace (`\\server\share`, `//server`,
/// `\\?\`, `\\.\`, `\??\`), which merely asking about would reach
/// (Windows connects to a share to see whether a file is there). Checking
/// the text, before any file system call, on every host.
pub fn is_local_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    let is_separator = |b: u8| b == b'\\' || b == b'/';
    let doubled =
        matches!(bytes, [first, second, ..] if is_separator(*first) && is_separator(*second));
    let nt_namespace = matches!(
        bytes,
        [first, b'?', b'?', fourth, ..] if is_separator(*first) && is_separator(*fourth)
    );
    !bytes.is_empty() && !doubled && !nt_namespace && !bytes.contains(&0)
}

#[cfg(windows)]
fn open_read_only(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

#[cfg(not(windows))]
fn open_read_only(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Opens a file to map that this process will write (see
/// [`Mmap::open_updatable`]): on Windows, sharing it for reading and
/// writing (not for deleting: it can't be replaced while mapped).
#[cfg(windows)]
fn open_updatable(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(path)
}

#[cfg(not(windows))]
fn open_updatable(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Opens a path a file names (see [`Mmap::open_named`]): on Unix, without
/// blocking (`O_NONBLOCK`: a FIFO's open would wait for a writer; a regular
/// file's reads are unaffected).
#[cfg(unix)]
fn open_named_read_only(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

#[cfg(not(unix))]
fn open_named_read_only(path: &Path) -> io::Result<File> {
    open_read_only(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file [`open_static`] mapped reads as its bytes; on Windows it
    /// can't be rewritten while the process lives.
    #[test]
    fn a_static_mapping_is_kept() {
        let dir = std::env::temp_dir().join(format!("turbonop-mmap-static-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("in.bin");
        std::fs::write(&p, b"input bytes").unwrap();
        let bytes = open_static(&p).unwrap();
        assert_eq!(bytes, b"input bytes");
        if cfg!(windows) {
            assert!(
                std::fs::write(&p, b"rewritten").is_err(),
                "mapped: not writable"
            );
        }
        assert_eq!(bytes, b"input bytes");
    }

    /// A directory is said to be one, whatever the system's error is.
    #[test]
    fn a_directory_is_no_file() {
        let error = Mmap::open(std::env::temp_dir()).unwrap_err();
        assert_eq!(error.to_string(), "it is a directory");
    }

    fn temp_file(name: &str, contents: &[u8]) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("turbonop-mmap-{}-{}", std::process::id(), name));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn maps_file_contents() {
        let contents: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();
        let path = temp_file("contents", &contents);
        {
            let map = Mmap::open(&path).unwrap();
            assert_eq!(&*map, &contents[..]);
            assert_eq!(map.is_mapped(), cfg!(any(windows, unix)));
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn empty_file() {
        let path = temp_file("empty", b"");
        {
            let map = Mmap::open(&path).unwrap();
            assert!(map.is_empty());
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn missing_file() {
        let err = Mmap::open("this/file/does/not/exist").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    /// Paths a hostile file names: shares, devices, and namespaces are
    /// refused without any file system call; so are directories (and, on
    /// Unix, FIFOs and devices) by what they are.
    #[test]
    fn named_paths() {
        for bad in [
            r"\\server\share\app.pdb",
            "//server/share/app.pdb",
            r"\\?\C:\app.pdb",
            r"\\?\UNC\server\share\app.pdb",
            r"\\.\pipe\x",
            r"\??\C:\app.pdb",
            "",
        ] {
            assert!(!is_local_path(Path::new(bad)), "{bad}");
            assert!(Mmap::open_named(bad).is_err(), "{bad}");
        }
        for good in [
            r"C:\build\app.pdb",
            "/home/me/app.debug",
            "app.pdb",
            r"sub\app.dwo",
        ] {
            assert!(is_local_path(Path::new(good)), "{good}");
        }
        assert!(Mmap::open_named(std::env::temp_dir()).is_err());
        let path = temp_file("named", b"abc");
        assert_eq!(&*Mmap::open_named(&path).unwrap(), b"abc");
        std::fs::remove_file(&path).unwrap();
    }

    /// Views of any size are asked for without overflow: one larger than
    /// the file is the whole file.
    #[cfg(windows)]
    #[test]
    fn views_of_any_size() {
        let path = std::env::temp_dir().join(format!("turbonop-mmap-{}-views", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let mut output = Output::create_new(&path, 100).unwrap();
            for size in [0, 1, usize::MAX - 1, usize::MAX] {
                let views = output.views(size).unwrap();
                assert_eq!(views.len(), 1, "{size}");
                assert_eq!(views[0].len(), 100, "{size}");
            }
        }
        std::fs::remove_file(&path).unwrap();
    }

    /// A FIFO a file names is refused, and opening it doesn't wait for a
    /// writer (as it would without `O_NONBLOCK`): one swapped in after the
    /// path was checked can't hang the reader.
    #[cfg(unix)]
    #[test]
    fn named_fifos_are_refused_without_blocking() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::FileTypeExt;
        let path = std::env::temp_dir().join(format!("turbonop-mmap-{}-fifo", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // (Without a writer, a blocking open would never return.)
        let file = open_named_read_only(&path).unwrap();
        assert!(file.metadata().unwrap().file_type().is_fifo());
        assert!(Mmap::open_named(&path).is_err());
        std::fs::remove_file(&path).unwrap();
    }
}
