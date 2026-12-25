//! What is built from a program's files (its model, its symbols, a size
//! report's maps), kept so that it needn't be built again. Neither keeping
//! is on unless asked for:
//!
//! - In memory ([`keep_in_memory`], [`remember`]), for a process that
//!   answers many requests (`hexcavator serve`, say): what is built from the same
//!   files again is what was built the first time, until they change.
//! - In an index file ([`set_file`], as `hexcavator --cache <path>` asks): the symbols,
//!   in `path` if it is a file, or in `path/{name}.{hash}.turbonop-index` if it
//!   is a directory (`hash` of the image's full path, so that images of the
//!   same name don't share one).
//!
//! Either is used only while what it was built from is unchanged: the same
//! program, and the files of the same sizes and modification times.

use std::any::Any;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use turbonop_macho::SliceChoice;

use turbonop_program_model::index::{Key, decode, encode};
use turbonop_program_model::symbols::Symbol;

/// Where index files go, if anywhere.
static FILE: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Whether what is built is kept in memory.
static MEMORY: AtomicBool = AtomicBool::new(false);

/// How many things are kept in memory (a program's model, its symbols,
/// each set of maps): the least recently used goes first.
const KEPT_MAX: usize = 64;

/// How large the programs kept in memory may be, together: the bytes of
/// their files, which what is built from them grows with. The least
/// recently used program goes first, with all that is built from it.
const KEPT_BYTES: u64 = 4 << 30;

/// The programs kept however large they are: two, which a comparison
/// reads.
const KEPT_PROGRAMS: usize = 2;

/// What is kept in memory, the most recently used last.
static KEPT: Mutex<Vec<Kept>> = Mutex::new(Vec::new());

/// A thing kept in memory.
struct Kept {
    /// What it is, and of which files (their full paths).
    what: Vec<u8>,
    /// The files' identities, and the program's, when it was built.
    key: Key,
    /// The program it is of: its image's full path.
    program: PathBuf,
    /// The bytes of the files it is built from.
    bytes: u64,
    /// It, once built.
    slot: Arc<Slot>,
}

/// Where a thing kept is, once it is built.
#[derive(Default)]
struct Slot {
    /// Held while it is built: another request for it waits for that build.
    building: Mutex<()>,
    /// It. (Held only to look at it or to put it there.)
    value: Mutex<Option<Arc<dyn Any + Send + Sync>>>,
}

impl Slot {
    /// It, if it is built.
    fn get<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        let value = lock(&self.value).clone()?;
        value.downcast::<T>().ok()
    }

    /// Keeps `built`, unless another was meanwhile: the one kept, which all
    /// who asked are to have.
    fn put<T: Send + Sync + 'static>(&self, built: T) -> Arc<T> {
        let mut value = lock(&self.value);
        if let Some(kept) = value.as_ref()
            && let Ok(kept) = Arc::clone(kept).downcast::<T>()
        {
            return kept;
        }
        let built = Arc::new(built);
        *value = Some(Arc::clone(&built) as Arc<dyn Any + Send + Sync>);
        built
    }
}

/// Saves symbols in index files at `path` (see the module), or (`None`)
/// nowhere. For this process.
pub fn set_file(path: Option<PathBuf>) {
    *FILE.write().unwrap_or_else(PoisonError::into_inner) = path;
}

/// Keeps what is built in memory (see the module), or not. For this
/// process. Turning it off forgets what was kept.
pub fn keep_in_memory(on: bool) {
    MEMORY.store(on, Ordering::Relaxed);
    if !on {
        lock(&KEPT).clear();
    }
}

/// Forgets what is past the limits ([`KEPT_MAX`], [`KEPT_BYTES`]), the
/// least recently used first. (Whoever is using it still has it.)
fn trim(all: &mut Vec<Kept>, max_bytes: u64) {
    if all.len() > KEPT_MAX {
        all.drain(..all.len() - KEPT_MAX);
    }
    // Each program, the most recently used first, and its files' bytes.
    let mut programs: Vec<(&Path, u64)> = Vec::new();
    for k in all.iter().rev() {
        match programs.iter_mut().find(|(p, _)| *p == k.program) {
            Some((_, bytes)) => *bytes = k.bytes.max(*bytes),
            None => programs.push((&k.program, k.bytes)),
        }
    }
    let mut total = 0u64;
    let kept = programs
        .iter()
        .enumerate()
        .take_while(|&(i, &(_, bytes))| {
            total = total.saturating_add(bytes);
            i < KEPT_PROGRAMS || total <= max_bytes
        })
        .count();
    let gone: Vec<PathBuf> = programs[kept..]
        .iter()
        .map(|(p, _)| p.to_path_buf())
        .collect();
    all.retain(|k| !gone.contains(&k.program));
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A build that panicked leaves nothing half-kept: only its result is.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What is built from `files` (an image first, then its debug files) by
/// this program depends on: their sizes and modification times.
fn key(files: &[&Path], slice: SliceChoice) -> Option<Key> {
    let mut key = Key::default();
    key.bytes(env!("CARGO_PKG_VERSION").as_bytes());
    // (A universal file's image is the architecture chosen.)
    key.bytes(&slice.key().to_le_bytes());
    // The executable itself: a rebuilt program may build differently.
    key.file(&std::fs::metadata(std::env::current_exe().ok()?).ok()?);
    for f in files {
        key.file(&std::fs::metadata(f).ok()?);
    }
    Some(key)
}

/// `what` (a name for the thing, and anything else it is built from) of
/// `files`, by their full paths.
fn identity(files: &[&Path], what: &str, slice: SliceChoice) -> Option<Vec<u8>> {
    let mut id = Key::default();
    id.bytes(what.as_bytes());
    id.bytes(&slice.key().to_le_bytes());
    for f in files {
        let full = std::fs::canonicalize(f).ok()?;
        id.bytes(full.as_os_str().as_encoded_bytes());
    }
    Some(id.0)
}

/// `what` built from `files` (an image first, then its debug files; of a
/// universal file, the image `slice` chose): the
/// one kept in memory, if what is built is kept (see [`keep_in_memory`])
/// and the files are unchanged; else `build`'s (then kept, if things are).
/// Two requests for the same thing at once wait for one build (but on the
/// pool's threads, which mustn't wait).
///
/// `what` names the thing, with anything else it depends on (a size
/// report's sources, say); `T` is part of it, too.
///
/// # Errors
///
/// `build`'s.
pub fn remember<T: Send + Sync + 'static, E>(
    files: &[&Path],
    slice: SliceChoice,
    what: &str,
    build: impl FnOnce() -> Result<T, E>,
) -> Result<Arc<T>, E> {
    if !MEMORY.load(Ordering::Relaxed) {
        return build().map(Arc::new);
    }
    let what = format!("{what}\0{}", std::any::type_name::<T>());
    let (Some(id), Some(key)) = (identity(files, &what, slice), key(files, slice)) else {
        return build().map(Arc::new);
    };
    let program = files
        .first()
        .and_then(|f| std::fs::canonicalize(f).ok())
        .unwrap_or_default();
    let bytes = files
        .iter()
        .filter_map(|f| Some(std::fs::metadata(f).ok()?.len()))
        .fold(0, u64::saturating_add);
    let slot = {
        let mut all = lock(&KEPT);
        let found = all.iter().position(|k| k.what == id);
        let mut kept = match found {
            Some(i) => all.remove(i),
            None => Kept {
                what: id,
                key: key.clone(),
                program,
                bytes,
                slot: Arc::default(),
            },
        };
        if kept.key != key {
            // Built from other files: built again.
            kept.key = key;
            kept.bytes = bytes;
            kept.slot = Arc::default();
        }
        let slot = Arc::clone(&kept.slot);
        all.push(kept);
        trim(&mut all, KEPT_BYTES);
        slot
    };
    // (One of the pool's threads mustn't wait: see `turbonop_par::once`.)
    let building = (!turbonop_par::on_pool()).then(|| lock(&slot.building));
    if let Some(kept) = slot.get() {
        return Ok(kept);
    }
    let kept = slot.put(build()?);
    drop(building);
    Ok(kept)
}

/// The index file for `image`, if index files are on (see the module).
pub fn index_path(image: &Path) -> Option<PathBuf> {
    let at = FILE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()?;
    if !at.is_dir() {
        return Some(at);
    }
    let full = std::fs::canonicalize(image).unwrap_or_else(|_| image.to_path_buf());
    let mut h = rustc_hash::FxHasher::default();
    std::hash::Hasher::write(&mut h, full.as_os_str().as_encoded_bytes());
    let name = image
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    Some(at.join(format!(
        "{name}.{:016x}.turbonop-index",
        std::hash::Hasher::finish(&h)
    )))
}

/// The symbols of `image` (with debug files `debug`): from its index file
/// if index files are on and it is current, else from `build` (then saved,
/// if index files are on).
///
/// # Errors
///
/// `build`'s.
pub fn indexed<E>(
    image: &Path,
    debug: &[&Path],
    slice: SliceChoice,
    build: impl FnOnce() -> Result<Vec<Symbol>, E>,
) -> Result<Vec<Symbol>, E> {
    let Some(path) = index_path(image) else {
        return build();
    };
    let mut files = vec![image];
    files.extend(debug);
    let Some(key) = key(&files, slice) else {
        return build();
    };
    if let Ok(data) = std::fs::read(&path)
        && let Some(syms) = decode(&data, &key)
    {
        return Ok(syms);
    }
    let syms = build()?;
    // An index that can't be saved costs only time next run.
    let _ = write_atomically(&path, &encode(&key, &syms));
    Ok(syms)
}

/// Writes `data` to a temporary file beside `path`, then renames it into
/// place, so that a reader never sees half an index.
fn write_atomically(path: &Path, data: &[u8]) -> std::io::Result<()> {
    // (Unique to the writer: one process may write it from two threads.)
    static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = WRITES.fetch_add(1, Ordering::Relaxed);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.{n}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Things of `(program, bytes)`, trimmed to `max` bytes: the programs
    /// left, in order.
    fn trimmed(things: &[(&str, u64)], max: u64) -> Vec<String> {
        let mut all: Vec<Kept> = things
            .iter()
            .map(|&(program, bytes)| Kept {
                what: Vec::new(),
                key: Key::default(),
                program: PathBuf::from(program),
                bytes,
                slot: Arc::default(),
            })
            .collect();
        trim(&mut all, max);
        all.iter()
            .map(|k| k.program.display().to_string())
            .collect()
    }

    /// Two of the pool's threads may build the same thing at once: both have
    /// the first one's, which is what is kept.
    #[test]
    fn what_is_built_first_is_what_all_have() {
        let slot = Slot::default();
        assert!(slot.get::<u32>().is_none());
        let first = slot.put(1);
        let second = slot.put(2);
        assert!(Arc::ptr_eq(&first, &second));
        assert!(Arc::ptr_eq(&first, &slot.get().unwrap()));
    }

    #[test]
    fn the_least_recently_used_programs_go_first() {
        // Within the limit: all stay.
        assert_eq!(trimmed(&[("a", 1), ("b", 2), ("a", 1)], 3).len(), 3);
        // Past it: a program goes with all that is of it.
        assert_eq!(
            trimmed(&[("a", 5), ("a", 5), ("b", 5), ("c", 5), ("b", 5)], 10),
            ["b", "c", "b"]
        );
        // Used again, it is the most recent.
        assert_eq!(
            trimmed(&[("a", 5), ("b", 5), ("c", 5), ("a", 5)], 10),
            ["a", "c", "a"]
        );
        // Two stay, whatever their size.
        assert_eq!(
            trimmed(&[("a", 100), ("b", 100), ("c", 100)], 10),
            ["b", "c"]
        );
        assert_eq!(
            trimmed(&vec![("a", 1); KEPT_MAX + 5], u64::MAX).len(),
            KEPT_MAX
        );
    }
}
