//! The incremental layout's one state file, `<out>.ilk`: every region of
//! state an incremental link keeps (the state itself, the symbol table,
//! the references, the PDB's record hashes, modules' globals, GSI state,
//! precompiled headers' and type servers' hashes) in one file, as a build
//! system wants (one output, declared), and mapped: each region read
//! where it is.
//!
//! The file is 4 KB pages. Pages 0 and 1 hold two superblocks; the one
//! with the higher generation (and a sound checksum) is current, and names
//! the directory: each region's kind, place, length and capacity (its
//! pages). An update writes new and relocated regions into fresh pages past
//! the file's end, a new directory after them, then the other superblock,
//! last: until then the file is the last link's, whole. A region appended
//! to within its capacity, or written in place, is written where it is (its
//! own format keeps that safe, a magic cleared first and written last).

use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use turbonop_hash::Map;

/// A region's kind: which of the link's state it holds.
pub mod kind {
    /// The state: places, objects, stamps, stubs (`incremental::State`).
    pub const STATE: u32 = 1;
    /// Where each global is (`incremental::SymbolTable`).
    pub const SYMBOLS: u32 = 2;
    /// Each object's references and layout (`incremental::References`).
    pub const REFERENCES: u32 = 3;
    /// The PDB's type and id records' hashes.
    pub const HASHES: u32 = 4;
    /// The PDB's modules' globals.
    pub const GLOBALS: u32 = 5;
    /// The PDB's GSI state.
    pub const GSI: u32 = 6;
    /// The precompiled headers' records' hashes.
    pub const PCH: u32 = 7;
    /// The type servers' records' hashes and indices.
    pub const SERVERS: u32 = 8;
    /// The precompiled headers' records' indices in the PDB.
    pub const PCH_INDICES: u32 = 9;
    /// The state's overlay: what patches changed since it was written
    /// whole that its records' places can't hold (places added and
    /// removed, kept bits changed).
    pub const OVERLAY: u32 = 10;
    /// The names that are another global's (weak externals, by their
    /// defaults, and `/ALTERNATENAME`s), by that global's: one that moves
    /// takes them with it.
    pub const ALIASES: u32 = 11;
}

/// The superblocks' first bytes (and the format's version).
const MAGIC: &[u8; 8] = b"TNILKF02";
/// A page: regions start on one.
const PAGE: u64 = 4096;
/// The superblocks' size: magic, generation, directory's place and length,
/// checksum (of these and the directory).
const SUPER: usize = 8 + 8 + 8 + 8 + 8;
/// A directory entry's size: kind, place, length, capacity.
const ENTRY: usize = 4 + 8 + 8 + 8;
/// Dead bytes a file may have past twice its live ones before it's
/// compacted (a small file's never worth it).
const COMPACT_SLACK: u64 = if cfg!(test) { 64 << 10 } else { 16 << 20 };

/// A region: where it is, how long, and how many bytes its pages hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Region {
    at: u64,
    len: u64,
    capacity: u64,
}

/// What an update has written, not yet committed.
#[derive(Debug, Default)]
struct Pending {
    /// Each region changed: its place now.
    regions: Map<u32, Region>,
    /// Regions given up.
    removed: Vec<u32>,
    /// The file's end: where fresh pages go.
    end: u64,
    /// The file, opened for writing (once something is written).
    file: Option<std::fs::File>,
}

/// The `.ilk` at a path: its last committed regions (mapped), and an update
/// to it.
pub struct Ilk {
    path: PathBuf,
    map: Option<turbonop_mmap::Mmap>,
    regions: Map<u32, Region>,
    generation: u64,
    /// Whether the update writes a whole new file (beside the old one, put
    /// in its place at commit): there was none, or it wasn't sound.
    fresh: bool,
    pending: Mutex<Pending>,
    /// (Tests': committed when dropped.)
    #[cfg(test)]
    commit_on_drop: bool,
}

#[cfg(test)]
impl Drop for Ilk {
    fn drop(&mut self) {
        if self.commit_on_drop {
            self.commit().expect("committed");
        }
    }
}

impl Ilk {
    /// The `.ilk` at `path`, as last committed; empty if there's none (or
    /// it isn't one, or is damaged: a link then writes it afresh).
    pub fn open(path: &Path) -> Ilk {
        let mut map = turbonop_mmap::Mmap::open_updatable(path).ok();
        let Some((regions, generation)) = map.as_deref().and_then(read_current) else {
            return Ilk::fresh(path);
        };
        let live: u64 = regions.values().map(|r| r.capacity).sum();
        let len = map.as_deref().map_or(0, |m| m.len() as u64);
        if len > 2 * (live + 2 * PAGE) + COMPACT_SLACK {
            // (Mostly pages given up: its regions copied into a fresh file,
            // which takes its place, read from then.)
            if compact(path, map.take().expect("mapped"), &regions, generation).is_ok() {
                return Ilk::open_compacted(path);
            }
            return Ilk::fresh(path);
        }
        // (Past every page the file has, even a directory's: never over
        // what the current superblock names.)
        let end = round_up(len).max(2 * PAGE);
        Ilk {
            path: path.to_path_buf(),
            map,
            regions,
            generation,
            fresh: false,
            pending: Mutex::new(Pending {
                end,
                ..Pending::default()
            }),
            #[cfg(test)]
            commit_on_drop: false,
        }
    }

    /// [`Ilk::open`] after compacting: not compacted again.
    fn open_compacted(path: &Path) -> Ilk {
        let map = turbonop_mmap::Mmap::open_updatable(path).ok();
        let Some((regions, generation)) = map.as_deref().and_then(read_current) else {
            return Ilk::fresh(path);
        };
        let end = round_up(map.as_deref().map_or(0, |m| m.len() as u64)).max(2 * PAGE);
        Ilk {
            path: path.to_path_buf(),
            map,
            regions,
            generation,
            fresh: false,
            pending: Mutex::new(Pending {
                end,
                ..Pending::default()
            }),
            #[cfg(test)]
            commit_on_drop: false,
        }
    }

    /// An empty `.ilk` for `path`, whatever is there: a full link's, which
    /// writes every region afresh (the old file replaced at [`Ilk::commit`]).
    pub fn fresh(path: &Path) -> Ilk {
        Ilk {
            path: path.to_path_buf(),
            map: None,
            regions: Map::default(),
            generation: 0,
            fresh: true,
            pending: Mutex::new(Pending {
                end: 2 * PAGE,
                ..Pending::default()
            }),
            #[cfg(test)]
            commit_on_drop: false,
        }
    }

    /// Region `kind`'s bytes as last committed, if it has any.
    pub fn get(&self, kind: u32) -> Option<&[u8]> {
        let r = self.regions.get(&kind)?;
        let map = self.map.as_deref()?;
        map.get(usize::try_from(r.at).ok()?..usize::try_from(r.at + r.len).ok()?)
    }

    /// Whether region `kind` was committed.
    pub fn has(&self, kind: u32) -> bool {
        self.regions.contains_key(&kind)
    }

    /// Region `kind`'s bytes now `bytes`, written into fresh pages (room
    /// past them, a quarter more, to append into).
    pub fn replace(&self, kind: u32, bytes: &[u8]) -> std::io::Result<()> {
        let mut p = self.lock();
        let len = bytes.len() as u64;
        let capacity = round_up(len + len / 4).max(PAGE);
        let at = p.end;
        p.end = at + capacity;
        self.write(&mut p, at, bytes)?;
        p.regions.insert(kind, Region { at, len, capacity });
        p.removed.retain(|&k| k != kind);
        Ok(())
    }

    /// Region `kind` grown by `bytes` at its end: in its pages if they hold
    /// them, else the whole of it written into fresh ones (twice as many).
    pub fn append(&self, kind: u32, bytes: &[u8]) -> std::io::Result<()> {
        let at = self.len(kind).unwrap_or(0);
        self.write_from(kind, at, bytes)
    }

    /// Region `kind`'s bytes from `at` on now `bytes` (it ends after them):
    /// in its pages if they hold them, else the whole of it written into
    /// fresh ones (twice as many).
    pub fn write_from(&self, kind: u32, at: u64, bytes: &[u8]) -> std::io::Result<()> {
        let mut p = self.lock();
        let Some(r) = self.current(&p, kind) else {
            drop(p);
            if at != 0 {
                return Err(std::io::Error::other("no such region"));
            }
            return self.replace(kind, bytes);
        };
        if at > r.len {
            return Err(std::io::Error::other("a write past its region"));
        }
        let len = at + bytes.len() as u64;
        if len <= r.capacity {
            self.write(&mut p, r.at + at, bytes)?;
            p.regions.insert(kind, Region { len, ..r });
            p.removed.retain(|&k| k != kind);
            return Ok(());
        }
        // (Moved: what it keeps, read back, then what's written.)
        let mut whole = self.read_region(&mut p, Region { len: at, ..r })?;
        whole.extend_from_slice(bytes);
        let capacity = round_up(2 * len).max(PAGE);
        let at = p.end;
        p.end = at + capacity;
        self.write(&mut p, at, &whole)?;
        p.regions.insert(kind, Region { at, len, capacity });
        p.removed.retain(|&k| k != kind);
        Ok(())
    }

    /// Region `kind` as this update has it (none if it removed it).
    fn current(&self, p: &Pending, kind: u32) -> Option<Region> {
        if let Some(r) = p.regions.get(&kind) {
            return Some(*r);
        }
        if p.removed.contains(&kind) {
            return None;
        }
        self.regions.get(&kind).copied()
    }

    /// `bytes` written into region `kind` at `at`, in place (within it).
    pub fn write_at(&self, kind: u32, at: u64, bytes: &[u8]) -> std::io::Result<()> {
        let mut p = self.lock();
        let r = self
            .current(&p, kind)
            .ok_or_else(|| std::io::Error::other("no such region"))?;
        if at + bytes.len() as u64 > r.len {
            return Err(std::io::Error::other("a write past its region"));
        }
        self.write(&mut p, r.at + at, bytes)
    }

    /// Region `kind` given up.
    pub fn remove(&self, kind: u32) {
        let mut p = self.lock();
        p.regions.remove(&kind);
        p.removed.push(kind);
    }

    /// Makes what is there no `.ilk`, until [`Ilk::commit`]: before the first
    /// write over what it describes (the image, the PDB, its own regions). A
    /// link cut short, or that fails, then leaves nothing for the next to
    /// trust: that one is a full link. (Of a fresh `.ilk`, nothing: the
    /// file it takes the place of isn't one, or isn't there.)
    pub fn begin(&self) -> std::io::Result<()> {
        if self.fresh {
            return Ok(());
        }
        let mut p = self.lock();
        for slot in [0, PAGE] {
            self.write(&mut p, slot, &[0; MAGIC.len()])?;
        }
        Ok(())
    }

    /// The update made the file's: the directory written after the new
    /// pages, then the other superblock, last. A fresh `.ilk` is written
    /// beside the old one and put in its place. (Once: the `Ilk` reads as
    /// it did, the last commit's, after it.)
    pub fn commit(&self) -> std::io::Result<()> {
        let mut p = std::mem::take(&mut *self.lock());
        let mut regions = self.regions.clone();
        for k in &p.removed {
            regions.remove(k);
        }
        for (k, r) in &p.regions {
            regions.insert(*k, *r);
        }
        let mut kinds: Vec<u32> = regions.keys().copied().collect();
        kinds.sort_unstable();
        let mut dir = Vec::with_capacity(4 + ENTRY * kinds.len());
        dir.extend_from_slice(&crate::n32(kinds.len()).to_le_bytes());
        for k in kinds {
            let r = regions[&k];
            dir.extend_from_slice(&k.to_le_bytes());
            for v in [r.at, r.len, r.capacity] {
                dir.extend_from_slice(&v.to_le_bytes());
            }
        }
        let dir_at = p.end;
        let next = self.generation + 1;
        let mut sb = Vec::with_capacity(SUPER);
        sb.extend_from_slice(MAGIC);
        for v in [next, dir_at, dir.len() as u64] {
            sb.extend_from_slice(&v.to_le_bytes());
        }
        sb.extend_from_slice(&check(&sb, &dir).to_le_bytes());
        let slot = next % 2 * PAGE;
        let mut f = match p.file.take() {
            Some(f) => f,
            None => open_for_writing(&self.target(), self.fresh)?,
        };
        f.seek(SeekFrom::Start(dir_at))?;
        f.write_all(&dir)?;
        f.flush()?;
        f.seek(SeekFrom::Start(slot))?;
        f.write_all(&sb)?;
        f.flush()?;
        drop(f);
        if self.fresh {
            std::fs::rename(self.target(), &self.path)?;
        }
        Ok(())
    }

    /// The file an update writes: the `.ilk`, or for a fresh one the file
    /// beside it.
    fn target(&self) -> PathBuf {
        if self.fresh {
            // (One name, whichever link's: one cut short leaves it to the
            // next to write over.)
            let mut name = self.path.file_name().unwrap_or_default().to_os_string();
            name.push("-new");
            self.path.with_file_name(name)
        } else {
            self.path.clone()
        }
    }

    /// Region `kind`'s length now (as this update has it).
    pub fn len(&self, kind: u32) -> Option<u64> {
        let p = self.lock();
        self.current(&p, kind).map(|r| r.len)
    }

    /// Region `kind`, to read and write as the file it once was.
    pub fn side(self: &Arc<Self>, kind: u32) -> Side {
        Side {
            ilk: Arc::clone(self),
            kind,
        }
    }

    /// Region `kind`, as last committed, as bytes that own their `Ilk`.
    pub fn view(self: &Arc<Self>, kind: u32) -> Option<View> {
        self.get(kind)?;
        Some(View {
            ilk: Arc::clone(self),
            kind,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `bytes` written at `at` (the file opened once, for writing: the
    /// `.ilk` itself, or for a fresh one the file beside it).
    fn write(&self, p: &mut Pending, at: u64, bytes: &[u8]) -> std::io::Result<()> {
        if p.file.is_none() {
            p.file = Some(open_for_writing(&self.target(), self.fresh)?);
        }
        let f = p.file.as_mut().expect("opened");
        f.seek(SeekFrom::Start(at))?;
        f.write_all(bytes)
    }

    /// Region `r`'s bytes, as written (by this update, or as committed).
    fn read_region(&self, p: &mut Pending, r: Region) -> std::io::Result<Vec<u8>> {
        use std::io::Read;
        let n = usize::try_from(r.len).unwrap_or(0);
        let mut out = vec![0u8; n];
        match p.file.as_mut() {
            Some(f) => {
                f.seek(SeekFrom::Start(r.at))?;
                f.read_exact(&mut out)?;
            }
            None => {
                let map = self
                    .map
                    .as_deref()
                    .ok_or_else(|| std::io::Error::other("no file"))?;
                let from = usize::try_from(r.at).unwrap_or(usize::MAX);
                out.copy_from_slice(
                    map.get(from..from + n)
                        .ok_or_else(|| std::io::Error::other("a region past the file"))?,
                );
            }
        }
        Ok(out)
    }
}

/// A region of an [`Ilk`], as last committed: its bytes, holding the
/// `Ilk` (its mapping) for as long as they're read.
pub struct View {
    ilk: Arc<Ilk>,
    kind: u32,
}

impl std::ops::Deref for View {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.ilk.get(self.kind).unwrap_or_default()
    }
}

/// One region of an [`Ilk`], read and written as a file of its own: what
/// each kind of state was before they were one file.
#[derive(Clone)]
pub struct Side {
    ilk: Arc<Ilk>,
    kind: u32,
}

impl Side {
    /// Its bytes as last committed, if it has any.
    pub fn read(&self) -> Option<View> {
        self.ilk.view(self.kind)
    }

    /// [`Side::read`], for a region to be read whole: each of its pages
    /// touched first, on every core at once. A cold file read through its
    /// mapping a fault at a time waits on the disk for each (on a disk far
    /// away, a gigabyte's in tens of seconds); so many at once, the disk's
    /// queue full. Read already (cached), a page's touch costs nanoseconds.
    pub fn read_whole(&self) -> Option<View> {
        let v = self.read()?;
        let bytes: &[u8] = &v;
        const PAGE: usize = 4096;
        let touched: Vec<u8> =
            turbonop_par::map_range(bytes.len().div_ceil(PAGE), 64, |i| bytes[i * PAGE]);
        std::hint::black_box(touched);
        Some(v)
    }

    /// Its bytes now `bytes`.
    pub fn write(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.ilk.replace(self.kind, bytes)
    }

    /// `bytes` written at `at`, in place (within it).
    pub fn write_at(&self, at: u64, bytes: &[u8]) -> std::io::Result<()> {
        self.ilk.write_at(self.kind, at, bytes)
    }

    /// Its bytes from `at` on now `bytes`.
    pub fn write_from(&self, at: u64, bytes: &[u8]) -> std::io::Result<()> {
        self.ilk.write_from(self.kind, at, bytes)
    }

    /// `bytes` added at its end.
    pub fn append(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.ilk.append(self.kind, bytes)
    }

    /// Given up: none.
    pub fn remove(&self) {
        self.ilk.remove(self.kind);
    }

    /// The region `kind` of the same file.
    pub fn sibling(&self, kind: u32) -> Side {
        Side {
            ilk: Arc::clone(&self.ilk),
            kind,
        }
    }

    /// Its size now, if it has any.
    pub fn size(&self) -> Option<u64> {
        self.ilk.len(self.kind)
    }
}

/// `path` opened to write regions into (and read moved ones back): a
/// fresh file emptied first, its superblocks' pages zero. An error if
/// another link is writing it.
fn open_for_writing(path: &Path, fresh: bool) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        /// `FILE_SHARE_READ` and `FILE_SHARE_DELETE`: not to write.
        const SHARE: u32 = 1 | 4;
        options.share_mode(SHARE);
    }
    let f = options.open(path)?;
    #[cfg(not(windows))]
    f.try_lock()?;
    // (Emptied once it's known to be this link's alone.)
    if fresh {
        f.set_len(0)?;
        f.set_len(2 * PAGE)?;
    }
    Ok(f)
}

/// The file at `path` (mapped, `map`: given up here) written afresh with
/// only its live `regions`, as generation `generation`.
fn compact(
    path: &Path,
    map: turbonop_mmap::Mmap,
    regions: &Map<u32, Region>,
    generation: u64,
) -> std::io::Result<()> {
    let mut fresh = Ilk::fresh(path);
    // (Its generation the old one's: the next commit's the one after.)
    fresh.generation = generation;
    let mut kinds: Vec<u32> = regions.keys().copied().collect();
    kinds.sort_unstable();
    for k in kinds {
        let r = regions[&k];
        let at = usize::try_from(r.at).map_err(std::io::Error::other)?;
        let len = usize::try_from(r.len).map_err(std::io::Error::other)?;
        let bytes = map
            .get(at..at + len)
            .ok_or_else(|| std::io::Error::other("a region past the file"))?;
        fresh.replace(k, bytes)?;
    }
    drop(map);
    fresh.commit()
}

/// The current superblock's directory (the one of the two with the higher
/// generation whose checksum is sound): each region, and the generation.
fn read_current(data: &[u8]) -> Option<(Map<u32, Region>, u64)> {
    let u64_at = |b: &[u8], at: usize| -> Option<u64> {
        Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
    };
    let range = |at: u64, len: u64| -> Option<&[u8]> {
        data.get(usize::try_from(at).ok()?..usize::try_from(at.checked_add(len)?).ok()?)
    };
    // (Its generation and directory.)
    let superblock = |slot: u64| -> Option<(u64, &[u8])> {
        let sb = range(slot * PAGE, SUPER as u64)?;
        let dir = range(u64_at(sb, 16)?, u64_at(sb, 24)?)?;
        if &sb[..8] != MAGIC || u64_at(sb, SUPER - 8)? != check(&sb[..SUPER - 8], dir) {
            return None;
        }
        Some((u64_at(sb, 8)?, dir))
    };
    let (generation, dir) = [superblock(0), superblock(1)]
        .into_iter()
        .flatten()
        .max_by_key(|s| s.0)?;
    let n = u32::from_le_bytes(dir.get(..4)?.try_into().ok()?) as usize;
    let mut regions = Map::default();
    for i in 0..n {
        let e = dir.get(4 + ENTRY * i..4 + ENTRY * (i + 1))?;
        let kind = u32::from_le_bytes(e[..4].try_into().ok()?);
        let r = Region {
            at: u64_at(e, 4)?,
            len: u64_at(e, 12)?,
            capacity: u64_at(e, 20)?,
        };
        range(r.at, r.len)?;
        if r.len > r.capacity {
            return None;
        }
        regions.insert(kind, r);
    }
    Some((regions, generation))
}

/// A superblock's checksum, of its other bytes and its directory's.
fn check(bytes: &[u8], directory: &[u8]) -> u64 {
    let id = crate::incremental::stable_id(&[bytes, directory]);
    u64::try_from(id & u128::from(u64::MAX)).expect("masked")
}

/// `n` rounded up to a page.
fn round_up(n: u64) -> u64 {
    n.div_ceil(PAGE) * PAGE
}

/// (Tests': the region of the `.ilk` at `path` that its extension names
/// (`.hashes`, `.globals`, `.gsi`, `.tsh`, `.refs`, `.syms`; else the
/// state), to read.)
#[cfg(test)]
pub(crate) fn read_side(path: &Path) -> Side {
    Arc::new(Ilk::open(path)).side(test_kind(path))
}

/// (Tests': [`read_side`], to write: committed once given up.)
#[cfg(test)]
pub(crate) fn write_side(path: &Path) -> Side {
    let mut ilk = Ilk::open(path);
    ilk.commit_on_drop = true;
    Arc::new(ilk).side(test_kind(path))
}

/// (Tests': the region at `path` ([`read_side`]) one byte shorter.)
#[cfg(test)]
pub(crate) fn truncate_side(path: &Path) {
    let r = read_side(path);
    let mut data = r.read().expect("a region").to_vec();
    drop(r);
    data.pop();
    write_side(path).write(&data).expect("written");
}

#[cfg(test)]
fn test_kind(path: &Path) -> u32 {
    match path.extension().and_then(|e| e.to_str()) {
        Some("hashes") => kind::HASHES,
        Some("globals") => kind::GLOBALS,
        Some("gsi") => kind::GSI,
        Some("tsh") => kind::SERVERS,
        Some("refs") => kind::REFERENCES,
        Some("syms") => kind::SYMBOLS,
        Some("pch") => kind::PCH,
        _ => kind::STATE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("turbonop-ilk-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Regions written afresh read back; an update replaces, appends (in its
    /// pages, and past them: moved), writes in place and removes, and only
    /// its commit makes them the file's: before it, the last commit's are.
    #[test]
    fn regions_read_back_as_committed() {
        let d = dir("regions");
        let path = d.join("p.ilk");
        let ilk = Ilk::fresh(&path);
        ilk.replace(kind::STATE, b"state one").unwrap();
        ilk.replace(kind::SYMBOLS, &[7u8; 5000]).unwrap();
        ilk.commit().unwrap();

        let ilk = Ilk::open(&path);
        assert_eq!(ilk.get(kind::STATE), Some(&b"state one"[..]));
        assert_eq!(ilk.get(kind::SYMBOLS), Some(&[7u8; 5000][..]));
        assert_eq!(ilk.get(kind::GSI), None);
        ilk.write_at(kind::STATE, 6, b"ONE").unwrap();
        ilk.append(kind::STATE, b", more").unwrap();
        ilk.append(kind::SYMBOLS, &[8u8; 10_000]).unwrap();
        ilk.replace(kind::GSI, b"gsi").unwrap();
        ilk.remove(kind::PCH);
        // (Not committed: a reader sees the last commit's, but for what was
        // written in place.)
        let before = Ilk::open(&path);
        assert_eq!(before.get(kind::STATE), Some(&b"state ONE"[..]));
        assert_eq!(before.get(kind::GSI), None);
        drop(before);
        ilk.commit().unwrap();
        drop(ilk);

        let ilk = Ilk::open(&path);
        assert_eq!(ilk.get(kind::STATE), Some(&b"state ONE, more"[..]));
        let mut syms = vec![7u8; 5000];
        syms.extend([8u8; 10_000]);
        assert_eq!(ilk.get(kind::SYMBOLS), Some(&syms[..]));
        assert_eq!(ilk.get(kind::GSI), Some(&b"gsi"[..]));
        ilk.remove(kind::GSI);
        ilk.commit().unwrap();
        drop(ilk);
        let ilk = Ilk::open(&path);
        assert_eq!(ilk.get(kind::GSI), None);
        assert_eq!(ilk.get(kind::STATE), Some(&b"state ONE, more"[..]));
        drop(ilk);

        // A damaged file is an empty one.
        std::fs::write(&path, b"not an ilk").unwrap();
        assert_eq!(Ilk::open(&path).get(kind::STATE), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Once an update has begun, there is no `.ilk` to read until it is
    /// committed, all of it then.
    #[test]
    fn an_update_begun_is_trusted_once_committed() {
        let d = dir("begun");
        let path = d.join("p.ilk");
        let ilk = Ilk::open(&path);
        ilk.begin().unwrap();
        ilk.replace(kind::STATE, b"state one").unwrap();
        ilk.replace(kind::GSI, b"gsi").unwrap();
        ilk.commit().unwrap();
        drop(ilk);
        for state in [b"state two", b"state 333"] {
            let ilk = Ilk::open(&path);
            assert_eq!(ilk.get(kind::GSI), Some(&b"gsi"[..]));
            ilk.begin().unwrap();
            ilk.write_at(kind::STATE, 0, state).unwrap();
            assert!(!Ilk::open(&path).has(kind::GSI));
            ilk.commit().unwrap();
            drop(ilk);
            assert_eq!(Ilk::open(&path).get(kind::STATE), Some(&state[..]));
        }
        let ilk = Ilk::open(&path);
        ilk.begin().unwrap();
        drop(ilk);
        assert!(!Ilk::open(&path).has(kind::STATE));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A directory that isn't the one written stands for no state.
    #[test]
    fn a_damaged_directory_is_not_believed() {
        let d = dir("damaged");
        let path = d.join("p.ilk");
        let ilk = Ilk::fresh(&path);
        ilk.replace(kind::STATE, b"the state").unwrap();
        ilk.commit().unwrap();
        drop(ilk);
        let whole = std::fs::read(&path).unwrap();
        // (The directory is last: its region's place, a byte of it.)
        let mut damaged = whole.clone();
        let at = damaged.len() - ENTRY + 4;
        damaged[at + 1] ^= 1;
        std::fs::write(&path, damaged).unwrap();
        assert!(!Ilk::open(&path).has(kind::STATE));
        std::fs::write(&path, whole).unwrap();
        assert!(Ilk::open(&path).has(kind::STATE));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Two links of one output don't write one `.ilk`: the second's writes
    /// fail, an update's and a new one's.
    #[test]
    fn one_link_writes_at_a_time() {
        let d = dir("two-links");
        let path = d.join("p.ilk");
        let (one, two) = (Ilk::fresh(&path), Ilk::fresh(&path));
        one.replace(kind::STATE, b"one").unwrap();
        assert!(two.replace(kind::STATE, b"two").is_err());
        one.commit().unwrap();
        let (one, two) = (Ilk::open(&path), Ilk::open(&path));
        one.begin().unwrap();
        assert!(two.begin().is_err());
        one.write_at(kind::STATE, 0, b"ONE").unwrap();
        one.commit().unwrap();
        assert_eq!(Ilk::open(&path).get(kind::STATE), Some(&b"ONE"[..]));
        drop((one, two));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// An update cut short before its superblock leaves the last commit's
    /// file: its new pages and directory written, the old superblock
    /// current.
    #[test]
    fn an_update_cut_short_leaves_the_last_commit() {
        let d = dir("cut");
        let path = d.join("p.ilk");
        let ilk = Ilk::fresh(&path);
        ilk.replace(kind::STATE, b"first").unwrap();
        ilk.commit().unwrap();
        let ilk = Ilk::open(&path);
        ilk.replace(kind::STATE, b"second").unwrap();
        // (Dropped: its pages written, never committed.)
        drop(ilk);
        assert_eq!(Ilk::open(&path).get(kind::STATE), Some(&b"first"[..]));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A file mostly of pages given up is compacted when opened: its
    /// regions as they were, its file smaller.
    #[test]
    fn a_file_mostly_given_up_is_compacted() {
        let d = dir("compact");
        let path = d.join("p.ilk");
        let ilk = Ilk::fresh(&path);
        ilk.replace(kind::STATE, &[1u8; 40_000]).unwrap();
        ilk.commit().unwrap();
        for i in 2..6u8 {
            let ilk = Ilk::open(&path);
            ilk.replace(kind::STATE, &[i; 40_000]).unwrap();
            ilk.replace(kind::GSI, &[i; 100]).unwrap();
            ilk.commit().unwrap();
        }
        let ilk = Ilk::open(&path);
        assert_eq!(ilk.get(kind::STATE), Some(&[5u8; 40_000][..]));
        assert_eq!(ilk.get(kind::GSI), Some(&[5u8; 100][..]));
        assert!(std::fs::metadata(&path).unwrap().len() < 150_000);
        // (And updated as any other.)
        ilk.append(kind::GSI, b"more").unwrap();
        ilk.commit().unwrap();
        drop(ilk);
        let ilk = Ilk::open(&path);
        assert_eq!(ilk.len(kind::GSI), Some(104));
        drop(ilk);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
