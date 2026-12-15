//! The state of the PDB's globals and publics: each module's records, and the
//! ones modules share, with how many do.

use super::region::{PdbKey, Reader, side_contents, side_header};
use crate::identity::ContentHash;
use crate::ilk::Side;
use std::path::Path;
use turbonop_hash::Map;
use turbonop_pdb_write::dbi::ModuleId;

/// The GSI side file's first bytes (and its format's version).
const GSI_MAGIC: &[u8; 8] = b"TNGSI004";

/// Where the last PDB's global and public records are in its symbol
/// record stream, so that a relink updates its tables rather than making
/// them afresh (`<pdb>.gsi`, keyed by the PDB's GUID and age).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GsiState {
    /// The symbol record stream's length.
    pub records_len: u32,
    /// How many of its bytes are records a table refers to (the rest dead:
    /// replaced records').
    pub live: u64,
    /// The publics' hash (see [`publics_hash`]), and their records' bytes.
    pub publics: ContentHash,
    pub publics_bytes: u32,
    /// Each module's records, by its key (name, NUL, object name).
    pub modules: GsiModules,
    /// The records kept once (see `turbonop_pdb_write::gsi::deduplicated`),
    /// by their bytes' hash: where, how long, and how many modules have one.
    pub shared: GsiShared,
}

/// A GSI state's base as written in the `.ilk`, read where it is (clang's
/// is tens of megabytes: decoding it was a patch's longest wait): each
/// module's record's place (in its keys' order), and its records kept
/// once (by hash, 28 bytes each).
struct GsiBase {
    view: crate::ilk::View,
    modules: Vec<u32>,
    /// Each module's key and number, read with its place (in the
    /// background, where the state is read ahead).
    keys: Vec<(Box<[u8]>, ModuleId)>,
    shared_at: usize,
    shared_n: usize,
}

impl std::fmt::Debug for GsiBase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GsiBase")
            .field("modules", &self.modules.len())
            .field("shared", &self.shared_n)
            .finish()
    }
}

impl GsiBase {
    /// Module `i`'s key and number (its lists not read).
    fn module_index(&self, i: usize) -> Option<(Vec<u8>, ModuleId)> {
        let (k, n) = self.keys.get(i)?;
        Some((k.to_vec(), *n))
    }

    fn module_at(&self, i: usize) -> Option<(Vec<u8>, ModuleGsi)> {
        let mut r = Reader {
            data: self.view.get(self.modules[i] as usize..)?,
        };
        read_module(&mut r)
    }

    fn module_key(&self, i: usize) -> Option<&[u8]> {
        self.keys.get(i).map(|k| &*k.0)
    }

    fn find_module(&self, key: &[u8]) -> Option<usize> {
        let (mut lo, mut hi) = (0, self.modules.len());
        while lo < hi {
            let mid = usize::midpoint(lo, hi);
            match self.module_key(mid)?.cmp(key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    fn shared_at(&self, i: usize) -> Option<(ContentHash, SharedRecord)> {
        let at = self.shared_at + 28 * i;
        read_shared(&mut Reader {
            data: self.view.get(at..at + 28)?,
        })
    }

    fn find_shared(&self, h: ContentHash) -> Option<SharedRecord> {
        let (mut lo, mut hi) = (0, self.shared_n);
        while lo < hi {
            let mid = usize::midpoint(lo, hi);
            let (k, r) = self.shared_at(mid)?;
            match k.cmp(&h) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(r),
            }
        }
        None
    }
}

/// The modules of a [`GsiState`]: its base's, read where they are, and
/// those changed since (`None`: removed).
#[derive(Clone, Debug, Default)]
pub struct GsiModules {
    base: Option<std::sync::Arc<GsiBase>>,
    changed: Map<Vec<u8>, Option<ModuleGsi>>,
}

impl GsiModules {
    pub fn get(&self, key: &[u8]) -> Option<ModuleGsi> {
        if let Some(m) = self.changed.get(key) {
            return m.clone();
        }
        let b = self.base.as_ref()?;
        b.module_at(b.find_module(key)?).map(|x| x.1)
    }

    /// Whether `key` has records (searched, not read).
    pub fn contains_key(&self, key: &[u8]) -> bool {
        match self.changed.get(key) {
            Some(m) => m.is_some(),
            None => self
                .base
                .as_ref()
                .and_then(|b| b.find_module(key))
                .is_some(),
        }
    }

    /// Sets `key`'s records; the ones it had, if it had any.
    pub fn insert(&mut self, key: Vec<u8>, m: ModuleGsi) -> Option<ModuleGsi> {
        let old = self.get(&key);
        self.changed.insert(key, Some(m));
        old
    }

    pub fn remove(&mut self, key: &[u8]) -> Option<ModuleGsi> {
        let old = self.get(key);
        if old.is_some() {
            self.changed.insert(key.to_vec(), None);
        }
        old
    }

    /// Every module's key.
    pub fn keys(&self) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = self
            .base
            .iter()
            .flat_map(|b| (0..b.modules.len()).filter_map(|i| b.module_key(i)))
            .filter(|k| !self.changed.contains_key(*k))
            .map(<[u8]>::to_vec)
            .collect();
        out.extend(
            self.changed
                .iter()
                .filter(|(_, m)| m.is_some())
                .map(|(k, _)| k.clone()),
        );
        out
    }

    /// Every module's key and number.
    pub fn indices(&self) -> Vec<(Vec<u8>, ModuleId)> {
        let mut out: Vec<(Vec<u8>, ModuleId)> = self
            .base
            .iter()
            .flat_map(|b| (0..b.modules.len()).filter_map(|i| b.module_index(i)))
            .filter(|(k, _)| !self.changed.contains_key(k))
            .collect();
        out.extend(
            self.changed
                .iter()
                .filter_map(|(k, m)| m.as_ref().map(|m| (k.clone(), m.index))),
        );
        out
    }

    /// Every module, by key, sorted.
    pub fn all(&self) -> Vec<(Vec<u8>, ModuleGsi)> {
        let mut out: Vec<(Vec<u8>, ModuleGsi)> = self
            .base
            .iter()
            .flat_map(|b| (0..b.modules.len()).filter_map(|i| b.module_at(i)))
            .filter(|(k, _)| !self.changed.contains_key(k))
            .collect();
        out.extend(
            self.changed
                .iter()
                .filter_map(|(k, m)| m.clone().map(|m| (k.clone(), m))),
        );
        out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// The records kept once of a [`GsiState`]: its base's, read where they
/// are, and those changed since (`None`: removed).
#[derive(Clone, Debug, Default)]
pub struct GsiShared {
    base: Option<std::sync::Arc<GsiBase>>,
    changed: Map<ContentHash, Option<SharedRecord>>,
}

impl GsiShared {
    pub fn get(&self, h: &ContentHash) -> Option<SharedRecord> {
        if let Some(r) = self.changed.get(h) {
            return *r;
        }
        self.base.as_ref()?.find_shared(*h)
    }

    /// `h`'s record, to change (copied from the base first).
    pub fn get_mut(&mut self, h: &ContentHash) -> Option<&mut SharedRecord> {
        if !self.changed.contains_key(h) {
            let r = self.base.as_ref()?.find_shared(*h)?;
            self.changed.insert(*h, Some(r));
        }
        self.changed.get_mut(h)?.as_mut()
    }

    pub fn insert(&mut self, h: ContentHash, r: SharedRecord) {
        self.changed.insert(h, Some(r));
    }

    pub fn remove(&mut self, h: &ContentHash) {
        self.changed.insert(*h, None);
    }

    /// Every record, by hash, sorted.
    pub fn all(&self) -> Vec<(ContentHash, SharedRecord)> {
        let mut out: Vec<(ContentHash, SharedRecord)> = self
            .base
            .iter()
            .flat_map(|b| (0..b.shared_n).filter_map(|i| b.shared_at(i)))
            .filter(|(h, _)| !self.changed.contains_key(h))
            .collect();
        out.extend(self.changed.iter().filter_map(|(h, r)| r.map(|r| (*h, r))));
        out.sort_unstable_by_key(|x| x.0);
        out
    }

    /// Each record's length.
    pub fn lens(&self) -> impl Iterator<Item = u32> {
        self.all().into_iter().map(|x| x.1.len)
    }

    /// Adds `h`'s record, or one more module's of it (its count).
    pub fn add_one(&mut self, h: ContentHash, r: SharedRecord) {
        match self.get_mut(&h) {
            Some(e) => e.count += 1,
            None => self.insert(h, SharedRecord { count: 1, ..r }),
        }
    }
}

impl PartialEq for GsiModules {
    fn eq(&self, other: &GsiModules) -> bool {
        self.all() == other.all()
    }
}

impl Eq for GsiModules {}

impl PartialEq for GsiShared {
    fn eq(&self, other: &GsiShared) -> bool {
        self.all() == other.all()
    }
}

impl Eq for GsiShared {}

/// A module's global records (see [`GsiState`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleGsi {
    /// Its number (its references' module is it plus one).
    pub index: ModuleId,
    /// Its records of its own: each one's offset and length.
    pub own: Vec<(u32, u32)>,
    /// Its records kept once, by their bytes' hash.
    pub shared: Vec<ContentHash>,
}

/// A record kept once (see [`GsiState::shared`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedRecord {
    pub offset: u32,
    pub len: u32,
    pub count: u32,
}

impl GsiState {
    /// Whether its dead bytes are no more than its live ones (else its
    /// tables are better made afresh: the garbage collected).
    pub fn worth_updating(&self) -> bool {
        u64::from(self.records_len).saturating_sub(self.live) <= self.live
    }
}

/// The hash of `publics` (each one's name, flags, section and offset), in
/// any order: the sum of each one's ([`public_id`]). (A full link lists
/// them in the image's order, a relink the last PDB's; the same publics
/// are the same hash, and a relink's change to them changes it by the
/// hashes of those changed alone.) Summed by stretches on every core.
pub fn publics_hash(publics: &[turbonop_pdb_write::gsi::Public]) -> ContentHash {
    const STRETCH: usize = 1 << 15;
    let parts: Vec<ContentHash> =
        turbonop_par::map_range(publics.len().div_ceil(STRETCH), 1, |k| {
            let list = &publics[k * STRETCH..((k + 1) * STRETCH).min(publics.len())];
            list.iter()
                .fold(ContentHash::NONE, |sum, p| sum.with(public_id(p)))
        });
    parts.iter().fold(ContentHash::NONE, |a, &b| a.with(b))
}

/// One public's hash, a term of [`publics_hash`]'s sum.
pub fn public_id(p: &turbonop_pdb_write::gsi::Public) -> ContentHash {
    let mut place = [0u8; 10];
    place[..4].copy_from_slice(&p.flags.to_le_bytes());
    place[4..6].copy_from_slice(&p.segment.to_le_bytes());
    place[6..].copy_from_slice(&p.offset.to_le_bytes());
    ContentHash::of(&[&p.name, &place])
}

/// The GSI state in `side`, if it is the PDB at `pdb`'s (its GUID and age
/// read from it): for a relink, read ahead.
pub fn load_gsi_beside(pdb: &Path, side: &Side) -> Option<(PdbKey, GsiState)> {
    let map = turbonop_mmap::Mmap::open(pdb).ok()?;
    let p = turbonop_pdb::Pdb::parse(&map).ok()?;
    let key = PdbKey {
        guid: p.info().guid(),
        age: p.info().age(),
    };
    drop(p);
    drop(map);
    Some((key, load_gsi(side, key)?))
}

/// Writes the GSI state of the PDB `key` to `path`.
pub fn save_gsi(side: &Side, key: PdbKey, g: &GsiState) -> std::io::Result<()> {
    // (Modules by key, records kept once by hash: read where they are,
    // each found by a search.)
    let modules = g.modules.all();
    let shared = g.shared.all();
    let size = 128
        + modules
            .iter()
            .map(|(k, m)| 16 + k.len() + 8 * m.own.len() + 16 * m.shared.len())
            .sum::<usize>()
        + 28 * shared.len();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&gsi_header(key, g, 0));
    out.extend_from_slice(&crate::n32(modules.len()).to_le_bytes());
    for (key, m) in &modules {
        put_module(&mut out, key, m);
    }
    out.extend_from_slice(&crate::n32(shared.len()).to_le_bytes());
    for (h, r) in &shared {
        put_shared(&mut out, *h, r);
    }
    let base_end = out.len() as u64;
    out[..GSI_HEAD].copy_from_slice(&gsi_header(key, g, base_end));
    side.write(&out)
}

/// The GSI file's header: the side header, the state's counts, and where
/// its base ends (its log of changes after).
const GSI_HEAD: usize = 28 + 4 + 8 + 16 + 4 + 8;

fn gsi_header(key: PdbKey, g: &GsiState, base_end: u64) -> [u8; GSI_HEAD] {
    let mut h = [0u8; GSI_HEAD];
    h[..28].copy_from_slice(&side_header(GSI_MAGIC, key));
    h[28..32].copy_from_slice(&g.records_len.to_le_bytes());
    h[32..40].copy_from_slice(&g.live.to_le_bytes());
    h[40..56].copy_from_slice(&g.publics.to_le_bytes());
    h[56..60].copy_from_slice(&g.publics_bytes.to_le_bytes());
    h[60..68].copy_from_slice(&base_end.to_le_bytes());
    h
}

fn put_module(out: &mut Vec<u8>, key: &[u8], m: &ModuleGsi) {
    out.extend_from_slice(&crate::n32(key.len()).to_le_bytes());
    out.extend_from_slice(key);
    out.extend_from_slice(&u32::from(m.index.raw()).to_le_bytes());
    out.extend_from_slice(&crate::n32(m.own.len()).to_le_bytes());
    for &(o, n) in &m.own {
        out.extend_from_slice(&o.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
    }
    out.extend_from_slice(&crate::n32(m.shared.len()).to_le_bytes());
    for h in &m.shared {
        out.extend_from_slice(&h.to_le_bytes());
    }
}

fn put_shared(out: &mut Vec<u8>, h: ContentHash, r: &SharedRecord) {
    out.extend_from_slice(&h.to_le_bytes());
    for v in [r.offset, r.len, r.count] {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn read_module(r: &mut Reader<'_>) -> Option<(Vec<u8>, ModuleGsi)> {
    let key = r.bytes()?.to_vec();
    let index = ModuleId::from_raw(u16::try_from(r.u32()?).ok()?);
    let mut m = ModuleGsi {
        index,
        ..ModuleGsi::default()
    };
    for _ in 0..r.u32()? {
        m.own.push((r.u32()?, r.u32()?));
    }
    for _ in 0..r.u32()? {
        m.shared.push(r.identity()?);
    }
    Some((key, m))
}

fn read_shared(r: &mut Reader<'_>) -> Option<(ContentHash, SharedRecord)> {
    let h = r.identity()?;
    Some((
        h,
        SharedRecord {
            offset: r.u32()?,
            len: r.u32()?,
            count: r.u32()?,
        },
    ))
}

/// Writes the GSI state of the PDB `key` to `path` as changes to the file
/// there, if it is of the PDB `last` (else whole): the modules `modules`
/// and the records kept once `shared` (each as `g` has it now, or gone),
/// appended to its log. Past a log as long as its base, written whole.
/// The header cleared first and written last.
pub fn save_gsi_changes(
    side: &Side,
    last: PdbKey,
    key: PdbKey,
    g: &GsiState,
    modules: &[Vec<u8>],
    shared: &[ContentHash],
) -> std::io::Result<()> {
    let whole = || save_gsi(side, key, g);
    let Some(base_end) = side.read().and_then(|d| {
        let head = d.get(..GSI_HEAD)?;
        (head[..28] == side_header(GSI_MAGIC, last))
            .then(|| u64::from_le_bytes(head[60..68].try_into().expect("8")))
    }) else {
        return whole();
    };
    let len = side.size().unwrap_or(u64::MAX);
    if base_end < GSI_HEAD as u64 || len > 2 * base_end {
        return whole();
    }
    let mut out = Vec::new();
    for k in modules {
        out.push(1);
        match g.modules.get(k) {
            Some(m) => {
                out.push(1);
                put_module(&mut out, k, &m);
            }
            None => {
                out.push(0);
                out.extend_from_slice(&crate::n32(k.len()).to_le_bytes());
                out.extend_from_slice(k);
            }
        }
    }
    for h in shared {
        out.push(2);
        match g.shared.get(h) {
            Some(r) => {
                out.push(1);
                put_shared(&mut out, *h, &r);
            }
            None => {
                out.push(0);
                out.extend_from_slice(&h.to_le_bytes());
            }
        }
    }
    side.write_at(0, &[0u8; GSI_HEAD])?;
    side.append(&out)?;
    side.write_at(0, &gsi_header(key, g, base_end))
}

/// The GSI state at `path` of the PDB `key`; `None` if it is another
/// PDB's (or none, or damaged).
pub fn load_gsi(side: &Side, key: PdbKey) -> Option<GsiState> {
    let view = side.read_whole()?;
    let start = side_contents(&view, GSI_MAGIC, key)?.as_ptr() as usize - view.as_ptr() as usize;
    let mut r = Reader {
        data: view.get(start..)?,
    };
    let at = |r: &Reader<'_>| view.len() - r.data.len();
    let mut g = GsiState {
        records_len: r.u32()?,
        live: r.u64()?,
        publics: r.identity()?,
        publics_bytes: r.u32()?,
        ..GsiState::default()
    };
    let _base_end = r.u64()?;
    // (The base's modules: where each one's record is, its lists skipped;
    // its records kept once: where they start.)
    let n = r.count(16)?;
    let mut modules = Vec::with_capacity(n);
    let mut keys = Vec::with_capacity(n);
    for _ in 0..n {
        modules.push(u32::try_from(at(&r)).ok()?);
        let key: Box<[u8]> = r.bytes()?.into();
        let module = ModuleId::from_raw(u16::try_from(r.u32()?).ok()?);
        keys.push((key, module));
        let own = r.u32()? as usize;
        r.data = r.data.get(8 * own..)?;
        let shared = r.u32()? as usize;
        r.data = r.data.get(16 * shared..)?;
    }
    let shared_n = r.u32()? as usize;
    let shared_at = at(&r);
    r.data = r.data.get(28 * shared_n..)?;
    let log = r.data.to_vec();
    let base = std::sync::Arc::new(GsiBase {
        view,
        modules,
        keys,
        shared_at,
        shared_n,
    });
    g.modules.base = Some(base.clone());
    g.shared.base = Some(base);
    let mut r = Reader { data: &log };
    // (The log: each change, in order.)
    while let Some((&tag, rest)) = r.data.split_first() {
        r.data = rest;
        let (&present, rest) = r.data.split_first()?;
        r.data = rest;
        match (tag, present) {
            (1, 1) => {
                let (k, m) = read_module(&mut r)?;
                g.modules.insert(k, m);
            }
            (1, _) => {
                let k = r.bytes()?.to_vec();
                g.modules.remove(&k);
            }
            (2, 1) => {
                let (h, x) = read_shared(&mut r)?;
                g.shared.insert(h, x);
            }
            (2, _) => {
                let h = r.identity()?;
                g.shared.remove(&h);
            }
            _ => return None,
        }
    }
    Some(g)
}

#[cfg(test)]
mod tests {
    use super::super::tests::side_dir;
    use super::*;
    use crate::identity::numbered::hash;

    /// The GSI state reads back as written, only as the PDB's it is.
    #[test]
    fn a_gsi_state_reads_back_as_written() {
        let dir = side_dir("gsi");
        let path = dir.join("p.gsi");
        let key = |age| PdbKey { guid: [3; 16], age };
        let mut g = GsiState {
            records_len: 1000,
            live: 900,
            publics: hash(77),
            publics_bytes: 300,
            ..GsiState::default()
        };
        g.modules.insert(
            b"a.obj\0a.obj".to_vec(),
            ModuleGsi {
                index: ModuleId::new(3),
                own: vec![(300, 20), (320, 24)],
                shared: vec![hash(5), hash(6)],
            },
        );
        g.shared.insert(
            hash(5),
            SharedRecord {
                offset: 344,
                len: 16,
                count: 2,
            },
        );
        save_gsi(&crate::ilk::write_side(&path), key(2), &g).unwrap();
        assert_eq!(load_gsi(&crate::ilk::read_side(&path), key(2)), Some(g));
        assert_eq!(load_gsi(&crate::ilk::read_side(&path), key(1)), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A GSI state's changes appended to its file read back as the state
    /// changed so (a module and a record kept once changed, others gone).
    #[test]
    fn a_gsi_states_changes_read_back() {
        let dir = side_dir("gsilog");
        let path = dir.join("p.gsi");
        let key = |age| PdbKey { guid: [4; 16], age };
        let module = |index, own: Vec<(u32, u32)>, shared: Vec<ContentHash>| ModuleGsi {
            index: ModuleId::new(index),
            own,
            shared,
        };
        let record = |offset, count| SharedRecord {
            offset,
            len: 8,
            count,
        };
        let mut g = GsiState {
            records_len: 100,
            live: 90,
            publics: hash(1),
            publics_bytes: 20,
            ..GsiState::default()
        };
        g.modules
            .insert(b"a".to_vec(), module(0, vec![(20, 8)], vec![hash(7)]));
        g.modules.insert(
            b"b".to_vec(),
            module(1, vec![(28, 8)], vec![hash(7), hash(9)]),
        );
        g.shared.insert(hash(7), record(36, 2));
        g.shared.insert(hash(9), record(44, 1));
        save_gsi(&crate::ilk::write_side(&path), key(1), &g).unwrap();
        assert_eq!(
            load_gsi(&crate::ilk::read_side(&path), key(1)),
            Some(g.clone())
        );
        // Module b changed: no more 9, its own record moved.
        g.modules
            .insert(b"b".to_vec(), module(1, vec![(100, 8)], vec![hash(7)]));
        g.shared.remove(&hash(9));
        g.modules.remove(b"a".as_slice());
        g.shared.insert(hash(7), record(36, 1));
        g.records_len = 108;
        save_gsi_changes(
            &crate::ilk::write_side(&path),
            key(1),
            key(2),
            &g,
            &[b"a".to_vec(), b"b".to_vec()],
            &[hash(7), hash(9)],
        )
        .unwrap();
        assert_eq!(
            load_gsi(&crate::ilk::read_side(&path), key(2)),
            Some(g.clone())
        );
        assert_eq!(load_gsi(&crate::ilk::read_side(&path), key(1)), None);
        // (Of another PDB than the one named: written whole.)
        save_gsi_changes(&crate::ilk::write_side(&path), key(9), key(3), &g, &[], &[]).unwrap();
        assert_eq!(load_gsi(&crate::ilk::read_side(&path), key(3)), Some(g));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
