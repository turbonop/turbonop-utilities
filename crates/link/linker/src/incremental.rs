//! The incremental layout's state (`<output>.ilk`, turbonop-link's own
//! format): where the last link placed each contribution, and its room;
//! the stubs' numbers; and the sections. And what a relink pinned to it
//! would do (docs/turbonop-link-incremental.md, "Two relinks"): which
//! contributions stay in place, grow into their room, or overflow, and why
//! it would fall back to a full link.
//!
//! A contribution is known across links by its identity: its file's name,
//! its section's name and COMDAT symbol (a function's, for code compiled
//! `/Gy`), and its ordinal among the file's sections alike in both; a
//! chunk the linker makes, by its group and ordinal there. Not by file or
//! section index, which an edit renumbers.

use crate::ilk::Side;
use std::path::Path;

use turbonop_hash::Map;

use crate::layout::{ChunkKind, Layout};
use crate::resolve::{FileKind, Resolved};

/// The state file's first bytes (and its format's version).
const MAGIC: &[u8; 8] = b"TNILK019";

/// A precompiled header's object in the state (see [`State::pch`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PchObject {
    /// Its `.debug$P`'s signature (its `LF_ENDPRECOMP`'s).
    pub signature: u32,
    /// Its file's name: a path, or a library member's `library(member)`.
    pub path: String,
    /// A library member's library (its place among the state's) and its
    /// place among the library's members of its name.
    pub member: Option<(u32, u32)>,
}

/// One contribution's place in the last link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub rva: u32,
    pub size: u32,
    /// The room after it (see [`Layout::slack`]).
    pub room: u32,
}

/// An output section in the last link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionState {
    pub name: Vec<u8>,
    pub characteristics: u32,
    pub rva: u32,
    pub virtual_size: u32,
    pub file_offset: u32,
    pub raw_size: u32,
}

/// Each contribution's place, by identity: sorted by identity (one each).
/// A full link's, made; a loaded state's, read where it is in the `.ilk`
/// (700,000 of them on clang: decoding them was most of a patch's state
/// read), places set since in a map beside them; added or removed, made.
#[derive(Clone, Default)]
pub struct Places(PlacesData);

#[derive(Clone)]
enum PlacesData {
    Made(Vec<(Id, Place)>),
    /// The `n` places at `at` in `view` (each [`PLACE_BYTES`]), and those
    /// set since, by index; those added (`extra`, sorted: by index, `n` on)
    /// and those of the `n` removed (`gone`), kept apart (the state's
    /// overlay, see [`encode_overlay`]).
    Read {
        view: std::sync::Arc<crate::ilk::View>,
        at: usize,
        n: usize,
        set: Map<usize, Place>,
        extra: Vec<(Id, Place)>,
        gone: turbonop_hash::Set<usize>,
    },
}

impl Default for PlacesData {
    fn default() -> PlacesData {
        PlacesData::Made(Vec::new())
    }
}

impl std::fmt::Debug for Places {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl PartialEq for Places {
    fn eq(&self, other: &Places) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl Eq for Places {}

impl Places {
    /// The places, sorted (and each identity's first kept).
    pub fn new(v: Vec<(Id, Place)>) -> Places {
        // (The identities are hashes, spread evenly: put in 256 parts by
        // their top bytes, in order, each part sorted on its own, stably,
        // on every core; the parts then in order. No merges, whose last
        // ones are a core's alone: on chrome.dll's 14 million, most of 7 s.)
        const PARTS: usize = 256;
        let mut parts: Vec<Vec<(Id, Place)>> = (0..PARTS)
            .map(|_| Vec::with_capacity(v.len() / PARTS + v.len() / PARTS / 8 + 16))
            .collect();
        for p in v {
            parts[(p.0 >> 120) as usize].push(p);
        }
        turbonop_par::for_each_chunk_mut(&mut parts, 1, |ps| {
            for part in ps.iter_mut() {
                part.sort_by_key(|p| p.0);
            }
        });
        let mut v = parts.concat();
        v.dedup_by_key(|p| p.0);
        Places(PlacesData::Made(v))
    }

    /// The `n` places written at `at` in `view` (sorted, as written).
    fn read(view: std::sync::Arc<crate::ilk::View>, at: usize, n: usize) -> Places {
        Places(PlacesData::Read {
            view,
            at,
            n,
            set: Map::default(),
            extra: Vec::new(),
            gone: turbonop_hash::Set::default(),
        })
    }

    pub fn len(&self) -> usize {
        match &self.0 {
            PlacesData::Made(v) => v.len(),
            PlacesData::Read { n, extra, gone, .. } => n - gone.len() + extra.len(),
        }
    }

    /// How many places the file (or the list made) has, by index: those
    /// added since are past them.
    fn base_len(&self) -> usize {
        match &self.0 {
            PlacesData::Made(v) => v.len(),
            PlacesData::Read { n, .. } => *n,
        }
    }

    fn extras(&self) -> &[(Id, Place)] {
        match &self.0 {
            PlacesData::Made(_) => &[],
            PlacesData::Read { extra, .. } => extra,
        }
    }

    fn is_gone(&self, i: usize) -> bool {
        match &self.0 {
            PlacesData::Made(_) => false,
            PlacesData::Read { gone, .. } => gone.contains(&i),
        }
    }

    /// Whether place `i` (by index) is one of the file's, written where it
    /// is (see [`update_records`]); not one added since (the overlay's).
    pub fn in_file(&self, i: usize) -> bool {
        matches!(&self.0, PlacesData::Read { n, .. } if i < *n)
    }

    /// The overlay's places: those added since the file's, and those of
    /// its removed (identities).
    pub fn overlay(&self) -> (Vec<(Id, Place)>, Vec<Id>) {
        match &self.0 {
            PlacesData::Made(_) => (Vec::new(), Vec::new()),
            PlacesData::Read { extra, gone, .. } => {
                let mut g: Vec<Id> = gone.iter().map(|&i| self.id_at(i)).collect();
                g.sort_unstable();
                (extra.clone(), g)
            }
        }
    }

    /// The overlay's places applied: `extra` added (sorted), `gone`
    /// removed. `None` if one isn't the file's to remove, or one added
    /// is the file's.
    fn apply_overlay(&mut self, extra: Vec<(Id, Place)>, gone: &[Id]) -> Option<()> {
        let mut gone_at = turbonop_hash::Set::default();
        for id in gone {
            gone_at.insert(self.base_index(*id)?);
        }
        if extra.iter().any(|e| self.base_index(e.0).is_some()) || !extra.is_sorted_by_key(|e| e.0)
        {
            return None;
        }
        match &mut self.0 {
            PlacesData::Read {
                extra: x, gone: g, ..
            } => {
                *x = extra;
                *g = gone_at;
                Some(())
            }
            PlacesData::Made(_) => None,
        }
    }

    /// Where `id` is among the file's places (gone or not).
    fn base_index(&self, id: Id) -> Option<usize> {
        let (mut lo, mut hi) = (0, self.base_len());
        while lo < hi {
            let mid = usize::midpoint(lo, hi);
            match self.id_at(mid).cmp(&id) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Place `i`'s identity.
    fn id_at(&self, i: usize) -> Id {
        match &self.0 {
            PlacesData::Made(v) => v[i].0,
            PlacesData::Read { view, at, .. } => {
                let e = at + PLACE_BYTES * i;
                u128::from_le_bytes(view[e..e + 16].try_into().expect("16"))
            }
        }
    }

    /// Place `i`: its identity and place.
    pub fn entry(&self, i: usize) -> (Id, Place) {
        match &self.0 {
            PlacesData::Made(v) => v[i],
            PlacesData::Read { n, extra, .. } if i >= *n => extra[i - n],
            PlacesData::Read { view, at, set, .. } => {
                let e = &view[at + PLACE_BYTES * i..at + PLACE_BYTES * (i + 1)];
                let id = u128::from_le_bytes(e[..16].try_into().expect("16"));
                if let Some(p) = set.get(&i) {
                    return (id, *p);
                }
                let u = |k: usize| u32::from_le_bytes(e[k..k + 4].try_into().expect("4"));
                (
                    id,
                    Place {
                        rva: u(16),
                        size: u(20),
                        room: u(24),
                    },
                )
            }
        }
    }

    /// Every place, by identity (the file's but those removed, and those
    /// added, in order).
    pub fn iter(&self) -> impl Iterator<Item = (Id, Place)> + '_ {
        let n = self.base_len();
        let extra = self.extras();
        let mut i = 0usize;
        let mut j = 0usize;
        std::iter::from_fn(move || {
            while i < n && self.is_gone(i) {
                i += 1;
            }
            match (i < n, extra.get(j)) {
                (true, Some(e)) if e.0 < self.id_at(i) => {
                    j += 1;
                    Some(*e)
                }
                (true, _) => {
                    i += 1;
                    Some(self.entry(i - 1))
                }
                (false, Some(e)) => {
                    j += 1;
                    Some(*e)
                }
                (false, None) => None,
            }
        })
    }

    /// Where `id` is among the places, if it has one: the file's index, or
    /// past them, an added one's.
    pub fn index_of(&self, id: Id) -> Option<usize> {
        if let Some(i) = self.base_index(id) {
            return (!self.is_gone(i)).then_some(i);
        }
        let extra = self.extras();
        extra
            .binary_search_by_key(&id, |e| e.0)
            .ok()
            .map(|j| self.base_len() + j)
    }

    /// Each of `ids`' place (by index), if it has one: the identities
    /// sorted, then walked beside the places once (not a search each: on
    /// clang's 700,000, the searches' cache misses were most of a relink's
    /// preparation).
    pub fn find(&self, ids: &[Id]) -> Vec<Option<Place>> {
        let mut order: Vec<(Id, u32)> = ids
            .iter()
            .enumerate()
            .filter(|&(_, &id)| id != 0)
            .map(|(i, &id)| (id, crate::n32(i)))
            .collect();
        turbonop_par::sort_by(&mut order, |a, b| a.0.cmp(&b.0));
        let mut out = vec![None; ids.len()];
        let mut at = self.iter().peekable();
        for (id, i) in order {
            while at.next_if(|p| p.0 < id).is_some() {}
            if let Some(p) = at.peek().filter(|p| p.0 == id) {
                out[i as usize] = Some(p.1);
            }
        }
        out
    }

    pub fn get(&self, id: &Id) -> Option<Place> {
        self.index_of(*id).map(|i| self.entry(i).1)
    }

    pub fn contains_key(&self, id: &Id) -> bool {
        self.index_of(*id).is_some()
    }

    /// Removes `id`'s place, if it has one (a read one's: in the overlay).
    pub fn remove(&mut self, id: Id) {
        let Some(i) = self.index_of(id) else { return };
        match &mut self.0 {
            PlacesData::Made(v) => {
                v.remove(i);
            }
            PlacesData::Read {
                n,
                extra,
                gone,
                set,
                ..
            } => {
                if i < *n {
                    gone.insert(i);
                    set.remove(&i);
                } else {
                    extra.remove(i - *n);
                }
            }
        }
    }

    /// Adds `id`'s place (or sets it, if it has one; a read one's added:
    /// in the overlay).
    pub fn insert(&mut self, id: Id, place: Place) {
        if self.index_of(id).is_some() {
            self.set(id, place);
            return;
        }
        // (One the file has, removed: back where it was.)
        if let Some(i) = self.base_index(id)
            && let PlacesData::Read { gone, set, .. } = &mut self.0
        {
            gone.remove(&i);
            set.insert(i, place);
            return;
        }
        match &mut self.0 {
            PlacesData::Made(v) => {
                let i = v.partition_point(|p| p.0 < id);
                v.insert(i, (id, place));
            }
            PlacesData::Read { extra, .. } => {
                let i = extra.partition_point(|p| p.0 < id);
                extra.insert(i, (id, place));
            }
        }
    }

    /// Sets `id`'s place, if it has one.
    pub fn set(&mut self, id: Id, place: Place) {
        let Some(i) = self.index_of(id) else { return };
        match &mut self.0 {
            PlacesData::Made(v) => v[i].1 = place,
            PlacesData::Read { n, extra, set, .. } => {
                if i < *n {
                    set.insert(i, place);
                } else {
                    extra[i - *n].1 = place;
                }
            }
        }
    }
}

/// What the last incremental link left.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The output sections.
    pub sections: Vec<SectionState>,
    /// Each contribution's place, by identity.
    pub places: Places,
    /// Each stub's number, by its global's name; and how many stubs there
    /// is room for.
    pub stubs: Stubs,
    pub stub_room: u32,
    /// Each object's types (its `.debug$T`'s contents), by the object's
    /// name: a hash, sorted by name's (what an in-place PDB could keep).
    pub types: Vec<(Id, Id)>,
    /// Each object's contents (its sections' bytes and relocations, and
    /// which of them the link kept), by the object's name: a hash, sorted
    /// by name's (an object the same as the last link's, its contributions
    /// in place, has the same module stream).
    pub objects: Vec<(Id, Id)>,
    /// Each object's file's stamp, when it could be trusted, and its
    /// sections' and relocations' hash (its contents' but for which
    /// sections the link kept), by the object's name, sorted: an object
    /// whose file has the same stamp isn't read for its hash again.
    pub stamps: Vec<ObjectStamp>,
    /// Each object's shape (see [`shape`]), by the object's key, sorted.
    pub shapes: Vec<(Id, Id)>,
    /// The link's identity: the side files it wrote beside the state (the
    /// symbol table) carry it too.
    pub link: Id,
    /// The command line's options' hash (see `Config::command`), and its
    /// inputs, in order (`Config::inputs`).
    pub command: Id,
    pub command_inputs: Vec<String>,
    /// The `/ORDER` file's contents' hash (see `Config::order_contents`):
    /// with another, the contributions' places aren't kept.
    pub order: Id,
    /// The objects on the command line (not libraries' members), and the
    /// other files the link read (libraries, resource files: if one changes,
    /// a relink can't be a patch): each one's path and its file's stamp, if
    /// it could be trusted.
    pub inputs: Vec<(String, Option<Stamp>)>,
    pub libraries: Vec<(String, Option<Stamp>)>,
    /// Each of `libraries`' layout (see [`library_layout`]; none, an
    /// order of 0, for a resource file): a patch takes a library's changed
    /// members only if it's the same, but for names its changed members
    /// define.
    pub layouts: Vec<LibraryLayout>,
    /// Each object's sections the link kept (a COMDAT that lost to another
    /// copy wasn't), by its key, sorted: a byte each.
    pub kept: Vec<(Id, Vec<u8>)>,
    /// The keys whose kept bits the overlay holds (changed by patches since
    /// the state was written whole), sorted.
    pub kept_overlay: Vec<Id>,
    /// The precompiled headers' objects: each one's signature and path
    /// (a library member's `library(member)`, as its file is named).
    pub pch: Vec<PchObject>,
    /// The image's file's stamp, once written (last in the file: see
    /// [`set_image_stamp`]).
    pub image: Option<Stamp>,
}

/// An object's shape: what of it reaches past its own bytes — what it
/// defines and refers to outside itself, its sections as the layout sees
/// them, and what each section's relocations point at — but not its bytes,
/// its sections' sizes, its local symbols, or where its relocations are.
/// Two objects of one shape (and sizes that fit) resolve, mark and lay out
/// alike, and nothing else in the image refers to them differently.
pub fn shape(object: &crate::object::Object) -> Id {
    shape_of(object, true)
}

// (An object's shape without its references is its layout: see
// [`section_layouts`], which keeps it section by section.)

/// The names an object refers to without defining them (its undefined
/// external symbols'), each one's [`stable_id`], sorted, once each.
pub fn references(object: &crate::object::Object) -> Vec<Id> {
    let mut out: Vec<Id> = object
        .symbols
        .iter()
        .filter(|s| matches!(s.kind, crate::object::SymbolKind::Undefined))
        .map(|s| stable_id(&[s.name(object)]))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// An object's (its file named `name`'s) layout, section by section: what
/// of it isn't any one section's (its machine, directives, weak, common and
/// absolute externals), and each section's, by its identity (see
/// [`section_identities`]), sorted: its name, characteristics, selection,
/// and the externals defined in it. An added section leaves the others'
/// as they were.
pub fn section_layouts(name: &str, object: &crate::object::Object) -> (Id, Vec<(Id, Id)>) {
    layouts_of(name, object, true)
}

/// [`section_layouts`]' sections without the externals each defines: two
/// sections of one form but other layouts differ only in which externals
/// they define, and where (functions added to, or removed from, an object's
/// one `.text$mn`, the others moved within it).
pub fn section_forms(name: &str, object: &crate::object::Object) -> Vec<(Id, Id)> {
    layouts_of(name, object, false).1
}

/// [`section_layouts`], the externals' values in them if `values`.
fn layouts_of(name: &str, object: &crate::object::Object, values: bool) -> (Id, Vec<(Id, Id)>) {
    use crate::object::{Selection, SymbolKind};
    let ids = section_identities(name, object);
    let mut rest: Vec<u8> = Vec::new();
    let put = |out: &mut Vec<u8>, b: &[u8]| {
        out.extend_from_slice(&crate::n32(b.len()).to_le_bytes());
        out.extend_from_slice(b);
    };
    put(&mut rest, &object.machine.0.to_le_bytes());
    put(&mut rest, &object.feat_00.unwrap_or(u32::MAX).to_le_bytes());
    for d in &object.directives {
        put(&mut rest, format!("{d:?}").as_bytes());
    }
    let mut each: Vec<Vec<u8>> = object
        .sections
        .iter()
        .map(|sec| {
            let mut out = Vec::new();
            put(&mut out, sec.name(object));
            // (Its alignment in the layout, not the form: a patch checks its
            // place still has it, or moves it.)
            let chars = if values {
                sec.characteristics
            } else {
                sec.characteristics & !crate::object::scn::ALIGN_MASK
            };
            put(&mut out, &chars.to_le_bytes());
            match sec.comdat {
                None => put(&mut out, b"-"),
                Some(Selection::ExactMatch) => {
                    put(&mut out, format!("exact {}", sec.checksum).as_bytes());
                }
                Some(Selection::SameSize | Selection::Largest) => {
                    put(
                        &mut out,
                        format!("{:?} {} {}", sec.comdat, sec.checksum, sec.size).as_bytes(),
                    );
                }
                // (Its parent by identity, not by number: a section added
                // before it renumbers it.)
                Some(Selection::Associative(parent)) => {
                    let id = ids.get(parent as usize).copied().unwrap_or(0);
                    put(
                        &mut out,
                        &[b"associative ".as_slice(), &id.to_le_bytes()].concat(),
                    );
                }
                Some(sel) => put(&mut out, format!("{sel:?}").as_bytes()),
            }
            out
        })
        .collect();
    // (A symbol's section, by its identity.)
    let section_id = |section: u32| ids.get(section as usize).copied().unwrap_or(0);
    for sym in object.symbols.iter().filter(|s| s.is_external()) {
        match sym.kind {
            SymbolKind::Defined { section, value } => {
                if values && let Some(out) = each.get_mut(section as usize) {
                    put(out, sym.name(object));
                    put(out, &sym.ty.to_le_bytes());
                    put(out, &value.to_le_bytes());
                }
            }
            SymbolKind::Undefined => {}
            SymbolKind::Weak { default, search } => {
                put(&mut rest, sym.name(object));
                let to = object.symbols.get(default as usize);
                let target = match to.map(|t| (t.is_external(), t.kind)) {
                    Some((true, _)) => to.map_or(&[][..], |t| t.name(object)).to_vec(),
                    Some((false, SymbolKind::Local { section, value })) => [
                        section_id(section).to_le_bytes(),
                        u128::from(value).to_le_bytes(),
                    ]
                    .concat(),
                    _ => Vec::new(),
                };
                put(&mut rest, &[&search.to_le_bytes()[..], &target].concat());
            }
            k => {
                put(&mut rest, sym.name(object));
                put(&mut rest, format!("{k:?}").as_bytes());
            }
        }
    }
    let mut sections: Vec<(Id, Id)> = ids
        .iter()
        .zip(&mut each)
        .map(|(&id, out)| (id, stable_id(&[out])))
        .collect();
    sections.sort_unstable();
    (stable_id(&[&rest]), sections)
}

/// Whether a section named `name` refers to each function through its stub
/// in the incremental layout, as code and data do (a driver's discardable
/// data too): a patch that moves a function rewrites its stub alone. Unwind
/// data and DWARF are about the function itself, in its own object.
pub fn refers_through_stubs(name: &[u8]) -> bool {
    ![&b".pdata"[..], b".xdata", b".debug"]
        .iter()
        .any(|own| name.starts_with(own))
}

/// Whether a section named `name` (characteristics `characteristics`) is
/// plain code or data, or debug information: not a piece of a table the
/// image reads whole (initializers, TLS, the imports...), which a patch
/// mustn't leave out.
pub fn is_plain(name: &[u8], characteristics: u32) -> bool {
    let base = name
        .iter()
        .position(|&b| b == b'$')
        .map_or(name, |i| &name[..i]);
    characteristics & crate::object::scn::MEM_DISCARDABLE != 0
        || (matches!(
            base,
            b".text" | b".data" | b".rdata" | b".bss" | b".xdata" | b".pdata"
        ) && !matches!(name, b".rdata$voltmd" | b".rdata$zzzdbg"))
}

/// Whether a patch removing an object may let go of a section of the name
/// and characteristics: one it may drop from the image (see
/// [`is_droppable`]), or one the link never places (directives,
/// `.chks64`: `LNK_REMOVE` or `LNK_INFO`). The references' `plain`.
pub fn may_drop(name: &[u8], characteristics: u32) -> bool {
    is_droppable(name, characteristics)
        || characteristics & (crate::object::scn::LNK_REMOVE | crate::object::scn::LNK_INFO) != 0
}

/// Whether a patch may drop a section of the name and characteristics
/// (its place left as a gap): plain code or data (see [`is_plain`]), or a
/// thread-local variable (`.tls$`: the template keeps its size, its bytes
/// copied for each thread and read by no one once nothing refers to them).
pub fn is_droppable(name: &[u8], characteristics: u32) -> bool {
    is_plain(name, characteristics) || name == b".tls$" || is_initializer_piece(name)
}

/// Whether a section named `name` is an object's piece of an initializer
/// or terminator table (`.CRT$XC*`, `.CRT$XI*`, `.CRT$XP*`, `.CRT$XT*`:
/// pointers the CRT calls in order, skipping null ones), not one of the
/// tables' markers (the CRT's `.CRT$XCA`, `.CRT$XCZ`...). A patch may
/// shrink one in place (or drop it), its freed slots null.
pub fn is_initializer_piece(name: &[u8]) -> bool {
    // (The run-time checks' tables too: `.rtc$I*` and `.rtc$T*`, between
    // `.rtc$IAA` and `.rtc$IZZ`, `.rtc$TAA` and `.rtc$TZZ`.)
    if let Some(rest) = name.strip_prefix(b".rtc$") {
        return matches!(rest.first(), Some(b'I' | b'T'))
            && rest.len() >= 2
            && !matches!(&rest[1..], b"AA" | b"ZZ");
    }
    let Some(rest) = name.strip_prefix(b".CRT$X") else {
        return false;
    };
    matches!(rest.first(), Some(b'C' | b'I' | b'P' | b'T'))
        && rest.len() >= 2
        && !matches!(&rest[1..], b"A" | b"Z")
}

/// The external names `object` defines (in a section, or common), each
/// one's [`stable_id`], sorted, once each.
pub fn definitions(object: &crate::object::Object) -> Vec<Id> {
    let mut out: Vec<Id> = object
        .symbols
        .iter()
        .filter(|s| {
            matches!(
                s.kind,
                crate::object::SymbolKind::Defined { .. } | crate::object::SymbolKind::Common(_)
            )
        })
        .map(|s| stable_id(&[s.name(object)]))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The names `object` gives as weak externals, each one's
/// [`stable_id`], sorted (see [`ObjectReferences::weaks`]).
pub fn weak_names(object: &crate::object::Object) -> Vec<Id> {
    let mut out: Vec<Id> = object
        .symbols
        .iter()
        .filter(|s| matches!(s.kind, crate::object::SymbolKind::Weak { .. }))
        .map(|s| stable_id(&[s.name(object)]))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// [`shape`], or without what it refers to.
fn shape_of(object: &crate::object::Object, references: bool) -> Id {
    use crate::object::{Selection, SymbolKind};
    let mut out: Vec<u8> = Vec::new();
    let mut put = |b: &[u8]| {
        out.extend_from_slice(&crate::n32(b.len()).to_le_bytes());
        out.extend_from_slice(b);
    };
    put(&object.machine.0.to_le_bytes());
    put(&object.feat_00.unwrap_or(u32::MAX).to_le_bytes());
    for d in &object.directives {
        put(format!("{d:?}").as_bytes());
    }
    for sec in &object.sections {
        put(sec.name(object));
        put(&sec.characteristics.to_le_bytes());
        match sec.comdat {
            None => put(b"-"),
            // (Which copy the link keeps depends on these too.)
            Some(Selection::ExactMatch) => put(format!("exact {}", sec.checksum).as_bytes()),
            Some(Selection::SameSize | Selection::Largest) => {
                put(format!("{:?} {} {}", sec.comdat, sec.checksum, sec.size).as_bytes());
            }
            Some(sel) => put(format!("{sel:?}").as_bytes()),
        }
    }
    // What a symbol is, as others see it: an external one by its name and
    // definition; a local one by its section alone.
    let target = |i: u32| -> Vec<u8> {
        let Some(sym) = object.symbols.get(i as usize) else {
            return b"?".to_vec();
        };
        if sym.is_external() {
            [b"e:".as_slice(), sym.name(object)].concat()
        } else {
            match sym.kind {
                SymbolKind::Local { section, .. } => format!("s:{section}").into_bytes(),
                SymbolKind::Absolute(v) => format!("a:{v}").into_bytes(),
                _ => b"o".to_vec(),
            }
        }
    };
    for sym in object.symbols.iter().filter(|s| s.is_external()) {
        if !references && matches!(sym.kind, SymbolKind::Undefined) {
            continue;
        }
        put(sym.name(object));
        put(&sym.ty.to_le_bytes());
        match sym.kind {
            SymbolKind::Defined { section, value } => {
                put(format!("d {section} {value}").as_bytes());
            }
            SymbolKind::Weak { default, search } => {
                let mut w = format!("w {search} ").into_bytes();
                w.extend(target(default));
                put(&w);
            }
            k => put(format!("{k:?}").as_bytes()),
        }
    }
    for sec in object.sections.iter().filter(|_| references) {
        let mut targets: Vec<Vec<u8>> = sec
            .relocations(object)
            .iter()
            .map(|r| target(r.symbol_table_index.get()))
            .collect();
        targets.sort_unstable();
        targets.dedup();
        put(&crate::n32(targets.len()).to_le_bytes());
        for t in &targets {
            put(t);
        }
    }
    stable_id(&[&out])
}

/// An object's key in the state: its name, its library and its place
/// among the library's members of its name (a name alone isn't one
/// object's: an import library's pieces, or two libraries' members, share
/// theirs). Not its offset: that moves when an earlier member changes.
pub fn object_key(file: &crate::resolve::File) -> Id {
    key_of(&file.name, file.library, file.member_ordinal)
}

/// [`object_key`], of an object named `name`, a member of the library
/// `library` (its place among its members of its name: `ordinal`), if
/// one.
pub fn key_of(name: &str, library: Option<u32>, ordinal: Option<u32>) -> Id {
    let library = library.unwrap_or(u32::MAX).to_le_bytes();
    let member = ordinal.map_or(u64::MAX, u64::from).to_le_bytes();
    stable_id(&[name.as_bytes(), &library, &member])
}

/// Each member of `archive` (by its header's offset): its place among its
/// members of its name, in the archive's order (see
/// [`crate::resolve::File::member_ordinal`]).
pub fn member_ordinals(archive: &turbonop_archive::Archive<'_>) -> Map<u64, u32> {
    let mut seen: Map<std::borrow::Cow<'_, [u8]>, u32> = Map::default();
    archive
        .files()
        .map(|m| {
            let n = seen.entry(m.name).or_insert(0);
            let ordinal = *n;
            *n += 1;
            (m.header_offset, ordinal)
        })
        .collect()
}

/// A library's layout: what decides which members a link takes, and in
/// which order. link.exe's walk takes members in the order of the names it
/// looks for, each name's member the first in the symbol table to define
/// it, so the members' order in the library doesn't matter, only which
/// names each member is the first of (`names`: each member's identity, its
/// name and ordinal among members of that name, with a hash of those
/// names, sorted by identity). Members that share a name are told apart by
/// their order, which `order` keeps (the names of those, in order; never
/// 0, which stands for no layout). A library whose order is the same, that
/// has every member it had, and whose members' names are but for those a
/// patch may change, resolves alike (lib.exe's `/REPLACE` moves a member to
/// the end). A name may be another member's first (one that defines it
/// added it, or dropped it) unless the link looked it up in the library
/// (`found_by`: the names whose lookups loaded its members, with those
/// members' identities, sorted): the walk looks a name up only while it's
/// undefined, so if each of those names finds the member it found, each of
/// its lookups does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LibraryLayout {
    pub order: Id,
    pub names: Vec<(Id, Id)>,
    pub found_by: Vec<(Id, Id)>,
}

impl LibraryLayout {
    /// The hash of the names member `identity` is the first of, if the
    /// library has it.
    pub fn names_of(&self, identity: Id) -> Option<Id> {
        self.names
            .binary_search_by_key(&identity, |n| n.0)
            .ok()
            .map(|i| self.names[i].1)
    }
}

/// A library member's identity in a [`LibraryLayout`]: its name and its
/// ordinal among members of that name.
pub fn member_identity(name: &[u8], ordinal: u32) -> Id {
    stable_id(&[name, &ordinal.to_le_bytes()])
}

/// `archive`'s [`LibraryLayout`].
pub fn library_layout(archive: &turbonop_archive::Archive<'_>) -> LibraryLayout {
    let mut count: Map<std::borrow::Cow<'_, [u8]>, u32> = Map::default();
    for m in archive.files() {
        *count.entry(m.name).or_insert(0) += 1;
    }
    let mut order = b"members".to_vec();
    for m in archive.files().filter(|m| count[&m.name] > 1) {
        order.extend_from_slice(&crate::n32(m.name.len()).to_le_bytes());
        order.extend_from_slice(&m.name);
    }
    let ordinals = member_ordinals(archive);
    let mut names: Vec<(Id, Id)> = archive
        .files()
        .zip(first_names(archive))
        .map(|(m, list)| {
            let mut out = Vec::new();
            for n in list {
                out.extend_from_slice(&crate::n32(n.len()).to_le_bytes());
                out.extend_from_slice(n);
            }
            let ordinal = ordinals.get(&m.header_offset).copied().unwrap_or(0);
            (member_identity(&m.name, ordinal), stable_id(&[&out]))
        })
        .collect();
    names.sort_unstable();
    LibraryLayout {
        order: stable_id(&[&order]).max(1),
        names,
        found_by: Vec::new(),
    }
}

/// The names each of `archive`'s members (in order) is the first of in its
/// symbol table, sorted.
pub fn first_names<'a>(archive: &turbonop_archive::Archive<'a>) -> Vec<Vec<&'a [u8]>> {
    let mut place: Map<u64, usize> = Map::default();
    for (i, m) in archive.files().enumerate() {
        place.insert(m.header_offset, i);
    }
    let mut out: Vec<Vec<&'a [u8]>> = vec![Vec::new(); place.len()];
    let mut seen: turbonop_hash::Set<&'a [u8]> = turbonop_hash::Set::default();
    for s in archive.symbols() {
        if seen.insert(s.name)
            && let Some(&i) = place.get(&s.member)
        {
            out[i].push(s.name);
        }
    }
    for list in &mut out {
        list.sort_unstable();
    }
    out
}

/// Each of the link's libraries' layout ([`library_layout`]), on every
/// core; then none for each resource file (see [`State::layouts`]).
pub(crate) fn library_layouts(r: &Resolved) -> Vec<LibraryLayout> {
    let libraries: Vec<usize> = (0..r.library_paths.len()).collect();
    turbonop_par::map(&libraries, 1, |&i| {
        crate::inputs::read(&r.library_paths[i])
            .ok()
            .and_then(|d| turbonop_archive::Archive::parse(d).ok())
            .map_or_else(LibraryLayout::default, |a| {
                let mut layout = library_layout(&a);
                let found_by = r.library_found_by.get(i).map_or(&[][..], Vec::as_slice);
                let ordinals = member_ordinals(&a);
                layout.found_by = found_by
                    .iter()
                    .filter_map(|&(g, offset)| {
                        let m = a.member_at_offset(offset)?;
                        let ordinal = ordinals.get(&offset).copied().unwrap_or(0);
                        Some((
                            stable_id(&[r.globals[g as usize].name]),
                            member_identity(&m.name, ordinal),
                        ))
                    })
                    .collect();
                layout.found_by.sort_unstable();
                layout.found_by.dedup();
                layout
            })
    })
    .into_iter()
    .chain(r.resources.iter().map(|_| LibraryLayout::default()))
    .collect()
}

/// The objects' contents' hashes and their files' stamps (see
/// [`object_contents`]).
pub type Contents = (
    Vec<(Id, Id)>,
    Vec<ObjectStamp>,
    Vec<(Id, Id)>,
    Vec<(Id, Vec<u8>)>,
);

/// An object's name's hash, its file's stamp, its sections' hash (see
/// [`State::stamps`]).
pub type ObjectStamp = (Id, Stamp, Id, Id);

impl State {
    fn with_contents(mut self, (objects, stamps, shapes, kept): Contents) -> State {
        self.objects = objects;
        self.stamps = stamps;
        self.shapes = shapes;
        self.kept = kept;
        self
    }
}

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

/// The stubs' numbers, by their globals' names: as the state file has
/// them (each name, then its number), decoded only when asked (a patch
/// relink never asks: it writes them back as they were).
#[derive(Clone, Debug, Default)]
pub struct Stubs {
    count: u32,
    raw: Vec<u8>,
    map: std::sync::OnceLock<Map<Vec<u8>, u32>>,
    /// Not read (a patch's state, [`load_for_patch`]): never decoded or
    /// written.
    unread: bool,
}

// (Two are the same by their encoding: one may be decoded, the other not.)
impl PartialEq for Stubs {
    fn eq(&self, other: &Stubs) -> bool {
        self.count == other.count && self.raw == other.raw
    }
}

impl Eq for Stubs {}

impl Stubs {
    /// The stubs of `map`, encoded (in names' order: the same state, the
    /// same bytes).
    pub fn from_map(map: Map<Vec<u8>, u32>) -> Stubs {
        let mut list: Vec<(&Vec<u8>, &u32)> = map.iter().collect();
        list.sort_unstable();
        let mut raw = Vec::new();
        for (name, n) in &list {
            raw.extend_from_slice(&crate::n32(name.len()).to_le_bytes());
            raw.extend_from_slice(name);
            raw.extend_from_slice(&n.to_le_bytes());
        }
        let count = crate::n32(list.len());
        let lock = std::sync::OnceLock::new();
        let _ = lock.set(map);
        Stubs {
            count,
            raw,
            map: lock,
            unread: false,
        }
    }

    /// The stubs of `entries` (each name's stub), encoded as
    /// [`Stubs::from_map`] encodes them: sorted on every core, and no map
    /// made (decoded if asked for). A full link's, of a million stubs.
    pub fn from_entries(mut entries: Vec<(&[u8], u32)>) -> Stubs {
        turbonop_par::sort_by(&mut entries, std::cmp::Ord::cmp);
        let mut raw = Vec::with_capacity(entries.iter().map(|e| 8 + e.0.len()).sum());
        for (name, n) in &entries {
            raw.extend_from_slice(&crate::n32(name.len()).to_le_bytes());
            raw.extend_from_slice(name);
            raw.extend_from_slice(&n.to_le_bytes());
        }
        Stubs {
            count: crate::n32(entries.len()),
            raw,
            map: std::sync::OnceLock::new(),
            unread: false,
        }
    }

    /// The stubs, decoded (once).
    pub fn map(&self) -> &Map<Vec<u8>, u32> {
        assert!(!self.unread, "a patch's state: its stubs weren't read");
        self.map.get_or_init(|| {
            let mut m = turbonop_hash::map_with_capacity(self.count as usize);
            let mut r = Reader { data: &self.raw };
            for _ in 0..self.count {
                let (Some(name), Some(n)) = (r.bytes(), r.u32()) else {
                    break;
                };
                m.insert(name.to_vec(), n);
            }
            m
        })
    }

    /// How many stubs.
    pub fn len(&self) -> usize {
        self.count as usize
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// A contribution's identity (see the module's description): a stable
/// 128-bit hash of what names it; 0 for none.
pub type Id = u128;

/// [`stable_id`]'s like, of many megabytes (a precompiled header's
/// records): each megabyte's on its own core, then theirs (another hash
/// than [`stable_id`]'s of the same bytes).
pub fn stable_id_parallel(parts: &[&[u8]]) -> Id {
    const CHUNK: usize = 1 << 20;
    let chunks: Vec<&[u8]> = parts.iter().flat_map(|p| p.chunks(CHUNK)).collect();
    let ids: Vec<Id> = turbonop_par::map(&chunks, 1, |c| stable_id(&[c]));
    let joined: Vec<u8> = ids.iter().flat_map(|h| h.to_le_bytes()).collect();
    let lens: Vec<u8> = parts
        .iter()
        .flat_map(|p| (p.len() as u64).to_le_bytes())
        .collect();
    stable_id(&[&joined, &lens])
}

/// A stable hash of `parts` (the same in every process, unlike
/// `turbonop_hash`'s, which is seeded for each): two lanes of
/// multiply-and-rotate over each part's length and bytes. (Each lane by
/// its own rotation: a word's top bits' change is otherwise the same in
/// both, and one change of the next word undoes it.)
pub fn stable_id(parts: &[&[u8]]) -> Id {
    const K: [(u64, u32); 2] = [(0x9E37_79B9_7F4A_7C15, 29), (0xC2B2_AE3D_27D4_EB4F, 37)];
    let mut h = [0x243F_6A88_85A3_08D3u64, 0x1319_8A2E_0370_7344u64];
    let mut mix = |w: u64| {
        for (lane, (k, by)) in h.iter_mut().zip(K) {
            *lane = (*lane ^ w).wrapping_mul(k).rotate_left(by);
        }
    };
    for part in parts {
        mix(part.len() as u64);
        let (words, tail) = part.as_chunks::<8>();
        for w in words {
            mix(u64::from_le_bytes(*w));
        }
        let mut last = [0u8; 8];
        last[..tail.len()].copy_from_slice(tail);
        mix(u64::from_le_bytes(last));
    }
    let fold = |x: u64| {
        let x = (x ^ (x >> 33)).wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        x ^ (x >> 33)
    };
    let id = (u128::from(fold(h[0])) << 64) | u128::from(fold(h[1]));
    id.max(1)
}

/// The name `file`'s sections' identities are by: its own, but for a
/// library's member whose name others before it have (in the incremental
/// layout), with its place among them.
pub fn identity_name(file: &crate::resolve::File) -> std::borrow::Cow<'_, str> {
    match file.member_ordinal {
        None | Some(0) => (&*file.name).into(),
        Some(n) => format!("{}#{n}", file.name).into(),
    }
}

/// The identities of `object`'s sections (its file named `name`): each
/// one's by its name, its COMDAT's symbol, and its ordinal among those
/// alike (see [`identities`]).
pub fn section_identities(name: &str, object: &crate::object::Object) -> Vec<Id> {
    // (A COMDAT's symbol: the first symbol defined in it other than
    // the section's own.)
    let mut leader: Vec<Option<&[u8]>> = vec![None; object.sections.len()];
    for s in &object.symbols {
        let section = match s.kind {
            crate::object::SymbolKind::Defined { section, .. }
            | crate::object::SymbolKind::Local { section, .. } => section as usize,
            _ => continue,
        };
        if let Some(sec) = object.sections.get(section)
            && sec.comdat.is_some()
            && leader[section].is_none()
            && s.name(object) != sec.name(object)
        {
            leader[section] = Some(s.name(object));
        }
    }
    // (An associative COMDAT without a symbol of its own, its function's
    // `.pdata`, `.xdata` or `.debug$S`, by the section it goes with: so
    // that a function added before it leaves it as it was.)
    let lead_of = |i: usize| -> Vec<u8> {
        let mut at = i;
        for depth in 0..4 {
            if let Some(l) = leader[at] {
                return if depth == 0 {
                    l.to_vec()
                } else {
                    [b"->".as_slice(), l].concat()
                };
            }
            match object.sections[at].comdat {
                Some(crate::object::Selection::Associative(parent))
                    if (parent as usize) < object.sections.len() =>
                {
                    at = parent as usize;
                }
                _ => break,
            }
        }
        Vec::new()
    };
    let leads: Vec<Vec<u8>> = (0..object.sections.len()).map(lead_of).collect();
    let mut seen: Map<(&[u8], &[u8]), u32> = Map::default();
    object
        .sections
        .iter()
        .enumerate()
        .map(|(i, sec)| {
            let lead = leads[i].as_slice();
            let n = seen.entry((sec.name(object), lead)).or_insert(0);
            *n += 1;
            stable_id(&[
                name.as_bytes(),
                sec.name(object),
                lead,
                &(*n - 1).to_le_bytes(),
            ])
        })
        .collect()
}

/// Each chunk's identity (see the module's description), by chunk; each
/// file's sections' worked out on every core.
pub fn identities(r: &Resolved, l: &Layout) -> Vec<Id> {
    // Each input section's: per file, (name, COMDAT symbol) and the
    // ordinal among those alike.
    let section_ids: Vec<Vec<Id>> = turbonop_par::map(&r.files, 16, |file| {
        let FileKind::Object { object, .. } = &file.kind else {
            return Vec::new();
        };
        section_identities(&identity_name(file), object)
    });
    // The chunks: an input's by its section's; the linker's by group.
    let mut out = vec![0; l.chunks.len()];
    for s in &l.sections {
        for (group, chunks) in &s.groups {
            let mut ordinal: Map<String, u32> = Map::default();
            for &c in chunks {
                let chunk = &l.chunks[c as usize];
                out[c as usize] = match chunk.kind {
                    ChunkKind::Input(f, sec) => section_ids
                        .get(f as usize)
                        .and_then(|ids| ids.get(sec as usize))
                        .copied()
                        .unwrap_or(0),
                    // (A common symbol's, by its name.)
                    ChunkKind::Common(g) => {
                        stable_id(&[b"[common]", group, r.globals[g as usize].name])
                    }
                    _ => {
                        let kind = kind_name(chunk.kind);
                        let n = ordinal.entry(kind.clone()).or_insert(0);
                        *n += 1;
                        stable_id(&[b"[linker]", group, kind.as_bytes(), &(*n - 1).to_le_bytes()])
                    }
                };
            }
        }
    }
    out
}

/// What kind of contribution chunk `c` is, for messages: its section's
/// name (an input's), or the linker's chunk's kind.
fn kind_of(r: &Resolved, l: &Layout, c: usize) -> String {
    match l.chunks[c].kind {
        ChunkKind::Input(f, s) => match &r.files[f as usize].kind {
            FileKind::Object { object, .. } => {
                String::from_utf8_lossy(object.sections[s as usize].name(object)).into_owned()
            }
            FileKind::Import { .. } => "import".to_owned(),
        },
        k => kind_name(k),
    }
}

/// A chunk kind's name, without the indices that an edit renumbers.
fn kind_name(k: ChunkKind) -> String {
    let name = format!("{k:?}");
    match name.split_once('(') {
        Some((n, _)) => n.to_owned(),
        None => name,
    }
}

/// The state this link leaves (`ids`: see [`identities`]).
/// (`contents`: the objects' contents' hashes, if [`prepare`] worked them
/// out already.)
pub fn state(
    r: &Resolved,
    l: &Layout,
    ids: &[Id],
    contents: Option<Contents>,
    started: std::time::SystemTime,
) -> State {
    // (Its steps timed, with /TIME+.)
    let mut at = std::time::Instant::now();
    let mut lap = |what: &str| {
        if r.config.time_detail {
            crate::tell(&format!(
                "turbonop-link:     state, {what}: {:.1} ms",
                at.elapsed().as_secs_f64() * 1000.0
            ));
        }
        at = std::time::Instant::now();
    };
    let mut places = Vec::with_capacity(l.chunks.len());
    for (c, chunk) in l.chunks.iter().enumerate() {
        // (Those made after the identities, `.reloc`'s, have none.)
        let Some(&id) = ids.get(c).filter(|&&id| id != 0) else {
            continue;
        };
        places.push((
            id,
            Place {
                rva: chunk.rva,
                size: chunk.size,
                room: l.slack.of(crate::n32(c)),
            },
        ));
    }
    let places = Places::new(places);
    lap("places");
    let stubs = Stubs::from_entries(
        l.stubs
            .iter()
            .map(|(&g, &n)| (r.globals[g as usize].name, n))
            .collect(),
    );
    let stub_room = l
        .chunks
        .iter()
        .find(|c| c.kind == ChunkKind::Stubs)
        .map_or(0, |c| c.size / 5);
    lap("stubs");
    let types = object_types(r);
    lap("objects' types");
    let inputs = inputs_of(r, started);
    lap("inputs stamped");
    let libraries: Vec<(String, Option<Stamp>)> = r
        .library_paths
        .iter()
        .map(|p| (p.to_string_lossy().into_owned(), library_stamp(p, started)))
        .chain(
            r.resources
                .iter()
                .map(|(name, _)| (name.clone(), stamp(Path::new(name), started))),
        )
        .collect();
    lap("libraries stamped");
    let layouts = library_layouts(r);
    lap("libraries' layouts");
    let pch = pch_of(r);
    let contents = contents.unwrap_or_else(|| object_contents(r, None, started));
    lap("contents");
    let s = State {
        sections: l
            .sections
            .iter()
            .map(|s| SectionState {
                name: s.name.clone(),
                characteristics: s.characteristics,
                rva: s.rva,
                virtual_size: s.virtual_size,
                file_offset: s.file_offset,
                raw_size: s.raw_size,
            })
            .collect(),
        places,
        stubs,
        stub_room,
        types,
        objects: Vec::new(),
        stamps: Vec::new(),
        shapes: Vec::new(),
        link: 0,
        command: r.config.command,
        command_inputs: r.config.inputs.clone(),
        order: r.config.order_contents,
        inputs,
        libraries,
        layouts,
        kept: Vec::new(),
        kept_overlay: Vec::new(),
        pch,
        image: None,
    }
    .with_contents(contents);
    lap("with its contents");
    s
}

/// The objects on the command line (not libraries' members, nor import
/// libraries' pieces), each once: its path and its file's stamp.
fn inputs_of(r: &Resolved, started: std::time::SystemTime) -> Vec<(String, Option<Stamp>)> {
    let mut seen = turbonop_hash::Set::default();
    r.files
        .iter()
        .filter(|f| {
            f.library.is_none()
                && f.idata.is_none()
                && matches!(f.kind, FileKind::Object { .. })
                && seen.insert(f.name.clone())
        })
        .map(|f| (f.name.clone(), stamp(Path::new(&f.name), started)))
        .collect()
}

/// The precompiled headers' objects, on the command line or members of
/// libraries (as LLVM's are): each one's signature (its `.debug$P`'s
/// `LF_ENDPRECOMP`'s), name, and library and ordinal.
fn pch_of(r: &Resolved) -> Vec<PchObject> {
    let mut out = Vec::new();
    for f in &r.files {
        let FileKind::Object { object, .. } = &f.kind else {
            continue;
        };
        if let Some(signature) = pch_signature(object) {
            out.push(PchObject {
                signature,
                path: f.name.clone(),
                member: f.library.map(|l| (l, f.member_ordinal.unwrap_or(0))),
            });
        }
    }
    out
}

/// A precompiled header's object's signature: its `.debug$P`'s
/// `LF_ENDPRECOMP`'s (none for another object).
pub fn pch_signature(object: &crate::object::Object) -> Option<u32> {
    for sec in object
        .sections
        .iter()
        .filter(|s| s.name(object) == b".debug$P")
    {
        // (A signature, then records: each its length, then its kind.)
        let d = sec.data(object);
        let mut at = 4usize;
        while at + 4 <= d.len() {
            let len = usize::from(u16::from_le_bytes([d[at], d[at + 1]]));
            let kind = u16::from_le_bytes([d[at + 2], d[at + 3]]);
            if kind == 0x0014 && at + 8 <= d.len() {
                return Some(u32::from_le_bytes([
                    d[at + 4],
                    d[at + 5],
                    d[at + 6],
                    d[at + 7],
                ]));
            }
            at += 2 + len;
        }
    }
    None
}

/// Each object's types' hash (its `.debug$T`'s contents: see
/// [`State::types`]), by its name's, sorted.
fn object_types(r: &Resolved) -> Vec<(Id, Id)> {
    let mut v: Vec<(Id, Id)> = turbonop_par::map(&r.files, 16, |file| {
        let FileKind::Object { object, .. } = &file.kind else {
            return None;
        };
        Some((object_key(file), types_hash(object)))
    })
    .into_iter()
    .flatten()
    .collect();
    v.sort_unstable();
    v
}

/// An object's sections' hash: each one's name, characteristics, size and
/// relocations, then its bytes, as they are (not copied); and its symbols'
/// (which name what its relocations refer to, and where). See
/// [`State::stamps`].
pub fn sections_hash(object: &crate::object::Object) -> Id {
    let heads: Vec<Vec<u8>> = object
        .sections
        .iter()
        .map(|sec| {
            let mut head =
                Vec::with_capacity(sec.name(object).len() + 8 + 10 * sec.relocations(object).len());
            head.extend_from_slice(sec.name(object));
            head.extend_from_slice(&sec.characteristics.to_le_bytes());
            head.extend_from_slice(&sec.size.to_le_bytes());
            for rel in sec.relocations(object) {
                head.extend_from_slice(&rel.virtual_address.get().to_le_bytes());
                head.extend_from_slice(&rel.symbol_table_index.get().to_le_bytes());
                head.extend_from_slice(&rel.kind.get().to_le_bytes());
            }
            head
        })
        .collect();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(2 * heads.len());
    for (head, sec) in heads.iter().zip(&object.sections) {
        parts.push(head);
        parts.push(sec.data(object));
    }
    let symbols = object.symbol_table_bytes();
    parts.extend(symbols);
    stable_id(&parts)
}

/// An object's types' hash: its `.debug$T`'s contents (see
/// [`State::types`]).
pub fn types_hash(object: &crate::object::Object) -> Id {
    let types: Vec<&[u8]> = object
        .sections
        .iter()
        .filter(|s| s.name(object) == b".debug$T")
        .map(|s| s.data(object))
        .collect();
    stable_id(&types)
}

/// Each object's contents' hashes (see [`State::objects`]), and its file's
/// stamp and its sections' hash (see [`State::stamps`]), by its name's,
/// sorted. An object whose file has the stamp `last` recorded for it isn't
/// read: its sections' hash is the last one's.
pub fn object_contents(
    r: &Resolved,
    last: Option<&State>,
    started: std::time::SystemTime,
) -> Contents {
    // (Each library's stamp once.)
    let libraries: Vec<Option<Stamp>> =
        turbonop_par::map(&r.library_paths, 1, |p| library_stamp(p, started));
    let both = turbonop_par::map(&r.files, 4, |file| {
        let FileKind::Object { object, kept, .. } = &file.kind else {
            return None;
        };
        let name = object_key(file);
        // (A library's member: the library's stamp. Else the object's
        // file's, if it is one: not one the linker made.)
        let now = match file.library {
            Some(l) => libraries.get(l as usize).copied().flatten(),
            None => stamp(Path::new(&file.name), started),
        };
        let known = now.and_then(|now| {
            let last = last?;
            let i = last.stamps.binary_search_by_key(&name, |x| x.0).ok()?;
            (last.stamps[i].1 == now).then_some((last.stamps[i].2, last.stamps[i].3))
        });
        let form = known.map_or_else(|| shape(object), |k| k.1);
        let known = known.map(|k| k.0);
        let sections = known.unwrap_or_else(|| sections_hash(object));
        let kept = crate::resolve::sections_kept(object, kept);
        let kept: Vec<u8> = kept.into_iter().map(u8::from).collect();
        let contents = stable_id(&[&sections.to_le_bytes(), &kept]);
        Some((
            (name, contents),
            now.map(|s| (name, s, sections, form)),
            (name, form),
            (name, kept),
        ))
    });
    if r.config.time_detail {
        let objects = both.iter().flatten().count();
        let stamped = both.iter().flatten().filter(|x| x.1.is_some()).count();
        let libraries_stamped = libraries.iter().flatten().count();
        crate::tell(&format!(
            "turbonop-link:   incremental, contents: {objects} objects, {stamped} stamped; {libraries_stamped} of {} libraries stamped",
            libraries.len()
        ));
    }
    let mut contents: Vec<(Id, Id)> = Vec::new();
    let mut stamps: Vec<ObjectStamp> = Vec::new();
    let mut shapes: Vec<(Id, Id)> = Vec::new();
    let mut kept_bits: Vec<(Id, Vec<u8>)> = Vec::new();
    for (c, s, f, k) in both.into_iter().flatten() {
        contents.push(c);
        stamps.extend(s);
        shapes.push(f);
        kept_bits.push(k);
    }
    contents.sort_unstable();
    stamps.sort_unstable_by_key(|x| x.0);
    stamps.dedup_by_key(|x| x.0);
    shapes.sort_unstable();
    kept_bits.sort_unstable_by_key(|k| k.0);
    (contents, stamps, shapes, kept_bits)
}

/// How this link's objects' types compare with the last link's: the same,
/// changed, new (see [`State::types`]).
pub fn types_compared(r: &Resolved, last: &State) -> (u32, u32, u32) {
    let now = object_types(r);
    let (mut same, mut changed, mut new) = (0, 0, 0);
    for (name, types) in &now {
        match last.types.binary_search_by_key(name, |t| t.0) {
            Ok(i) if last.types[i].1 == *types => same += 1,
            Ok(_) => changed += 1,
            Err(_) => new += 1,
        }
    }
    (same, changed, new)
}

/// What a relink pinned to the last link's state would do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Contributions the same size as before, in place.
    pub same: u32,
    /// Grown or shrunk, and still in their place and its room.
    pub in_room: u32,
    /// Grown past their room: moved to an overflow section.
    pub overflowed: u32,
    /// Not in the last link: to an overflow section.
    pub added: u32,
    /// In the last link, not this one: a hole.
    pub removed: u32,
    /// Why it couldn't be pinned (a full link), if it can't: each kind of
    /// reason once (its first instance).
    pub fall_back: Vec<String>,
    /// By file: whether every one of its contributions is where it was,
    /// the same size.
    pub in_place: Vec<bool>,
}

/// Whether `chunk` stays at `was` in a relink: as large as it was, or with
/// room there to grow into (`roomy`), and as aligned as it needs.
fn stays(chunk: &crate::layout::Chunk, was: &Place, roomy: bool) -> bool {
    (chunk.size == was.size || roomy && chunk.size <= was.size.saturating_add(was.room))
        && was.rva.is_multiple_of(chunk.align.max(1))
}

/// The overflow sections an image may have: past them a relink that would
/// add more is a full link (each relink that overflows adds its own, up to
/// one of each kind; their headers have room for many more).
const MOST_OVERFLOWS: usize = 16;

/// What a relink of `l` (`ids`: see [`identities`]) pinned to `last` would
/// do.
pub fn plan(r: &Resolved, l: &Layout, ids: &[Id], found: &[Option<Place>], last: &State) -> Plan {
    let mut p = Plan::default();
    // (Each kind of reason once: what precedes a contribution's identity,
    // or the whole.)
    let mut kinds = turbonop_hash::Set::<String>::default();
    let mut fall_back = |why: String, kind: String, p: &mut Plan| {
        if kinds.insert(kind) {
            p.fall_back.push(why);
        }
    };
    if r.config.order_contents != last.order {
        fall_back(
            "the /ORDER file changed".to_owned(),
            "order".to_owned(),
            &mut p,
        );
    }
    let sections: Vec<(&[u8], u32)> = l
        .sections
        .iter()
        .map(|s| (&s.name[..], s.characteristics))
        .collect();
    let last_sections: Vec<(&[u8], u32)> = last
        .sections
        .iter()
        .map(|s| (&s.name[..], s.characteristics))
        .collect();
    // (`.reloc`, rebuilt each link, and the overflow sections, which a
    // relink adds, aside.)
    let without_reloc = |v: &[(&[u8], u32)]| -> Vec<(Vec<u8>, u32)> {
        v.iter()
            .filter(|s| s.0 != b".reloc" && !s.0.starts_with(b".ov"))
            .map(|s| (s.0.to_vec(), s.1))
            .collect()
    };
    if without_reloc(&sections) != without_reloc(&last_sections) {
        fall_back(
            "the sections changed".to_owned(),
            "sections".to_owned(),
            &mut p,
        );
    }
    // `.pdata` is one table, sorted whole each link: it must fit its
    // section's room (to the next page).
    let pdata: turbonop_hash::Set<u32> = l
        .sections
        .iter()
        .filter(|s| s.name == b".pdata")
        .flat_map(|s| s.chunks.iter().copied())
        .collect();
    let pdata_size: u64 = pdata
        .iter()
        .map(|&c| u64::from(l.chunks[c as usize].size))
        .sum();
    if let Some(was) = last.sections.iter().find(|s| s.name == b".pdata")
        && pdata_size > u64::from(crate::layout::align_up(was.virtual_size, l.section_align))
    {
        fall_back(
            ".pdata ran out of room".to_owned(),
            "pdata".to_owned(),
            &mut p,
        );
    }
    // Each chunk's outcome, on every core; then added up.
    #[derive(Clone, Copy)]
    enum Outcome {
        None,
        Matched,
        Same,
        InRoom,
        Overflowed,
        Added,
        Changed(u32),
        Misaligned,
        New,
    }
    let outcomes = turbonop_par::map_range(l.chunks.len(), 1 << 14, |c| {
        let chunk = &l.chunks[c];
        if ids.get(c).copied().unwrap_or(0) == 0 {
            return Outcome::None;
        }
        let was = found[c].as_ref();
        // (The stubs' room is the stubs' own, and .pdata's its section's:
        // see above and below.)
        if chunk.kind == ChunkKind::Stubs || pdata.contains(&crate::n32(c)) {
            return if was.is_some() {
                Outcome::Matched
            } else {
                Outcome::None
            };
        }
        let roomy = l.slack.has(crate::n32(c));
        match was {
            Some(was) if !stays(chunk, was, roomy) && was.size == chunk.size && !roomy => {
                Outcome::Misaligned
            }
            Some(was) if stays(chunk, was, roomy) && was.size == chunk.size => Outcome::Same,
            Some(was) if stays(chunk, was, roomy) => Outcome::InRoom,
            Some(_) if roomy => Outcome::Overflowed,
            None if roomy => Outcome::Added,
            Some(was) => Outcome::Changed(was.size),
            None => Outcome::New,
        }
    });
    let mut matched = 0u32;
    p.in_place = vec![true; r.files.len()];
    for (c, o) in outcomes.iter().enumerate() {
        if let ChunkKind::Input(f, _) = l.chunks[c].kind
            && !matches!(o, Outcome::Same | Outcome::None | Outcome::Matched)
        {
            p.in_place[f as usize] = false;
        }
    }
    for (c, o) in outcomes.into_iter().enumerate() {
        match o {
            Outcome::None => {}
            Outcome::Matched => matched += 1,
            Outcome::Same => {
                matched += 1;
                p.same += 1;
            }
            Outcome::InRoom => {
                matched += 1;
                p.in_room += 1;
            }
            Outcome::Overflowed => {
                matched += 1;
                p.overflowed += 1;
            }
            Outcome::Added => p.added += 1,
            Outcome::Changed(was) => {
                matched += 1;
                let kind = kind_of(r, l, c);
                fall_back(
                    format!("{kind} changed size ({was:#x} to {:#x})", l.chunks[c].size),
                    format!("{kind} changed size"),
                    &mut p,
                );
            }
            Outcome::Misaligned => {
                matched += 1;
                let kind = kind_of(r, l, c);
                fall_back(
                    format!("{kind} is aligned past its place"),
                    format!("{kind} is aligned past its place"),
                    &mut p,
                );
            }
            Outcome::New => {
                let kind = kind_of(r, l, c);
                fall_back(format!("{kind} is new"), format!("{kind} is new"), &mut p);
            }
        }
    }
    p.removed = crate::n32(last.places.len()).saturating_sub(matched);
    let overflows = last.sections.iter().filter(|s| s.name.starts_with(b".ov"));
    if p.overflowed + p.added > 0 && overflows.count() >= MOST_OVERFLOWS {
        fall_back(
            "the image has many overflow sections".to_owned(),
            "overflow sections".to_owned(),
            &mut p,
        );
    }
    // The stubs: each global keeps its number; new ones take the room.
    let new_stubs = l
        .stubs
        .keys()
        .filter(|&&g| !last.stubs.map().contains_key(r.globals[g as usize].name))
        .count();
    if crate::n32(last.stubs.len() + new_stubs) > last.stub_room {
        fall_back(
            "the stubs' room ran out".to_owned(),
            "stubs".to_owned(),
            &mut p,
        );
    }
    p
}

/// The stubs' numbers, each the one it `had`, else the lowest free: none is
/// past their count and the numbers given up, which the room holds.
fn stub_numbers(had: &[Option<u32>]) -> Vec<u32> {
    let mut kept: Vec<u32> = had.iter().flatten().copied().collect();
    kept.sort_unstable();
    let mut kept = kept.into_iter().peekable();
    let mut free = (0u32..).filter(|&n| {
        while kept.next_if(|&k| k < n).is_some() {}
        kept.peek() != Some(&n)
    });
    had.iter()
        .map(|&n| n.unwrap_or_else(|| free.next().expect("numbers without end")))
        .collect()
}

/// A relink's pins (see [`Layout::pin`]) from the last link's state, and
/// the stubs numbered as the last link numbered them (a new global's
/// next): when [`plan`] says it can be pinned.
fn pins(
    r: &Resolved,
    l: &mut Layout,
    found: &[Option<Place>],
    last: &State,
) -> crate::layout::Pins {
    let mut at = Map::default();
    for (c, chunk) in l.chunks.iter_mut().enumerate() {
        let Some(was) = found.get(c).copied().flatten() else {
            continue;
        };
        let roomy = l.slack.has(crate::n32(c));
        if chunk.kind == ChunkKind::Stubs {
            // (The stubs where they were, as many as there was room for.)
            chunk.size = 5 * last.stub_room;
            at.insert(crate::n32(c), was.rva);
        } else if stays(chunk, &was, roomy) {
            at.insert(crate::n32(c), was.rva);
            // (Its room: what's left of the last link's.)
            if roomy {
                l.slack.set(crate::n32(c), was.size + was.room - chunk.size);
            }
        }
    }
    let mut globals: Vec<u32> = l.stubs.keys().copied().collect();
    globals.sort_unstable();
    let had: Vec<Option<u32>> = globals
        .iter()
        .map(|&g| last.stubs.map().get(r.globals[g as usize].name).copied())
        .collect();
    for (g, n) in globals.into_iter().zip(stub_numbers(&had)) {
        l.stubs.insert(g, n);
    }
    crate::layout::Pins {
        at,
        sections: last
            .sections
            .iter()
            .filter(|s| s.name != b".reloc")
            .map(|s| {
                (
                    s.name.clone(),
                    s.characteristics,
                    s.rva,
                    s.virtual_size,
                    s.file_offset,
                )
            })
            .collect(),
    }
}

/// An incremental link's first step, once laid out: the chunks'
/// identities (for the state it leaves: see [`state`]), and, if the last
/// link left its state, what a relink pinned to it does: if it can,
/// pinned (see [`Layout::pin`]). Says what it did.
/// What [`prepare`] found: the chunks' identities; what it says; and, by
/// file, whether its module is the same as the last link's (the object's
/// contents the same, its contributions where they were, the relink
/// pinned): its stream can be copied.
pub struct Prepared {
    pub ids: Vec<Id>,
    pub message: Option<String>,
    pub unchanged: Vec<bool>,
    /// The objects' contents' hashes, if it worked them out (for the
    /// state: see [`state`]).
    pub contents: Option<Contents>,
    /// If a patch relink could do this one: the last link's state, and the
    /// changed objects (by file).
    pub patch: Option<(Box<State>, Vec<usize>)>,
}

pub fn prepare(
    r: &Resolved,
    l: &mut Layout,
    ilk: &Side,
    started: std::time::SystemTime,
) -> Prepared {
    // (/TIME+'s breakdown.)
    let mut lap = std::time::Instant::now();
    let mut note = |what: &str| {
        if r.config.time_detail {
            crate::tell(&format!(
                "turbonop-link:   incremental, {what}: {:.1} ms",
                lap.elapsed().as_secs_f64() * 1e3
            ));
        }
        lap = std::time::Instant::now();
    };
    let ids = identities(r, l);
    note("identities");
    let Some(last) = load(ilk) else {
        return Prepared {
            unchanged: vec![false; r.files.len()],
            ids,
            message: None,
            contents: None,
            patch: None,
        };
    };
    note("state read");
    let found = last.places.find(&ids);
    note("found");
    let mut p = plan(r, l, &ids, &found, &last);
    note("plan");
    // (The stubs need numbers within their room: checked by the plan.)
    let pinned = if p.fall_back.is_empty() {
        let saved = (l.chunks.clone(), l.slack.clone(), l.stubs.clone());
        let pins = pins(r, l, &found, &last);
        note("pins");
        let pinned = l.pin(pins);
        note("pinned");
        match pinned {
            Ok(()) => true,
            Err(why) => {
                (l.chunks, l.slack, l.stubs) = saved;
                p.fall_back.push(why);
                false
            }
        }
    } else {
        false
    };
    let (types_same, types_changed, types_new) = types_compared(r, &last);
    note("types compared");
    // The modules the same as the last link's.
    let mut unchanged = vec![false; r.files.len()];
    let mut contents: Option<Contents> = None;
    // (Only with as many sections as the last link had: an absolute
    // symbol's section, in debug information, is the one after the last.)
    let sections =
        |names: &mut dyn Iterator<Item = &[u8]>| names.filter(|n| *n != b".reloc").count();
    let same_sections = sections(&mut l.sections.iter().map(|s| &s.name[..]))
        == sections(&mut last.sections.iter().map(|s| &s.name[..]));
    if pinned && same_sections {
        let (now, _, _, _) =
            contents.get_or_insert_with(|| object_contents(r, Some(&last), started));
        note("contents");
        for (f, file) in r.files.iter().enumerate() {
            // (Not an import library's own pieces: the linker writes their
            // modules' symbols itself.)
            if !p.in_place.get(f).copied().unwrap_or(false) || file.idata.is_some() {
                continue;
            }
            let name = object_key(file);
            let (Ok(a), Ok(b)) = (
                now.binary_search_by_key(&name, |o| o.0),
                last.objects.binary_search_by_key(&name, |o| o.0),
            ) else {
                continue;
            };
            unchanged[f] = now[a].1 == last.objects[b].1;
        }
        // (/TIME+: why modules aren't the same, by cause, and a few names.)
        if r.config.time_detail {
            let (mut moved, mut unknown, mut changed) = (Vec::new(), Vec::new(), Vec::new());
            for (f, file) in r.files.iter().enumerate() {
                if file.idata.is_some() || !matches!(file.kind, FileKind::Object { .. }) {
                    continue;
                }
                let name = object_key(file);
                if !p.in_place.get(f).copied().unwrap_or(false) {
                    moved.push(&file.name);
                } else if now.binary_search_by_key(&name, |o| o.0).is_err()
                    || last.objects.binary_search_by_key(&name, |o| o.0).is_err()
                {
                    unknown.push(&file.name);
                } else if !unchanged[f] {
                    changed.push(&file.name);
                }
            }
            for (what, list) in [
                ("moved", &moved),
                ("not in the state", &unknown),
                ("changed", &changed),
            ] {
                crate::tell(&format!(
                    "turbonop-link:   incremental, modules not the same: {} {what}{}",
                    list.len(),
                    list.iter()
                        .take(3)
                        .map(|n| format!("; {n}"))
                        .collect::<String>()
                ));
            }
        }
    }
    note("modules compared");
    // Whether a patch relink (see the design: only the changed objects
    // linked, the image patched) could have done this one, and if not, why.
    let mut no_patch: Vec<String> = Vec::new();
    if pinned {
        if p.overflowed + p.added + p.removed > 0 {
            no_patch.push("contributions moved".to_owned());
        }
        if let Some((now, _, shapes, _)) = &contents {
            if now.len() != last.objects.len() {
                no_patch.push("objects added or removed".to_owned());
            }
            let mut changed_shape = 0usize;
            for (key, c) in now {
                match last.objects.binary_search_by_key(key, |o| o.0) {
                    Ok(i) if last.objects[i].1 == *c => {}
                    Ok(_) => {
                        let form = |list: &[(Id, Id)]| {
                            list.binary_search_by_key(key, |x| x.0)
                                .ok()
                                .map(|i| list[i].1)
                        };
                        if form(shapes).is_none() || form(shapes) != form(&last.shapes) {
                            changed_shape += 1;
                        }
                    }
                    Err(_) => {}
                }
            }
            if changed_shape > 0 {
                no_patch.push("an object's shape changed".to_owned());
            }
        } else {
            no_patch.push("sections changed".to_owned());
        }
    } else {
        no_patch.push("not pinned".to_owned());
    }
    let copied = unchanged.iter().filter(|&&u| u).count();
    let message = format!(
        "turbonop-link: incremental: {} the same, {} in their room, {} overflowed, {} added, {} removed{}
turbonop-link: incremental types: {types_same} objects the same, {types_changed} changed, {types_new} new
turbonop-link: incremental patch: {}",
        p.same,
        p.in_room,
        p.overflowed,
        p.added,
        p.removed,
        if pinned {
            format!("; pinned, {copied} modules the same")
        } else {
            format!("; a relink would link in full: {}", p.fall_back.join(" & "))
        },
        if no_patch.is_empty() {
            "yes".to_owned()
        } else {
            format!("no: {}", no_patch.join(" & "))
        }
    );
    // (The changed objects, for a patch.)
    let patch = (no_patch.is_empty())
        .then(|| {
            let (now, _, _, _) = contents.as_ref()?;
            let changed: Vec<usize> = r
                .files
                .iter()
                .enumerate()
                .filter(|(_, file)| matches!(file.kind, FileKind::Object { .. }))
                .filter(|&(_, file)| {
                    let key = object_key(file);
                    let c = |list: &[(Id, Id)]| {
                        list.binary_search_by_key(&key, |o| o.0)
                            .ok()
                            .map(|i| list[i].1)
                    };
                    c(now) != c(&last.objects)
                })
                .map(|(f, _)| f)
                .collect();
            Some((Box::new(last), changed))
        })
        .flatten();
    Prepared {
        ids,
        message: Some(message),
        unchanged,
        contents,
        patch,
    }
}

/// The record hashes file's first bytes (and its format's version).
const HASHES_MAGIC: &[u8; 8] = b"TNHSH003";

/// The kept globals file's first bytes (and its format's version).
const GLOBALS_MAGIC: &[u8; 8] = b"TNGLB003";

/// Which PDB a side file (the records' hashes, the modules' globals) is
/// of: its GUID and age. (An in-place update keeps the GUID; the age tells
/// one update's PDB from the next's.)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PdbKey {
    pub guid: [u8; 16],
    pub age: u32,
}

/// A side file's header: its magic, the PDB's key.
fn side_header(magic: &[u8; 8], key: PdbKey) -> [u8; 28] {
    let mut h = [0u8; 28];
    h[..8].copy_from_slice(magic);
    h[8..24].copy_from_slice(&key.guid);
    h[24..].copy_from_slice(&key.age.to_le_bytes());
    h
}

/// The side file `data`'s contents after its header, if it is `magic`'s
/// and `key`'s PDB's.
fn side_contents<'a>(data: &'a [u8], magic: &[u8; 8], key: PdbKey) -> Option<&'a [u8]> {
    let (head, rest) = data.split_first_chunk::<28>()?;
    (*head == side_header(magic, key)).then_some(rest)
}

/// Writes a side file: whole (`append` empty: `whole`, after the header;
/// none, if `whole` says there is none),
/// or, if it is the PDB `append`'s key names', the bytes `tail` appended
/// to it. Either way the header (the PDB's key, `key`) is written last, so
/// that a link cut short leaves a file of no PDB's.
fn save_side(
    side: &Side,
    magic: &[u8; 8],
    key: PdbKey,
    append: Option<PdbKey>,
    whole: &mut dyn FnMut(&mut Vec<u8>) -> bool,
    tail: &mut dyn FnMut(&mut Vec<u8>),
) -> std::io::Result<()> {
    if let Some(old) = append
        && side
            .read()
            .is_some_and(|d| d.get(..28) == Some(&side_header(magic, old)[..]))
    {
        let mut out = Vec::new();
        tail(&mut out);
        // (No PDB's while the tail is written.)
        side.write_at(0, &[0u8; 28])?;
        side.append(&out)?;
        return side.write_at(0, &side_header(magic, key));
    }
    let mut out = vec![0u8; 28];
    if !whole(&mut out) {
        side.remove();
        return Ok(());
    }
    out[..28].copy_from_slice(&side_header(magic, key));
    side.write(&out)
}

/// The record hashes file: the side header, then how many types and ids
/// the PDB has and how many entries the base holds; then the base's
/// entries, sorted by hash, and the delta's (the updates' since the base
/// was written), sorted too. An entry: a record's hash, and its index
/// (from 0x1000; the top bit set for an id).
const HASHES_HEAD: usize = 40;
const HASH_ENTRY: usize = 20;

/// A record's entry: its hash and its index's value (see [`HASHES_HEAD`]).
type HashEntry = (u128, u32);

fn put_entries(out: &mut Vec<u8>, entries: &[HashEntry]) {
    out.reserve(HASH_ENTRY * entries.len());
    for (h, v) in entries {
        out.extend_from_slice(&h.to_le_bytes());
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn entry_at(data: &[u8], i: usize) -> HashEntry {
    let e = &data[HASH_ENTRY * i..HASH_ENTRY * (i + 1)];
    let (h, v) = e.split_at(16);
    (
        u128::from_le_bytes(h.try_into().expect("16")),
        u32::from_le_bytes(v.try_into().expect("4")),
    )
}

/// `a` and `b` (each sorted by hash) as one sorted list.
fn merge_entries(a: &[HashEntry], b: &[HashEntry]) -> Vec<HashEntry> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i].0 <= b[j].0 {
            out.push(a[i]);
            i += 1;
        } else {
            out.push(b[j]);
            j += 1;
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}

/// The last PDB's records' indices by hash, read where they lie (the
/// record hashes file, mapped): a merge's known table.
pub struct KnownTable {
    map: crate::ilk::View,
    counts: [u32; 2],
    /// How many entries the base has, and the delta.
    base: usize,
    delta: usize,
}

impl KnownTable {
    /// The table at `path` of the PDB `key`; `None` if it is another
    /// PDB's (or none, or damaged).
    pub fn open(side: &Side, key: PdbKey) -> Option<KnownTable> {
        // (Not read whole: a relink looks up its changed objects' records'
        // hashes alone; a page touched for each, of hundreds of thousands,
        // is CPU for nothing when the file is in the cache.)
        let map = side.read()?;
        let mut r = Reader {
            data: side_contents(&map, HASHES_MAGIC, key)?,
        };
        let counts = [r.u32()?, r.u32()?];
        let base = r.u32()? as usize;
        let total = counts[0] as usize + counts[1] as usize;
        if r.data.len() != HASH_ENTRY * total || base > total {
            return None;
        }
        Some(KnownTable {
            map,
            counts,
            base,
            delta: total - base,
        })
    }

    /// How many types and ids the PDB has.
    pub fn counts(&self) -> [u32; 2] {
        self.counts
    }

    /// The base's entries, and the delta's.
    fn parts(&self) -> (&[u8], &[u8]) {
        self.map[HASHES_HEAD..].split_at(HASH_ENTRY * self.base)
    }

    fn find(part: &[u8], n: usize, hash: u128) -> Option<u32> {
        let (mut lo, mut hi) = (0, n);
        // (The hashes are spread evenly: each probe placed by where the
        // hash falls between the ends' — a few, then halving, should they
        // not close in.)
        let top = |h: u128| (h >> 64) as u64;
        for _ in 0..6 {
            if hi - lo < 16 {
                break;
            }
            let (a, b) = (top(entry_at(part, lo).0), top(entry_at(part, hi - 1).0));
            let t = top(hash);
            if t < a || t > b || a == b {
                break;
            }
            let span = (hi - 1 - lo) as u128;
            let guess =
                lo + usize::try_from(span * u128::from(t - a) / u128::from(b - a)).unwrap_or(0);
            let (h, v) = entry_at(part, guess);
            match h.cmp(&hash) {
                std::cmp::Ordering::Less => lo = guess + 1,
                std::cmp::Ordering::Greater => hi = guess,
                std::cmp::Ordering::Equal => return Some(v),
            }
        }
        while lo < hi {
            let mid = usize::midpoint(lo, hi);
            let (h, v) = entry_at(part, mid);
            match h.cmp(&hash) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(v),
            }
        }
        None
    }
}

impl turbonop_pdb_write::merge::KnownIndices for KnownTable {
    fn index_of(&self, hash: u128) -> Option<u32> {
        let (base, delta) = self.parts();
        let v =
            Self::find(base, self.base, hash).or_else(|| Self::find(delta, self.delta, hash))?;
        Some(0x1000 + (v & 0x7FFF_FFFF))
    }
}

/// Writes the hashes of the PDB `key`'s type and id records to `path`, as
/// a table of their indices, for the next link's merge: `hashes` are
/// [`turbonop_pdb_write::merge::Merged::hashes`], every record's, or, if
/// the PDB is the last one (`last`'s: its key and its records' counts)
/// updated, the new records' (after the last ones), added to the table's
/// delta. The delta is folded into the base once it is an eighth of it.
pub fn save_hashes(
    side: &Side,
    key: PdbKey,
    hashes: &[Vec<u128>; 2],
    last: Option<(PdbKey, [u32; 2])>,
) -> std::io::Result<()> {
    let first = last.map_or([0, 0], |(_, c)| c);
    let mut new: Vec<HashEntry> = hashes[0]
        .iter()
        .enumerate()
        .map(|(i, &h)| (h, first[0] + crate::n32(i)))
        .chain(
            hashes[1]
                .iter()
                .enumerate()
                .map(|(i, &h)| (h, 1 << 31 | (first[1] + crate::n32(i)))),
        )
        .collect();
    turbonop_par::sort_by(&mut new, |a, b| a.0.cmp(&b.0));
    let counts = [
        first[0] + crate::n32(hashes[0].len()),
        first[1] + crate::n32(hashes[1].len()),
    ];
    let head = |base: usize| {
        let mut h = side_header(HASHES_MAGIC, key).to_vec();
        for v in [counts[0], counts[1], crate::n32(base)] {
            h.extend_from_slice(&v.to_le_bytes());
        }
        h
    };
    // (Appended: the last file's delta and the new entries, as the delta.)
    if let Some((old_key, old_counts)) = last
        && let Some(table) = KnownTable::open(side, old_key)
        && table.counts == old_counts
    {
        let (base_bytes, delta_bytes) = table.parts();
        let delta: Vec<HashEntry> = (0..table.delta).map(|i| entry_at(delta_bytes, i)).collect();
        let delta = merge_entries(&delta, &new);
        let base = table.base;
        if delta.len() * 8 <= base {
            drop(table);
            // (No PDB's while the delta is written.)
            side.write_at(0, &[0u8; HASHES_HEAD])?;
            let mut out = Vec::new();
            put_entries(&mut out, &delta);
            side.write_from((HASHES_HEAD + HASH_ENTRY * base) as u64, &out)?;
            return side.write_at(0, &head(base));
        }
        // (The delta folded into the base: the file written whole.)
        let base: Vec<HashEntry> = (0..base).map(|i| entry_at(base_bytes, i)).collect();
        let all = merge_entries(&base, &delta);
        drop(table);
        let mut out = head(all.len());
        put_entries(&mut out, &all);
        return side.write(&out);
    }
    // (An update's new records alone, the last table gone: no table, and
    // the next link writes its PDB whole.)
    if last.is_some() {
        side.remove();
        return Ok(());
    }
    let mut out = head(new.len());
    put_entries(&mut out, &new);
    side.write(&out)
}

/// One module's globals to keep: its key, and its records, unless the
/// last link's kept ones are still its (a module copied: `unchanged`, its
/// records left empty).
pub struct ModuleGlobals {
    pub key: Vec<u8>,
    pub records: Vec<u8>,
    pub unchanged: bool,
}

/// Writes each module's globals of the PDB `key` to `path`, for a relink
/// that copies a module: if the PDB is the last one (`last`'s) updated,
/// only the changed modules', appended (a later module's of a key is the
/// one), unless the file would be more than twice what it holds; else all
/// of them, the unchanged ones' from `kept` (the last ones, read from this
/// file: given up before it is written).
pub fn save_globals(
    side: &Side,
    key: PdbKey,
    globals: &[ModuleGlobals],
    last: Option<PdbKey>,
    kept: Option<KeptGlobals>,
) -> std::io::Result<()> {
    let records = |g: &'_ ModuleGlobals, kept: Option<&'_ KeptGlobals>| -> Option<Vec<u8>> {
        if g.unchanged {
            kept?.get(&g.key).map(<[u8]>::to_vec)
        } else {
            Some(g.records.clone())
        }
    };
    let live = globals_live(globals, kept.as_ref());
    let last = last.filter(|_| kept.is_none() || globals_append_fits(side, globals, kept.as_ref()));
    let entry = |out: &mut Vec<u8>, k: &[u8], r: &[u8]| {
        for part in [k, r] {
            out.extend_from_slice(&crate::n32(part.len()).to_le_bytes());
            out.extend_from_slice(part);
        }
    };
    let mut kept = kept;
    if last.is_some() {
        kept = None;
    }
    save_side(
        side,
        GLOBALS_MAGIC,
        key,
        last,
        &mut |out| {
            // (Every module's: an unchanged one's from the last file. If
            // one isn't there, no file: the next link writes its PDB whole.)
            let k = kept.take();
            out.reserve(live);
            for g in globals {
                if g.unchanged {
                    let Some(r) = records(g, k.as_ref()) else {
                        return false;
                    };
                    entry(out, &g.key, &r);
                } else {
                    entry(out, &g.key, &g.records);
                }
            }
            true
        },
        &mut |out| {
            for g in globals.iter().filter(|g| !g.unchanged) {
                entry(out, &g.key, &g.records);
            }
        },
    )
}

/// The bytes the globals file holds for `globals` (the unchanged ones',
/// as `kept` has them).
fn globals_live(globals: &[ModuleGlobals], kept: Option<&KeptGlobals>) -> usize {
    globals
        .iter()
        .map(|g| {
            8 + g.key.len()
                + if g.unchanged {
                    kept.and_then(|k| k.get(&g.key)).map_or(0, <[u8]>::len)
                } else {
                    g.records.len()
                }
        })
        .sum::<usize>()
        + 28
}

/// Whether the globals file at `path` takes `globals` appended (the
/// changed modules') without being more than twice what it holds then
/// (the unchanged modules' as `kept` has them): if so, [`save_globals`]
/// needs no kept globals.
pub fn globals_append_fits(
    side: &Side,
    globals: &[ModuleGlobals],
    kept: Option<&KeptGlobals>,
) -> bool {
    let added: usize = globals
        .iter()
        .filter(|g| !g.unchanged)
        .map(|g| 8 + g.key.len() + g.records.len())
        .sum();
    let size = side.size().unwrap_or(u64::MAX);
    size.saturating_add(added as u64) <= 2 * globals_live(globals, kept) as u64
}

/// Whether the globals file at `path` is the PDB `key`'s.
pub fn globals_are(side: &Side, key: PdbKey) -> bool {
    side.read()
        .is_some_and(|d| d.get(..28) == Some(&side_header(GLOBALS_MAGIC, key)[..]))
}

/// The modules' globals kept for the PDB `key`, read where they lie.
pub struct KeptGlobals {
    map: crate::ilk::View,
    /// Each key's records: where they are in the file (the last of the
    /// key's).
    at: Map<Vec<u8>, (usize, usize)>,
}

impl KeptGlobals {
    /// The module `key`'s records.
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.at.get(key).map(|&(a, n)| &self.map[a..a + n])
    }
}

/// The modules' globals at `path`, of the PDB `key`; `None` if they are
/// another PDB's (or none, or damaged).
pub fn load_globals(side: &Side, key: PdbKey) -> Option<KeptGlobals> {
    // (Not read whole: its keys are read here, and the records of a
    // relink's changed modules alone after.)
    let map = side.read()?;
    let mut r = Reader {
        data: side_contents(&map, GLOBALS_MAGIC, key)?,
    };
    let mut at = Map::default();
    while !r.data.is_empty() {
        let k = r.bytes()?.to_vec();
        let n = r.bytes()?.len();
        at.insert(k, (map.len() - r.data.len() - n, n));
    }
    Some(KeptGlobals { map, at })
}

/// The state `s`, as its file holds it.
pub fn encode(s: &State) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + 64 * s.places.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&s.link.to_le_bytes());
    let u32s = |out: &mut Vec<u8>, v: &[u32]| {
        for x in v {
            out.extend_from_slice(&x.to_le_bytes());
        }
    };
    let bytes = |out: &mut Vec<u8>, b: &[u8]| {
        out.extend_from_slice(&crate::n32(b.len()).to_le_bytes());
        out.extend_from_slice(b);
    };
    u32s(&mut out, &[crate::n32(s.sections.len())]);
    for x in &s.sections {
        bytes(&mut out, &x.name);
        u32s(
            &mut out,
            &[
                x.characteristics,
                x.rva,
                x.virtual_size,
                x.file_offset,
                x.raw_size,
            ],
        );
    }
    // (In a stable order: the same state, the same bytes.)
    u32s(&mut out, &[crate::n32(s.places.len())]);
    for (id, p) in s.places.iter() {
        out.extend_from_slice(&id.to_le_bytes());
        u32s(&mut out, &[p.rva, p.size, p.room]);
    }
    // (The stubs as encoded: their count, room, bytes' length, bytes.)
    assert!(!s.stubs.unread, "a patch's state: its stubs weren't read");
    u32s(
        &mut out,
        &[s.stubs.count, s.stub_room, crate::n32(s.stubs.raw.len())],
    );
    out.extend_from_slice(&s.stubs.raw);
    for list in [&s.types, &s.objects] {
        u32s(&mut out, &[crate::n32(list.len())]);
        for (name, hash) in list {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&hash.to_le_bytes());
        }
    }
    u32s(&mut out, &[crate::n32(s.stamps.len())]);
    for (name, stamp, hash, form) in &s.stamps {
        out.extend_from_slice(&name.to_le_bytes());
        for v in stamp {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&hash.to_le_bytes());
        out.extend_from_slice(&form.to_le_bytes());
    }
    u32s(&mut out, &[crate::n32(s.shapes.len())]);
    for (name, form) in &s.shapes {
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&form.to_le_bytes());
    }
    out.extend_from_slice(&s.command.to_le_bytes());
    u32s(&mut out, &[crate::n32(s.command_inputs.len())]);
    for i in &s.command_inputs {
        bytes(&mut out, i.as_bytes());
    }
    out.extend_from_slice(&s.order.to_le_bytes());
    let stamped = |out: &mut Vec<u8>, st: Option<Stamp>| {
        out.push(u8::from(st.is_some()));
        for v in st.unwrap_or_default() {
            out.extend_from_slice(&v.to_le_bytes());
        }
    };
    for list in [&s.inputs, &s.libraries] {
        u32s(&mut out, &[crate::n32(list.len())]);
        for (path, st) in list {
            bytes(&mut out, path.as_bytes());
            stamped(&mut out, *st);
        }
    }
    u32s(&mut out, &[crate::n32(s.layouts.len())]);
    for l in &s.layouts {
        out.extend_from_slice(&l.order.to_le_bytes());
        u32s(&mut out, &[crate::n32(l.names.len())]);
        for (identity, names) in &l.names {
            out.extend_from_slice(&identity.to_le_bytes());
            out.extend_from_slice(&names.to_le_bytes());
        }
        u32s(&mut out, &[crate::n32(l.found_by.len())]);
        for (name, member) in &l.found_by {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&member.to_le_bytes());
        }
    }
    u32s(&mut out, &[crate::n32(s.kept.len())]);
    for (key, bits) in &s.kept {
        out.extend_from_slice(&key.to_le_bytes());
        bytes(&mut out, bits);
    }
    u32s(&mut out, &[crate::n32(s.pch.len())]);
    for p in &s.pch {
        u32s(&mut out, &[p.signature]);
        bytes(&mut out, p.path.as_bytes());
        // (A library member's library and ordinal, after a 1; else a 0.)
        match p.member {
            Some((lib, ordinal)) => u32s(&mut out, &[1, lib, ordinal]),
            None => u32s(&mut out, &[0]),
        }
    }
    // (The image's stamp last, a fixed size: set once the image is written.)
    stamped(&mut out, s.image);
    out
}

/// Sets the image's stamp in an encoded state (`state`: see [`encode`]).
pub fn set_image_stamp(state: &mut [u8], image: Option<Stamp>) {
    let n = state.len();
    if n < 33 {
        return;
    }
    let tail = &mut state[n - 33..];
    tail[0] = u8::from(image.is_some());
    for (i, v) in image.unwrap_or_default().iter().enumerate() {
        tail[1 + 8 * i..9 + 8 * i].copy_from_slice(&v.to_le_bytes());
    }
}

/// The symbol table side file's first bytes (and its format's version).
const SYMS_MAGIC: &[u8; 8] = b"TNSYM002";

/// The symbol table's header (magic, link, base, TLS range, stubs, count)
/// and each entry (name's hash, value, kind, stub).
const SYMS_HEAD: usize = 8 + 16 + 8 + 4 + 4 + 4 + 4;
const SYMS_ENTRY: usize = 32;

/// Where every global of the last image is (`<output>.syms`, beside its
/// state, and of the same link): what a patch relocates the changed
/// objects' references against. Mapped, searched in place.
pub struct SymbolTable {
    map: crate::ilk::View,
    /// The image's base, its TLS template's range, its stubs' address.
    pub base: u64,
    pub tls: Option<(u32, u32)>,
    pub stubs: Option<u32>,
    count: usize,
}

/// A global's place (see [`SymbolTable`]): where it is, and its stub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymbolPlace {
    pub target: crate::write::Target,
    pub stub: Option<u32>,
}

/// Writes the symbol table of the link `link` to `path`: each global's
/// name and place (see [`SymbolTable`]).
pub fn save_syms(
    side: &Side,
    link: Id,
    base: u64,
    tls: Option<(u32, u32)>,
    stubs: Option<u32>,
    globals: &[(&[u8], SymbolPlace)],
) -> std::io::Result<()> {
    use crate::write::Target;
    let mut entries: Vec<(Id, u64, u8, u32)> = turbonop_par::map(globals, 4096, |(name, p)| {
        let (value, kind) = match p.target {
            Target::None => (0, 0),
            Target::Rva(r) => (u64::from(r), 1),
            Target::Absolute(v) => (v, 2),
        };
        (stable_id(&[name]), value, kind, p.stub.unwrap_or(0))
    });
    turbonop_par::sort_by(&mut entries, |a, b| a.0.cmp(&b.0));
    entries.dedup_by_key(|e| e.0);
    let mut out = Vec::with_capacity(SYMS_HEAD + SYMS_ENTRY * entries.len());
    out.extend_from_slice(SYMS_MAGIC);
    out.extend_from_slice(&link.to_le_bytes());
    out.extend_from_slice(&base.to_le_bytes());
    let (lo, hi) = tls.unwrap_or((0, 0));
    for v in [lo, hi, stubs.unwrap_or(0), crate::n32(entries.len())] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for (h, value, kind, stub) in entries {
        out.extend_from_slice(&h.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
        out.extend_from_slice(&[kind, 0, 0, 0]);
        out.extend_from_slice(&stub.to_le_bytes());
    }
    side.write(&out)
}

/// The references side file's first bytes (`<out>.refs`).
const REFS_MAGIC: &[u8; 8] = b"TNREF016";

/// What each object of a link refers to, and which names a library's
/// member defines (`<out>.refs`, keyed by the link's id): for a patch of an
/// object whose references changed, to tell whether a full link would
/// still pull in the same library members. Written whole by a full link;
/// a patch appends the entries that changed, and a new index (see
/// [`save_references`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct References {
    /// The link's id ([`State::link`]).
    pub link: Id,
    /// The names a library's member (an import's too) defines, each one's
    /// [`stable_id`], sorted.
    pub members: Vec<Id>,
    /// Each object's (by key, sorted): its [`section_layouts`] and its
    /// [`references`].
    pub objects: Vec<ObjectReferences>,
}

/// One object's entry in [`References`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectReferences {
    pub key: Id,
    /// Its place among the link's files (the command line's objects
    /// first, in order): undefined names are searched for in the order
    /// they were first referred to.
    pub order: u32,
    /// Its [`section_layouts`]: what isn't any one section's, and each
    /// section's, by identity.
    pub layout: Id,
    pub sections: Vec<(Id, Id)>,
    /// Each section's form (see [`section_forms`]), in the order of
    /// `sections`.
    pub forms: Vec<Id>,
    /// Whether the link kept each section (a COMDAT another copy of which
    /// won isn't), in the order of `sections`.
    pub kept: Vec<bool>,
    /// Whether a patch may drop each (see [`is_droppable`]): plain code or
    /// data, or a thread-local variable; not a piece of a table the image
    /// reads whole.
    pub plain: Vec<bool>,
    /// For each section that's a piece of an initializer table (see
    /// [`is_initializer_piece`]), its name's [`stable_id`] (else 0), in the
    /// order of `sections`: a patch puts the piece of that name the object
    /// has now in its place.
    pub initializers: Vec<Id>,
    pub names: Vec<Id>,
    /// The external names it defines, each one's [`stable_id`], sorted.
    pub defines: Vec<Id>,
    /// The names it gives as weak externals (`??_E` destructors as
    /// aliases, `/ALTERNATENAME`-like defaults), sorted: a patch that
    /// removes it may take them out of the image (its file may be gone).
    pub weaks: Vec<Id>,
    /// Its `@comp.id` (0: none) and `@feat.00` (`u32::MAX`: none): what
    /// the Rich header and the VC_FEATURE record count it as, if a patch
    /// removes it (its file may be gone).
    pub comp_id: u32,
    pub feat_00: u32,
}

impl References {
    /// The link `r`'s (its id `link`).
    pub fn of(r: &Resolved, link: Id) -> References {
        use crate::resolve::Def;
        let files: Vec<(usize, &crate::resolve::File)> = r.files.iter().enumerate().collect();
        let mut objects: Vec<ObjectReferences> = turbonop_par::map(&files, 4, |&(f, file)| {
            let FileKind::Object { object, kept, .. } = &file.kind else {
                return None;
            };
            let name = identity_name(file);
            let (layout, sections) = section_layouts(&name, object);
            let forms = section_forms(&name, object)
                .into_iter()
                .map(|f| f.1)
                .collect();
            let ids = section_identities(&name, object);
            // (Each identity's section, the first that has it: found by a
            // map, not a search of all of them for each, as an object can
            // have tens of thousands.)
            let mut by_id: Map<Id, usize> = Map::default();
            by_id.reserve(ids.len());
            for (i, &id) in ids.iter().enumerate() {
                by_id.entry(id).or_insert(i);
            }
            let index = |id: &Id| by_id.get(id).copied();
            let kept = crate::resolve::sections_kept(object, kept);
            let kept = sections
                .iter()
                .map(|(id, _)| index(id).is_none_or(|i| kept.get(i).copied().unwrap_or(true)))
                .collect();
            let plain = sections
                .iter()
                .map(|(id, _)| {
                    index(id).is_some_and(|i| {
                        let sec = &object.sections[i];
                        may_drop(sec.name(object), sec.characteristics)
                    })
                })
                .collect();
            let initializers = sections
                .iter()
                .map(|(id, _)| {
                    index(id)
                        .map(|i| object.sections[i].name(object))
                        .filter(|n| is_initializer_piece(n))
                        .map_or(0, |n| stable_id(&[n]))
                })
                .collect();
            Some(ObjectReferences {
                initializers,
                key: object_key(file),
                order: crate::n32(f),
                layout,
                sections,
                forms,
                kept,
                plain,
                names: references(object),
                defines: definitions(object),
                weaks: weak_names(object),
                comp_id: object.comp_id.unwrap_or(0),
                feat_00: object.feat_00.unwrap_or(u32::MAX),
            })
        })
        .into_iter()
        .flatten()
        .collect();
        objects.sort_unstable_by_key(|o| o.key);
        // (A global's file, through its aliases: a few at most.)
        let file_of = |mut g: u32| -> Option<u32> {
            for _ in 0..16 {
                match r.globals.get(g as usize)?.def {
                    Def::Section { file, .. }
                    | Def::Common { file, .. }
                    | Def::ImportAddress(file)
                    | Def::ImportThunk(file) => return Some(file),
                    Def::Alias(to) => g = to,
                    _ => return None,
                }
            }
            None
        };
        let mut members: Vec<Id> = turbonop_par::map_range(r.globals.len(), 4096, |g| {
            let f = file_of(crate::n32(g))?;
            r.files
                .get(f as usize)?
                .library
                .map(|_| stable_id(&[r.globals[g].name]))
        })
        .into_iter()
        .flatten()
        .collect();
        members.sort_unstable();
        members.dedup();
        References {
            link,
            members,
            objects,
        }
    }

    /// The entry of the object whose key is `key`, if it has one.
    pub fn index_of(&self, key: Id) -> Option<usize> {
        self.objects.binary_search_by_key(&key, |o| o.key).ok()
    }

    /// Whether a full link would pull in the same members, in the same
    /// order, if object `i` referred to `names` instead: each name it no
    /// longer refers to, or newly does, that a library's member defines is
    /// referred to by an object before it. (A member is pulled in where
    /// its name is first referred to: a first reference moved can reorder
    /// them, and the imports with them; one after another's moves none.
    /// Names it newly refers to are the caller's to find in the image.)
    pub fn may_refer_to(&self, i: usize, names: &[Id]) -> bool {
        self.may_refer_to_if(i, names)
            .is_some_and(|(alone, imports)| alone.is_empty() && imports.is_empty())
    }

    /// [`References::may_refer_to`], or with names it newly refers to whose
    /// member an earlier object's reference to another of its names pulls
    /// in: those returned, each to be listed by one library only (else a
    /// library searched first would give the name a member the image
    /// hasn't); and the imports' names it refers to anew or no longer,
    /// each of whose DLLs an earlier object must import from (else the
    /// DLLs' order would change). `None`: no.
    pub fn may_refer_to_if(&self, i: usize, names: &[Id]) -> Option<(Vec<Id>, Vec<Id>)> {
        let me = &self.objects[i];
        let was = &me.names;
        let gone = was.iter().filter(|n| names.binary_search(n).is_err());
        let new = names.iter().filter(|n| was.binary_search(n).is_err());
        // (Whether an object before this one refers to any name `of`
        // defines: the member it is was pulled in there, at the latest.)
        let earlier = |of: &ObjectReferences| {
            self.objects
                .iter()
                .any(|o| o.order < me.order && intersect(&o.names, &of.defines))
        };
        let moves_none = |n: &Id| {
            self.members.binary_search(n).is_err()
                || self
                    .objects
                    .iter()
                    .any(|o| o.order < me.order && o.names.binary_search(n).is_ok())
        };
        // (Each object in the image that defines it, its member, pulled in
        // by an earlier object's reference to another of its names.)
        let pulled_earlier = |n: &Id| {
            let mut definers = self
                .objects
                .iter()
                .filter(|o| o.defines.binary_search(n).is_ok())
                .peekable();
            definers.peek().is_some() && definers.all(earlier)
        };
        // (Defined by none of the objects: an import, whose first
        // reference orders only the import tables, which are compared as
        // sets of names; it stays in the image while another object refers
        // to it.)
        let import = |n: &Id| {
            !self
                .objects
                .iter()
                .any(|o| o.defines.binary_search(n).is_ok())
        };
        let referred_elsewhere = |n: &Id| {
            self.objects
                .iter()
                .enumerate()
                .any(|(k, o)| k != i && o.names.binary_search(n).is_ok())
        };
        let mut imports = Vec::new();
        for n in gone {
            if moves_none(n) || pulled_earlier(n) {
                continue;
            }
            if !(import(n) && referred_elsewhere(n)) {
                return None;
            }
            imports.push(*n);
        }
        let mut alone = Vec::new();
        for n in new {
            if !moves_none(n) {
                if pulled_earlier(n) {
                } else if import(n) {
                    imports.push(*n);
                } else {
                    return None;
                }
                alone.push(*n);
            }
        }
        Some((alone, imports))
    }
}

/// Whether the sorted lists `a` and `b` have a name in common.
pub(crate) fn intersect(a: &[Id], b: &[Id]) -> bool {
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => return true,
        }
    }
    false
}

/// The references region's header (see [`save_references`]): its magic, the
/// link's id, the members' list (where, how many, their hash), the index
/// (where, how many entries), and how many of the region's bytes no longer
/// count (entries and lists since replaced).
const REFS_HEADER: usize = 8 + 16 + 8 + 4 + 16 + 8 + 4 + 8;

/// An index entry: an object's key, its order, its entry's place and
/// length, and its entry's hash.
const REFS_ENTRY: usize = 16 + 4 + 8 + 4 + 16;

/// One object's entry in the references region: all but its key and order
/// (the index's).
fn encode_object_references(o: &ObjectReferences) -> Vec<u8> {
    let mut out = Vec::with_capacity(48 + 49 * o.sections.len() + 16 * o.names.len());
    out.extend_from_slice(&o.layout.to_le_bytes());
    out.extend_from_slice(&o.comp_id.to_le_bytes());
    out.extend_from_slice(&o.feat_00.to_le_bytes());
    out.extend_from_slice(&crate::n32(o.sections.len()).to_le_bytes());
    for (((((id, l), &k), &p), f), &init) in o
        .sections
        .iter()
        .zip(&o.kept)
        .zip(&o.plain)
        .zip(&o.forms)
        .zip(&o.initializers)
    {
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&l.to_le_bytes());
        out.extend_from_slice(&f.to_le_bytes());
        out.push(u8::from(k) | u8::from(p) << 1 | u8::from(init != 0) << 2);
        // (An initializer table's piece: its name.)
        if init != 0 {
            out.extend_from_slice(&init.to_le_bytes());
        }
    }
    for list in [&o.names, &o.defines, &o.weaks] {
        out.extend_from_slice(&crate::n32(list.len()).to_le_bytes());
        for n in list {
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
    out
}

/// An object's entry (see [`encode_object_references`]), its key and order
/// given.
fn decode_object_references(data: &[u8], key: Id, order: u32) -> Option<ObjectReferences> {
    let mut r = Reader { data };
    let ids = |r: &mut Reader<'_>| -> Option<Vec<Id>> {
        let n = r.u32()? as usize;
        let (b, rest) = r.data.split_at_checked(16 * n)?;
        r.data = rest;
        let v: Vec<Id> = b
            .as_chunks::<16>()
            .0
            .iter()
            .map(|c| u128::from_le_bytes(*c))
            .collect();
        v.is_sorted().then_some(v)
    };
    let layout = r.u128()?;
    let (comp_id, feat_00) = (r.u32()?, r.u32()?);
    let n = r.count(49)?;
    let mut sections = Vec::with_capacity(n);
    let mut kept = Vec::with_capacity(n);
    let mut plain = Vec::with_capacity(n);
    let mut forms = Vec::with_capacity(n);
    let mut initializers = Vec::with_capacity(n);
    for _ in 0..n {
        sections.push((r.u128()?, r.u128()?));
        forms.push(r.u128()?);
        let (&k, rest) = r.data.split_first()?;
        r.data = rest;
        kept.push(k & 1 != 0);
        plain.push(k & 2 != 0);
        initializers.push(if k & 4 != 0 { r.u128()? } else { 0 });
    }
    let names = ids(&mut r)?;
    let defines = ids(&mut r)?;
    let weaks = ids(&mut r)?;
    r.data.is_empty().then_some(ObjectReferences {
        key,
        order,
        layout,
        sections,
        forms,
        kept,
        plain,
        initializers,
        names,
        defines,
        weaks,
        comp_id,
        feat_00,
    })
}

impl ObjectReferences {
    /// Whether it refers to the name (its [`stable_id`]) `n`: plainly, or
    /// as a weak external, whose definition elsewhere is what it gets.
    pub fn refers_to(&self, n: &Id) -> bool {
        self.names.binary_search(n).is_ok() || self.weaks.binary_search(n).is_ok()
    }
}

/// The references region's header and index, as read (see
/// [`save_references`]).
struct RefsHeader {
    link: Id,
    members: (u64, u32),
    members_hash: Id,
    index: (u64, u32),
    dead: u64,
}

fn refs_header(data: &[u8]) -> Option<RefsHeader> {
    let mut r = Reader {
        data: data.strip_prefix(REFS_MAGIC)?,
    };
    let link = r.u128()?;
    let members = (r.u64()?, r.u32()?);
    let members_hash = r.u128()?;
    let index = (r.u64()?, r.u32()?);
    let dead = r.u64()?;
    // (Each part inside the region.)
    let fits = |(at, n): (u64, u32), size: usize| {
        usize::try_from(at)
            .ok()
            .and_then(|at| at.checked_add(n as usize * size))
            .is_some_and(|end| end <= data.len())
    };
    (fits(members, 16) && fits(index, REFS_ENTRY)).then_some(RefsHeader {
        link,
        members,
        members_hash,
        index,
        dead,
    })
}

/// Each index entry: key, order, place, length, hash.
fn refs_index(data: &[u8], h: &RefsHeader) -> Vec<(Id, u32, u64, u32, Id)> {
    // (In the region: `refs_header` checked.)
    let at = usize::try_from(h.index.0).unwrap_or(0);
    data.get(at..at + h.index.1 as usize * REFS_ENTRY)
        .unwrap_or(&[])
        .as_chunks::<REFS_ENTRY>()
        .0
        .iter()
        .map(|e| {
            let mut r = Reader { data: e };
            (
                r.u128().unwrap_or(0),
                r.u32().unwrap_or(0),
                r.u64().unwrap_or(0),
                r.u32().unwrap_or(0),
                r.u128().unwrap_or(0),
            )
        })
        .collect()
}

/// Writes `refs` to its region. The region: a header ([`REFS_HEADER`]
/// bytes: magic, link, the members' list's place, count and hash, the
/// index's place and count, the dead bytes), then the members' list, each
/// object's entry ([`encode_object_references`]), and the index (by key:
/// [`REFS_ENTRY`] bytes each). A full link's written whole; a patch's (the
/// region the same link's) appends only the entries whose bytes changed
/// (each one's hash in the index), the members' list if it changed, and a
/// new index, then writes the header in place (its magic cleared first,
/// written last); unless as many of the region's bytes would be dead as
/// live, when it's written whole again.
pub fn save_references(side: &Side, refs: &References) -> std::io::Result<()> {
    // (Each object's entry, and its hash, on every core.)
    let entries: Vec<(Vec<u8>, Id)> = turbonop_par::map(&refs.objects, 64, |o| {
        let e = encode_object_references(o);
        let h = stable_id(&[&e]);
        (e, h)
    });
    let members_hash = stable_id(&[&refs
        .members
        .iter()
        .flat_map(|m| m.to_le_bytes())
        .collect::<Vec<u8>>()]);
    let header = |members: (u64, u32), index: (u64, u32), dead: u64| {
        let mut h = REFS_MAGIC.to_vec();
        h.extend_from_slice(&refs.link.to_le_bytes());
        h.extend_from_slice(&members.0.to_le_bytes());
        h.extend_from_slice(&members.1.to_le_bytes());
        h.extend_from_slice(&members_hash.to_le_bytes());
        h.extend_from_slice(&index.0.to_le_bytes());
        h.extend_from_slice(&index.1.to_le_bytes());
        h.extend_from_slice(&dead.to_le_bytes());
        h
    };
    let index_bytes = |places: &[(u64, u32)]| {
        let mut out = Vec::with_capacity(places.len() * REFS_ENTRY);
        for ((o, &(at, len)), (_, h)) in refs.objects.iter().zip(places).zip(&entries) {
            out.extend_from_slice(&o.key.to_le_bytes());
            out.extend_from_slice(&o.order.to_le_bytes());
            out.extend_from_slice(&at.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&h.to_le_bytes());
        }
        out
    };
    let members_bytes =
        || -> Vec<u8> { refs.members.iter().flat_map(|m| m.to_le_bytes()).collect() };
    // (A patch's: the region the same link's, its entries kept where their
    // bytes are the same.)
    if let Some(data) = side.read()
        && let Some(h) = refs_header(&data)
        && h.link == refs.link
    {
        let size = data.len() as u64;
        let old: Map<Id, (u64, u32, Id)> = refs_index(&data, &h)
            .into_iter()
            .map(|(k, _, at, len, hash)| (k, (at, len, hash)))
            .collect();
        let mut tail: Vec<u8> = Vec::new();
        let mut dead = h.dead;
        let mut places: Vec<(u64, u32)> = Vec::with_capacity(entries.len());
        for (o, (e, hash)) in refs.objects.iter().zip(&entries) {
            match old.get(&o.key) {
                Some(&(at, len, was)) if was == *hash => places.push((at, len)),
                was => {
                    if let Some(&(_, len, _)) = was {
                        dead += u64::from(len);
                    }
                    places.push((size + tail.len() as u64, crate::n32(e.len())));
                    tail.extend_from_slice(e);
                }
            }
        }
        // (Those removed: dead.)
        let keys: turbonop_hash::Set<Id> = refs.objects.iter().map(|o| o.key).collect();
        dead += old
            .iter()
            .filter(|(k, _)| !keys.contains(k))
            .map(|(_, v)| u64::from(v.1))
            .sum::<u64>();
        let mut members = h.members;
        if h.members_hash != members_hash {
            dead += u64::from(h.members.1) * 16;
            members = (size + tail.len() as u64, crate::n32(refs.members.len()));
            tail.extend_from_slice(&members_bytes());
        }
        dead += u64::from(h.index.1) * REFS_ENTRY as u64;
        let index = (size + tail.len() as u64, crate::n32(places.len()));
        tail.extend_from_slice(&index_bytes(&places));
        let total = size + tail.len() as u64;
        if dead <= total - dead {
            side.write_at(0, &[0u8; 8])?;
            side.append(&tail)?;
            let mut hd = header(members, index, dead);
            let magic: Vec<u8> = hd.drain(..8).collect();
            side.write_at(8, &hd)?;
            return side.write_at(0, &magic);
        }
    }
    // (Whole: header, members, entries, index.)
    let mut out = vec![0u8; REFS_HEADER];
    let members = (out.len() as u64, crate::n32(refs.members.len()));
    out.extend_from_slice(&members_bytes());
    let mut places: Vec<(u64, u32)> = Vec::with_capacity(entries.len());
    for (e, _) in &entries {
        places.push((out.len() as u64, crate::n32(e.len())));
        out.extend_from_slice(e);
    }
    let index = (out.len() as u64, crate::n32(places.len()));
    out.extend_from_slice(&index_bytes(&places));
    out[..REFS_HEADER].copy_from_slice(&header(members, index, 0));
    side.write(&out)
}

/// The references at `path` of the link `link`; `None` if they're
/// another's (or none, or damaged).
pub fn load_references(side: &Side, link: Id) -> Option<References> {
    let data = side.read_whole()?;
    let h = refs_header(&data)?;
    if h.link != link {
        return None;
    }
    let at = usize::try_from(h.members.0).ok()?;
    let members: Vec<Id> = data
        .get(at..at + 16 * h.members.1 as usize)?
        .as_chunks::<16>()
        .0
        .iter()
        .map(|c| u128::from_le_bytes(*c))
        .collect();
    let index = refs_index(&data, &h);
    // (Each entry decoded, on every core.)
    let objects: Vec<Option<ObjectReferences>> =
        turbonop_par::map(&index, 64, |&(key, order, at, len, _)| {
            let at = usize::try_from(at).ok()?;
            let e = data.get(at..at.checked_add(len as usize)?)?;
            decode_object_references(e, key, order)
        });
    let objects: Vec<ObjectReferences> = objects.into_iter().collect::<Option<_>>()?;
    let sorted = members.is_sorted() && objects.is_sorted_by_key(|o| o.key);
    sorted.then_some(References {
        link,
        members,
        objects,
    })
}

impl SymbolTable {
    /// The table at `path` of the link `link`; `None` if it is another's
    /// (or none, or damaged).
    pub fn open(side: &Side, link: Id) -> Option<SymbolTable> {
        let map = side.read()?;
        let mut r = Reader {
            data: map.strip_prefix(SYMS_MAGIC)?,
        };
        if r.u128()? != link {
            return None;
        }
        let base = r.u64()?;
        let (lo, hi, stubs, count) = (r.u32()?, r.u32()?, r.u32()?, r.u32()? as usize);
        if r.data.len() != SYMS_ENTRY * count {
            return None;
        }
        Some(SymbolTable {
            map,
            base,
            tls: (hi > lo).then_some((lo, hi)),
            stubs: (stubs != 0).then_some(stubs),
            count,
        })
    }

    /// The entry of the global named `name`, if the last image had it.
    fn index_of(&self, name: &[u8]) -> Option<usize> {
        self.index_of_key(stable_id(&[name]))
    }

    /// The entry of the global whose name's [`stable_id`] is `key`.
    fn index_of_key(&self, key: Id) -> Option<usize> {
        let entries = &self.map[SYMS_HEAD..];
        let at = |i: usize| -> u128 {
            u128::from_le_bytes(
                entries[SYMS_ENTRY * i..SYMS_ENTRY * i + 16]
                    .try_into()
                    .expect("16"),
            )
        };
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = usize::midpoint(lo, hi);
            match at(mid).cmp(&key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    /// The place of the global named `name`, if the last image had it.
    pub fn place(&self, name: &[u8]) -> Option<SymbolPlace> {
        use crate::write::Target;
        let i = self.index_of(name)?;
        let e = &self.map[SYMS_HEAD + SYMS_ENTRY * i..SYMS_HEAD + SYMS_ENTRY * (i + 1)];
        let value = u64::from_le_bytes(e[16..24].try_into().expect("8"));
        let stub = u32::from_le_bytes(e[28..32].try_into().expect("4"));
        let target = match e[24] {
            1 => Target::Rva(u32::try_from(value).ok()?),
            2 => Target::Absolute(value),
            _ => Target::None,
        };
        Some(SymbolPlace {
            target,
            stub: (stub != 0).then_some(stub),
        })
    }

    /// Where in its file the entries of the globals named `moved` are, and
    /// their new addresses (each one's RVA): for [`write_moved`].
    pub fn moved_entries(&self, moved: &[(&[u8], u32)]) -> Vec<(usize, u32)> {
        moved
            .iter()
            .filter_map(|&(name, rva)| {
                self.index_of(name)
                    .map(|i| (SYMS_HEAD + SYMS_ENTRY * i + 16, rva))
            })
            .collect()
    }
}

/// Adds to the symbol table at `path` the globals `added` (each one's name
/// and RVA; reached directly, no stub), the table sorted again and written
/// by way of a file beside it. An error if one is there already.
pub fn add_syms(side: &Side, added: &[(&[u8], u32)]) -> std::io::Result<()> {
    if added.is_empty() {
        return Ok(());
    }
    let bad = || std::io::Error::other("the symbol table isn't one");
    let data = side.read().ok_or_else(bad)?;
    let (head, body) = data.split_at_checked(SYMS_HEAD).ok_or_else(bad)?;
    let mut entries: Vec<[u8; SYMS_ENTRY]> = body.as_chunks::<SYMS_ENTRY>().0.to_vec();
    for &(name, rva) in added {
        let mut e = [0u8; SYMS_ENTRY];
        e[..16].copy_from_slice(&stable_id(&[name]).to_le_bytes());
        e[16..24].copy_from_slice(&u64::from(rva).to_le_bytes());
        e[24] = 1;
        entries.push(e);
    }
    let key = |e: &[u8; SYMS_ENTRY]| u128::from_le_bytes(e[..16].try_into().expect("16"));
    entries.sort_unstable_by_key(key);
    if entries.windows(2).any(|w| key(&w[0]) == key(&w[1])) {
        return Err(std::io::Error::other("a global added is there already"));
    }
    let mut out = head.to_vec();
    let n = SYMS_HEAD - 4;
    out[n..].copy_from_slice(&crate::n32(entries.len()).to_le_bytes());
    for e in &entries {
        out.extend_from_slice(e);
    }
    drop(data);
    side.write(&out)
}

/// Adds to the aliases' region (see [`crate::ilk::kind::ALIASES`]) the
/// names that are another global's: each one's, that global's first.
pub fn add_aliases(side: &Side, aliases: &[(&[u8], &[u8])]) -> std::io::Result<()> {
    let mut out = Vec::new();
    for (target, alias) in aliases {
        out.extend_from_slice(&stable_id(&[target]).to_le_bytes());
        out.extend_from_slice(&crate::n32(alias.len()).to_le_bytes());
        out.extend_from_slice(alias);
    }
    side.append(&out)
}

/// The other names of the globals `of` (their names' [`stable_id`]s), each
/// with the one it is a name of. `None` if the region can't be read.
pub fn aliases_of(side: &Side, of: &turbonop_hash::Set<Id>) -> Option<Vec<(Id, Vec<u8>)>> {
    let data = side.read()?;
    let mut r = Reader { data: &data };
    let mut found = Vec::new();
    while !r.data.is_empty() {
        let target = r.u128()?;
        let alias = r.bytes()?;
        if of.contains(&target) {
            found.push((target, alias.to_vec()));
        }
    }
    Some(found)
}

/// Marks the globals whose names' [`stable_id`]s are `gone` as no longer in
/// the image (their entries' kinds: none), in the symbol table at `path`
/// (`table`, open), in place.
pub fn write_gone(side: &Side, table: SymbolTable, gone: &[Id]) -> std::io::Result<()> {
    let at: Vec<usize> = gone
        .iter()
        .filter_map(|&k| table.index_of_key(k))
        .map(|i| SYMS_HEAD + SYMS_ENTRY * i + 24)
        .collect();
    drop(table);
    if at.is_empty() {
        return Ok(());
    }
    for a in at {
        side.write_at(a as u64, &[0])?;
    }
    Ok(())
}

/// Writes into the symbol table at `path` the moved globals' new addresses
/// (`entries`: see [`SymbolTable::moved_entries`]), in place.
pub fn write_moved(side: &Side, entries: &[(usize, u32)]) -> std::io::Result<()> {
    for &(at, rva) in entries {
        // (Its value, an RVA: its kind already is.)
        side.write_at(at as u64, &u64::from(rva).to_le_bytes())?;
    }
    Ok(())
}

/// The precompiled headers' hashes side file's first bytes.
const PCH_MAGIC: &[u8; 8] = b"TNPCH002";

/// Writes each precompiled header's records' hashes and flags (see
/// `merge::hash_records`), by its records' hash, to `path`.
pub fn save_pch_hashes(side: &Side, entries: &[(Id, &[(u128, u8)])]) -> std::io::Result<()> {
    let mut out = PCH_MAGIC.to_vec();
    out.extend_from_slice(&crate::n32(entries.len()).to_le_bytes());
    for (key, list) in entries {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&crate::n32(list.len()).to_le_bytes());
        for (h, f) in *list {
            out.extend_from_slice(&h.to_le_bytes());
            out.push(*f);
        }
    }
    side.write(&out)
}

/// The precompiled headers' hashes at `path` (see [`save_pch_hashes`]);
/// none if there are none (or they're damaged).
pub fn load_pch_hashes(side: &Side) -> Map<Id, Vec<(u128, u8)>> {
    let read = || -> Option<Map<Id, Vec<(u128, u8)>>> {
        let data = side.read()?;
        let mut r = Reader {
            data: data.strip_prefix(PCH_MAGIC)?,
        };
        let mut out = Map::default();
        for _ in 0..r.u32()? {
            let key = r.u128()?;
            let n = r.u32()? as usize;
            let (bytes, rest) = r.data.split_at_checked(17 * n)?;
            r.data = rest;
            let list = bytes
                .as_chunks::<17>()
                .0
                .iter()
                .map(|e| (u128::from_le_bytes(e[..16].try_into().expect("16")), e[16]))
                .collect();
            out.insert(key, list);
        }
        r.data.is_empty().then_some(out)
    };
    read().unwrap_or_default()
}

/// The type servers' hashes side file's first bytes.
const TSH_MAGIC: &[u8; 8] = b"TNTSH004";

/// How many of a type server's records one of [`ServerHashes`]' chunk
/// ids is of: each chunk's bytes hashed apart, on every core.
pub const SERVER_CHUNK: usize = 4096;

/// What a patch kept of a type server: its types' and ids' counts, their
/// records' bytes' hashes ([`SERVER_CHUNK`] records each, the last
/// perhaps fewer), their records' hashes (see
/// `merge::Prehashed::pdb_with_prefix`), and their indices in the PDB the
/// patch wrote (0 for none; see [`TypeServers`]' key).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerHashes {
    pub counts: [u32; 2],
    pub chunks: [Vec<Id>; 2],
    pub hashes: [Vec<u128>; 2],
    pub indices: [Vec<u32>; 2],
}

impl ServerHashes {
    /// The same, its records' hashes `hashes`.
    pub fn with_hashes(mut self, hashes: [Vec<u128>; 2]) -> ServerHashes {
        self.hashes = hashes;
        self
    }
}

/// The type servers' side file (`<pdb>.tsh`): the PDB whose indices they
/// hold (its key: the indices are only that PDB's), and each server's
/// hashes, by path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypeServers {
    pub key: Option<PdbKey>,
    pub servers: Map<String, ServerHashes>,
}

/// Writes the type servers' hashes (`servers`: by path), their indices
/// those of the PDB `key`, to `path`.
pub fn save_server_hashes(
    side: &Side,
    key: PdbKey,
    servers: &[(String, ServerHashes)],
) -> std::io::Result<()> {
    let mut out = TSH_MAGIC.to_vec();
    out.extend_from_slice(&key.guid);
    out.extend_from_slice(&key.age.to_le_bytes());
    out.extend_from_slice(&crate::n32(servers.len()).to_le_bytes());
    for (p, s) in servers {
        out.extend_from_slice(&crate::n32(p.len()).to_le_bytes());
        out.extend_from_slice(p.as_bytes());
        for k in 0..2 {
            out.extend_from_slice(&s.counts[k].to_le_bytes());
            out.extend_from_slice(&crate::n32(s.chunks[k].len()).to_le_bytes());
            for c in &s.chunks[k] {
                out.extend_from_slice(&c.to_le_bytes());
            }
            out.extend_from_slice(&crate::n32(s.hashes[k].len()).to_le_bytes());
            for h in &s.hashes[k] {
                out.extend_from_slice(&h.to_le_bytes());
            }
            out.extend_from_slice(&crate::n32(s.indices[k].len()).to_le_bytes());
            for v in &s.indices[k] {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
    }
    side.write(&out)
}

/// The precompiled headers' indices side's first bytes.
const PCH_INDICES_MAGIC: &[u8; 8] = b"TNPCI002";

/// Writes each precompiled header's records' indices in the PDB `guid`
/// (by its records' hash; 0 for a record not numbered): its users' records
/// map to them in the next link that updates that PDB, not looked up.
pub fn save_pch_indices(
    side: &Side,
    guid: [u8; 16],
    entries: &[(Id, &[u32])],
) -> std::io::Result<()> {
    let mut out = PCH_INDICES_MAGIC.to_vec();
    out.extend_from_slice(&guid);
    out.extend_from_slice(&crate::n32(entries.len()).to_le_bytes());
    for (key, list) in entries {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&crate::n32(list.len()).to_le_bytes());
        for v in *list {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    side.write(&out)
}

/// The precompiled headers' indices in the PDB `guid` (see
/// [`save_pch_indices`]); none if they're another PDB's (or none, or
/// damaged).
pub fn load_pch_indices(side: &Side, guid: [u8; 16]) -> Map<Id, Vec<u32>> {
    let read = || -> Option<Map<Id, Vec<u32>>> {
        let data = side.read()?;
        let rest = data.strip_prefix(PCH_INDICES_MAGIC)?;
        let (g, rest) = rest.split_first_chunk::<16>()?;
        if *g != guid {
            return None;
        }
        let mut r = Reader { data: rest };
        let mut out = Map::default();
        for _ in 0..r.u32()? {
            let key = r.u128()?;
            let n = r.u32()? as usize;
            let list = (0..n).map(|_| r.u32()).collect::<Option<Vec<u32>>>()?;
            out.insert(key, list);
        }
        Some(out)
    };
    read().unwrap_or_default()
}

/// The type servers' hashes at `path` (see [`save_server_hashes`]); none
/// if there are none (or they're damaged).
pub fn load_server_hashes(side: &Side) -> TypeServers {
    let read = || -> Option<TypeServers> {
        let data = side.read()?;
        let mut r = Reader {
            data: data.strip_prefix(TSH_MAGIC)?,
        };
        let (guid, rest) = r.data.split_first_chunk::<16>()?;
        r.data = rest;
        let key = PdbKey {
            guid: *guid,
            age: r.u32()?,
        };
        let mut out = Map::default();
        for _ in 0..r.u32()? {
            let p = String::from_utf8(r.bytes()?.to_vec()).ok()?;
            let mut s = ServerHashes::default();
            for k in 0..2 {
                s.counts[k] = r.u32()?;
                for _ in 0..r.u32()? {
                    s.chunks[k].push(r.u128()?);
                }
                let n = r.u32()? as usize;
                let (b, rest) = r.data.split_at_checked(16 * n)?;
                r.data = rest;
                s.hashes[k] = b
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|c| u128::from_le_bytes(*c))
                    .collect();
                let n = r.u32()? as usize;
                let (b, rest) = r.data.split_at_checked(4 * n)?;
                r.data = rest;
                s.indices[k] = b
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32::from_le_bytes(*c))
                    .collect();
            }
            out.insert(p, s);
        }
        r.data.is_empty().then_some(TypeServers {
            key: Some(key),
            servers: out,
        })
    };
    read().unwrap_or_default()
}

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
    pub publics: Id,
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
    keys: Vec<(Box<[u8]>, u16)>,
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
    fn module_index(&self, i: usize) -> Option<(Vec<u8>, u16)> {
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

    fn shared_at(&self, i: usize) -> Option<(Id, SharedRecord)> {
        let at = self.shared_at + 28 * i;
        read_shared(&mut Reader {
            data: self.view.get(at..at + 28)?,
        })
    }

    fn find_shared(&self, h: Id) -> Option<SharedRecord> {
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
    pub fn indices(&self) -> Vec<(Vec<u8>, u16)> {
        let mut out: Vec<(Vec<u8>, u16)> = self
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

    pub fn len(&self) -> usize {
        self.keys().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The records kept once of a [`GsiState`]: its base's, read where they
/// are, and those changed since (`None`: removed).
#[derive(Clone, Debug, Default)]
pub struct GsiShared {
    base: Option<std::sync::Arc<GsiBase>>,
    changed: Map<Id, Option<SharedRecord>>,
}

impl GsiShared {
    pub fn get(&self, h: &Id) -> Option<SharedRecord> {
        if let Some(r) = self.changed.get(h) {
            return *r;
        }
        self.base.as_ref()?.find_shared(*h)
    }

    /// `h`'s record, to change (copied from the base first).
    pub fn get_mut(&mut self, h: &Id) -> Option<&mut SharedRecord> {
        if !self.changed.contains_key(h) {
            let r = self.base.as_ref()?.find_shared(*h)?;
            self.changed.insert(*h, Some(r));
        }
        self.changed.get_mut(h)?.as_mut()
    }

    pub fn insert(&mut self, h: Id, r: SharedRecord) {
        self.changed.insert(h, Some(r));
    }

    pub fn remove(&mut self, h: &Id) {
        self.changed.insert(*h, None);
    }

    /// Every record, by hash, sorted.
    pub fn all(&self) -> Vec<(Id, SharedRecord)> {
        let mut out: Vec<(Id, SharedRecord)> = self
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
    pub fn add_one(&mut self, h: Id, r: SharedRecord) {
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
    pub index: u16,
    /// Its records of its own: each one's offset and length.
    pub own: Vec<(u32, u32)>,
    /// Its records kept once, by their bytes' hash.
    pub shared: Vec<Id>,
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
pub fn publics_hash(publics: &[turbonop_pdb_write::gsi::Public]) -> Id {
    const STRETCH: usize = 1 << 15;
    let parts: Vec<Id> = turbonop_par::map_range(publics.len().div_ceil(STRETCH), 1, |k| {
        let list = &publics[k * STRETCH..((k + 1) * STRETCH).min(publics.len())];
        list.iter()
            .fold(0u128, |sum, p| sum.wrapping_add(public_id(p)))
    });
    parts.iter().fold(0u128, |a, &b| a.wrapping_add(b))
}

/// One public's hash, a term of [`publics_hash`]'s sum.
pub fn public_id(p: &turbonop_pdb_write::gsi::Public) -> Id {
    let mut place = [0u8; 10];
    place[..4].copy_from_slice(&p.flags.to_le_bytes());
    place[4..6].copy_from_slice(&p.segment.to_le_bytes());
    place[6..].copy_from_slice(&p.offset.to_le_bytes());
    stable_id(&[&p.name, &place])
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
    out.extend_from_slice(&u32::from(m.index).to_le_bytes());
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

fn put_shared(out: &mut Vec<u8>, h: Id, r: &SharedRecord) {
    out.extend_from_slice(&h.to_le_bytes());
    for v in [r.offset, r.len, r.count] {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn read_module(r: &mut Reader<'_>) -> Option<(Vec<u8>, ModuleGsi)> {
    let key = r.bytes()?.to_vec();
    let index = u16::try_from(r.u32()?).ok()?;
    let mut m = ModuleGsi {
        index,
        ..ModuleGsi::default()
    };
    for _ in 0..r.u32()? {
        m.own.push((r.u32()?, r.u32()?));
    }
    for _ in 0..r.u32()? {
        m.shared.push(r.u128()?);
    }
    Some((key, m))
}

fn read_shared(r: &mut Reader<'_>) -> Option<(Id, SharedRecord)> {
    let h = r.u128()?;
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
    shared: &[Id],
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
        publics: r.u128()?,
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
        keys.push((key, u16::try_from(r.u32()?).ok()?));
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
                let h = r.u128()?;
                g.shared.remove(&h);
            }
            _ => return None,
        }
    }
    Some(g)
}

/// Writes `s` to `side`.
pub fn save(side: &Side, s: &State) -> std::io::Result<()> {
    side.write(&encode(s))
}

/// Reads the state in `side`; `None` if there is none, or it isn't one
/// (an older format, a damaged file).
pub fn load(side: &Side) -> Option<State> {
    load_with_offsets(side).map(|x| x.0)
}

/// Where a state file's fixed-size records are (see
/// [`update_records`]): each list's first's offset in the file, and each
/// input's stamp's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Offsets {
    places: usize,
    types: usize,
    objects: usize,
    stamps: usize,
    shapes: usize,
    inputs: Vec<usize>,
    /// Each library's stamp's.
    libraries: Vec<usize>,
    /// Each section's virtual size's.
    sections: Vec<usize>,
    /// The stubs' encoded bytes': where, how many.
    stubs: (usize, usize),
}

/// A place's bytes in a state file: its identity, RVA, size and room.
const PLACE_BYTES: usize = 28;

/// [`load`], and where its fixed-size records are.
pub fn load_with_offsets(side: &Side) -> Option<(State, Offsets)> {
    load_state(side, true)
}

/// [`load_with_offsets`] for a patch relink, which updates the state's
/// records in place ([`update_records`]) and never asks for its stubs:
/// they aren't read (most of the file, after the places).
pub fn load_for_patch(side: &Side) -> Option<(State, Offsets)> {
    load_state(side, false)
}

/// Reads `s`'s stubs (a patch's state, which left them unread: see
/// [`load_for_patch`]) from its file at `path` (its records at `o`), so
/// that it can be written whole.
pub fn read_stubs(side: &Side, s: &mut State, o: &Offsets) -> std::io::Result<()> {
    if !s.stubs.unread {
        return Ok(());
    }
    let data = side
        .read()
        .ok_or_else(|| std::io::Error::other("no state"))?;
    let raw = data
        .get(o.stubs.0..o.stubs.0 + o.stubs.1)
        .ok_or_else(|| std::io::Error::other("the state isn't one"))?;
    s.stubs.raw = raw.to_vec();
    s.stubs.unread = false;
    Ok(())
}

/// [`load_with_offsets`]: the stubs read if `stubs`.
fn load_state(side: &Side, stubs: bool) -> Option<(State, Offsets)> {
    // (Mapped, not read: it's tens of megabytes, its places most of it,
    // which are read where they are.)
    let map = std::sync::Arc::new(side.read_whole()?);
    let data: &[u8] = &map[..];
    let mut o = Offsets::default();
    let mut r = Reader {
        data: data.strip_prefix(MAGIC)?,
    };
    let at = |r: &Reader<'_>| data.len() - r.data.len();
    let mut s = State {
        link: r.u128()?,
        ..State::default()
    };
    for _ in 0..r.u32()? {
        let name = r.bytes()?.to_vec();
        let (characteristics, rva) = (r.u32()?, r.u32()?);
        o.sections.push(at(&r));
        s.sections.push(SectionState {
            name,
            characteristics,
            rva,
            virtual_size: r.u32()?,
            file_offset: r.u32()?,
            raw_size: r.u32()?,
        });
    }
    let n = r.u32()? as usize;
    o.places = at(&r);
    // (Read where they are, not decoded: see [`Places`].)
    let (_, rest) = r.data.split_at_checked(PLACE_BYTES * n)?;
    r.data = rest;
    s.places = Places::read(map.clone(), o.places, n);
    let (n, room) = (r.u32()?, r.u32()?);
    s.stub_room = room;
    let raw = r.bytes()?;
    o.stubs = (at(&r) - raw.len(), raw.len());
    s.stubs = Stubs {
        count: n,
        raw: if stubs { raw.to_vec() } else { Vec::new() },
        map: std::sync::OnceLock::new(),
        unread: !stubs,
    };
    let n = r.u32()?;
    o.types = at(&r);
    for _ in 0..n {
        s.types.push((r.u128()?, r.u128()?));
    }
    let n = r.u32()?;
    o.objects = at(&r);
    for _ in 0..n {
        s.objects.push((r.u128()?, r.u128()?));
    }
    let n = r.u32()?;
    o.stamps = at(&r);
    for _ in 0..n {
        let name = r.u128()?;
        let stamp = [r.u64()?, r.u64()?, r.u64()?, r.u64()?];
        s.stamps.push((name, stamp, r.u128()?, r.u128()?));
    }
    let n = r.u32()?;
    o.shapes = at(&r);
    for _ in 0..n {
        s.shapes.push((r.u128()?, r.u128()?));
    }
    s.command = r.u128()?;
    for _ in 0..r.u32()? {
        s.command_inputs
            .push(String::from_utf8(r.bytes()?.to_vec()).ok()?);
    }
    s.order = r.u128()?;
    let stamped = |r: &mut Reader<'_>| -> Option<Option<Stamp>> {
        let (&flag, rest) = r.data.split_first()?;
        r.data = rest;
        let st = [r.u64()?, r.u64()?, r.u64()?, r.u64()?];
        Some((flag != 0).then_some(st))
    };
    for (k, list) in [&mut s.inputs, &mut s.libraries].into_iter().enumerate() {
        for _ in 0..r.u32()? {
            let path = String::from_utf8(r.bytes()?.to_vec()).ok()?;
            if k == 0 {
                o.inputs.push(at(&r));
            } else {
                o.libraries.push(at(&r));
            }
            list.push((path, stamped(&mut r)?));
        }
    }
    for _ in 0..r.u32()? {
        let order = r.u128()?;
        let names = (0..r.u32()?)
            .map(|_| Some((r.u128()?, r.u128()?)))
            .collect::<Option<_>>()?;
        let found_by = (0..r.u32()?)
            .map(|_| Some((r.u128()?, r.u128()?)))
            .collect::<Option<_>>()?;
        s.layouts.push(LibraryLayout {
            order,
            names,
            found_by,
        });
    }
    for _ in 0..r.u32()? {
        let key = r.u128()?;
        s.kept.push((key, r.bytes()?.to_vec()));
    }
    for _ in 0..r.u32()? {
        let signature = r.u32()?;
        let path = String::from_utf8(r.bytes()?.to_vec()).ok()?;
        let member = match r.u32()? {
            0 => None,
            1 => Some((r.u32()?, r.u32()?)),
            _ => return None,
        };
        s.pch.push(PchObject {
            signature,
            path,
            member,
        });
    }
    s.image = stamped(&mut r)?;
    // (Written sorted: kept so, but checked.)
    if !s.stamps.is_sorted_by_key(|x| x.0) {
        return None;
    }
    let mut s = r.data.is_empty().then_some(s)?;
    // (The overlay, if patches left one: applied. One not this state's
    // stands for a state that can't be trusted.)
    if let Some(data) = side.sibling(crate::ilk::kind::OVERLAY).read() {
        apply_overlay(&mut s, &data)?;
    }
    Some((s, o))
}

/// The overlay's first bytes (and its format's version).
const OVERLAY_MAGIC: &[u8; 8] = b"TNOVL001";

/// The state's overlay (region [`crate::ilk::kind::OVERLAY`]): what patches
/// changed since the state was written whole that its fixed-size records
/// can't hold, so that a patch adding a place (a function, with `/Gy`)
/// writes this, not the state: the link's id, how many places the state's
/// file has; the places added (identity, RVA, size, room) and those of the
/// file removed (identity); the objects whose kept bits changed (key,
/// bits).
pub fn encode_overlay(s: &State) -> Vec<u8> {
    let (extra, gone) = s.places.overlay();
    let mut out = OVERLAY_MAGIC.to_vec();
    out.extend_from_slice(&s.link.to_le_bytes());
    out.extend_from_slice(&crate::n32(s.places.base_len()).to_le_bytes());
    out.extend_from_slice(&crate::n32(extra.len()).to_le_bytes());
    for (id, p) in &extra {
        out.extend_from_slice(&id.to_le_bytes());
        for v in [p.rva, p.size, p.room] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    out.extend_from_slice(&crate::n32(gone.len()).to_le_bytes());
    for id in &gone {
        out.extend_from_slice(&id.to_le_bytes());
    }
    let kept: Vec<&(Id, Vec<u8>)> = s
        .kept_overlay
        .iter()
        .filter_map(|k| {
            s.kept
                .binary_search_by_key(k, |e| e.0)
                .ok()
                .map(|i| &s.kept[i])
        })
        .collect();
    out.extend_from_slice(&crate::n32(kept.len()).to_le_bytes());
    for (key, bits) in kept {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&crate::n32(bits.len()).to_le_bytes());
        out.extend_from_slice(bits);
    }
    out
}

/// The overlay `data` (see [`encode_overlay`]) applied to `s`, read from
/// its file. `None` if it isn't this state's.
fn apply_overlay(s: &mut State, data: &[u8]) -> Option<()> {
    let mut r = Reader {
        data: data.strip_prefix(OVERLAY_MAGIC)?,
    };
    if r.u128()? != s.link || r.u32()? as usize != s.places.base_len() {
        return None;
    }
    let n = r.count(28)?;
    let mut extra = Vec::with_capacity(n);
    for _ in 0..n {
        let id = r.u128()?;
        extra.push((
            id,
            Place {
                rva: r.u32()?,
                size: r.u32()?,
                room: r.u32()?,
            },
        ));
    }
    let n = r.count(16)?;
    let mut gone = Vec::with_capacity(n);
    for _ in 0..n {
        gone.push(r.u128()?);
    }
    s.places.apply_overlay(extra, &gone)?;
    let n = r.count(20)?;
    let mut keys = Vec::with_capacity(n);
    for _ in 0..n {
        let key = r.u128()?;
        let bits = r.bytes()?.to_vec();
        let i = s.kept.binary_search_by_key(&key, |e| e.0).ok()?;
        s.kept[i].1 = bits;
        keys.push(key);
    }
    keys.sort_unstable();
    s.kept_overlay = keys;
    r.data.is_empty().then_some(())
}

/// The records of a state a patch changed, by their indices (see
/// [`update_records`]).
#[derive(Clone, Debug, Default)]
pub struct ChangedRecords {
    pub places: Vec<usize>,
    pub types: Vec<usize>,
    pub objects: Vec<usize>,
    pub stamps: Vec<usize>,
    pub shapes: Vec<usize>,
    pub inputs: Vec<usize>,
    /// Libraries whose stamp changed.
    pub libraries: Vec<usize>,
    /// Sections whose virtual size changed.
    pub sections: Vec<usize>,
}

/// Writes into the state file at `path` (whose records are at `o`: see
/// [`load_with_offsets`]) `s`'s records at the indices given: places,
/// types, objects, stamps, inputs' stamps; and its image's stamp. The
/// magic cleared first and written last: a write cut short leaves no
/// state.
pub fn update_records(
    side: &Side,
    s: &State,
    o: &Offsets,
    changed: &ChangedRecords,
) -> std::io::Result<()> {
    let ChangedRecords {
        places,
        types,
        objects,
        stamps,
        shapes,
        inputs,
        libraries,
        sections,
    } = changed;
    let put = |_: &mut (), at: usize, b: &[u8]| side.write_at(at as u64, b);
    let mut f = ();
    put(&mut f, 0, &[0u8; 8])?;
    for &i in places {
        // (An added place: the overlay's, written apart.)
        if !s.places.in_file(i) {
            continue;
        }
        let (id, p) = s.places.entry(i);
        let mut b = id.to_le_bytes().to_vec();
        for v in [p.rva, p.size, p.room] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        put(&mut f, o.places + 28 * i, &b)?;
    }
    for (list, base, idx) in [
        (&s.types, o.types, types.as_slice()),
        (&s.objects, o.objects, objects.as_slice()),
        (&s.shapes, o.shapes, shapes.as_slice()),
    ] {
        for &i in idx {
            let (k, v) = list[i];
            put(
                &mut f,
                base + 32 * i,
                &[k.to_le_bytes(), v.to_le_bytes()].concat(),
            )?;
        }
    }
    for &i in stamps {
        let (k, st, h, form) = s.stamps[i];
        let mut b = k.to_le_bytes().to_vec();
        for v in st {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&h.to_le_bytes());
        b.extend_from_slice(&form.to_le_bytes());
        put(&mut f, o.stamps + 80 * i, &b)?;
    }
    let stamped = |st: Option<Stamp>| {
        let mut b = vec![u8::from(st.is_some())];
        for v in st.unwrap_or_default() {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b
    };
    for &i in inputs {
        put(&mut f, o.inputs[i], &stamped(s.inputs[i].1))?;
    }
    for &i in libraries {
        put(&mut f, o.libraries[i], &stamped(s.libraries[i].1))?;
    }
    for &i in sections {
        put(
            &mut f,
            o.sections[i],
            &s.sections[i].virtual_size.to_le_bytes(),
        )?;
    }
    let len = usize::try_from(side.size().unwrap_or(0)).unwrap_or(0);
    put(&mut f, len - 33, &stamped(s.image))?;
    put(&mut f, 0, MAGIC)
}

struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (v, rest) = self.data.split_first_chunk::<4>()?;
        self.data = rest;
        Some(u32::from_le_bytes(*v))
    }

    fn u64(&mut self) -> Option<u64> {
        let (v, rest) = self.data.split_first_chunk::<8>()?;
        self.data = rest;
        Some(u64::from_le_bytes(*v))
    }

    fn u128(&mut self) -> Option<u128> {
        let (v, rest) = self.data.split_first_chunk::<16>()?;
        self.data = rest;
        Some(u128::from_le_bytes(*v))
    }

    /// A count of records of at least `each` bytes, which what is left
    /// has room for (a damaged count isn't room to make).
    fn count(&mut self, each: usize) -> Option<usize> {
        let n = self.u32()? as usize;
        (n.checked_mul(each)? <= self.data.len()).then_some(n)
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        let v = self.data.get(..n)?;
        self.data = &self.data[n..];
        Some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn side_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("turbonop-{name}-{}", std::process::id()));
        // (Empty: an earlier run of the same process id leaves its files,
        // an overlay a state written whole here doesn't take away.)
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A stub keeps its number; a new one takes the lowest free, those given
    /// up among them, so that the numbers stay within their room.
    #[test]
    fn new_stubs_take_the_numbers_given_up() {
        assert_eq!(
            stub_numbers(&[Some(1), None, Some(2), Some(5), None, None]),
            [1, 0, 2, 5, 3, 4]
        );
        assert_eq!(stub_numbers(&[None, None]), [0, 1]);
    }

    /// The hashes table: written whole, then updates' new records added
    /// (under the PDB's next age), each record found at its index; another
    /// age's table is none; the delta folded into the base in time.
    #[test]
    fn record_hashes_are_a_table_updated_per_link() {
        use turbonop_pdb_write::merge::KnownIndices;
        let dir = side_dir("hashes");
        let path = dir.join("p.hashes");
        let key = |age| PdbKey { guid: [7; 16], age };
        // (Types 0x1000.., ids 0x1000..: hashes h(i) for the i-th record,
        // types first.)
        let h = |i: u32| u128::from(i).wrapping_mul(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835);
        let mut types: Vec<u128> = (0..40).map(h).collect();
        let mut ids: Vec<u128> = (1000..1010).map(h).collect();
        save_hashes(
            &crate::ilk::write_side(&path),
            key(1),
            &[types.clone(), ids.clone()],
            None,
        )
        .unwrap();
        let check = |age: u32, types: &[u128], ids: &[u128]| {
            let t = KnownTable::open(&crate::ilk::read_side(&path), key(age)).unwrap();
            assert_eq!(t.counts(), [crate::n32(types.len()), crate::n32(ids.len())]);
            for (i, &x) in types.iter().enumerate() {
                assert_eq!(t.index_of(x), Some(0x1000 + crate::n32(i)));
            }
            for (i, &x) in ids.iter().enumerate() {
                assert_eq!(t.index_of(x), Some(0x1000 + crate::n32(i)));
            }
            assert_eq!(t.index_of(h(5000)), None);
        };
        check(1, &types, &ids);
        let mut sizes = Vec::new();
        for age in 2..12u32 {
            let counts = [crate::n32(types.len()), crate::n32(ids.len())];
            let new_t: Vec<u128> = (0..2).map(|k| h(100 + 10 * age + k)).collect();
            let new_i: Vec<u128> = vec![h(2000 + age)];
            save_hashes(
                &crate::ilk::write_side(&path),
                key(age),
                &[new_t.clone(), new_i.clone()],
                Some((key(age - 1), counts)),
            )
            .unwrap();
            types.extend(new_t);
            ids.extend(new_i);
            check(age, &types, &ids);
            assert!(KnownTable::open(&crate::ilk::read_side(&path), key(age - 1)).is_none());
            sizes.push(crate::ilk::read_side(&path).size().unwrap());
        }
        // (The file holds each record once, base or delta.)
        let last = *sizes.last().unwrap();
        assert_eq!(
            last,
            (HASHES_HEAD + HASH_ENTRY * (types.len() + ids.len())) as u64
        );
        // (An update of a table that isn't there: none, rather than one of
        // the new records alone.)
        save_hashes(
            &crate::ilk::write_side(&path),
            key(20),
            &[vec![h(9)], vec![]],
            Some((key(19), [1, 0])),
        )
        .unwrap();
        assert!(crate::ilk::read_side(&path).read().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The globals file: the changed modules' appended, the later of a key
    /// the one read; rewritten whole once it would be over twice what it
    /// holds.
    #[test]
    fn module_globals_are_appended_and_compacted() {
        let dir = side_dir("globals");
        let path = dir.join("p.globals");
        let key = |age| PdbKey { guid: [9; 16], age };
        let g = |k: &str, r: &[u8], unchanged| ModuleGlobals {
            key: k.as_bytes().to_vec(),
            records: r.to_vec(),
            unchanged,
        };
        let big = vec![5u8; 1000];
        save_globals(
            &crate::ilk::write_side(&path),
            key(1),
            &[g("a", &big, false), g("b", b"bb", false)],
            None,
            None,
        )
        .unwrap();
        let whole = crate::ilk::read_side(&path).size().unwrap();
        save_globals(
            &crate::ilk::write_side(&path),
            key(2),
            &[g("a", &[], true), g("b", b"BBB", false)],
            Some(key(1)),
            load_globals(&crate::ilk::read_side(&path), key(1)),
        )
        .unwrap();
        let kept = load_globals(&crate::ilk::read_side(&path), key(2)).unwrap();
        assert_eq!(kept.get(b"a"), Some(&big[..]));
        assert_eq!(kept.get(b"b"), Some(&b"BBB"[..]));
        assert_eq!(kept.get(b"c"), None);
        drop(kept);
        assert_eq!(
            crate::ilk::read_side(&path).size().unwrap(),
            whole + 8 + 1 + 3
        );
        assert!(load_globals(&crate::ilk::read_side(&path), key(1)).is_none());
        // (The big one changed, again and again: compacted.)
        for age in 3..8 {
            let changed = vec![u8::try_from(age).unwrap(); 1000];
            save_globals(
                &crate::ilk::write_side(&path),
                key(age),
                &[g("a", &changed, false), g("b", &[], true)],
                Some(key(age - 1)),
                load_globals(&crate::ilk::read_side(&path), key(age - 1)),
            )
            .unwrap();
            let kept = load_globals(&crate::ilk::read_side(&path), key(age)).unwrap();
            assert_eq!(kept.get(b"a"), Some(&changed[..]));
            assert_eq!(kept.get(b"b"), Some(&b"BBB"[..]));
            drop(kept);
            assert!(crate::ilk::read_side(&path).size().unwrap() <= 2 * whole + 28);
        }
        assert!(globals_are(&crate::ilk::read_side(&path), key(7)));
        // (Written whole, an unchanged module's records not at hand: no
        // file, of no PDB, rather than one without them.)
        save_globals(
            &crate::ilk::write_side(&path),
            key(8),
            &[g("a", b"new", false), g("b", &[], true)],
            Some(key(1)),
            None,
        )
        .unwrap();
        assert!(crate::ilk::read_side(&path).read().is_none());
        assert!(!globals_are(&crate::ilk::read_side(&path), key(8)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_identity_is_stable_and_tells_its_parts_apart() {
        // (The same in every process: a value fixed here.)
        let a = stable_id(&[b"a.obj", b".text$mn"]);
        assert_eq!(a, stable_id(&[b"a.obj", b".text$mn"]));
        assert_ne!(a, 0);
        // (Where one part ends and the next begins counts.)
        assert_ne!(a, stable_id(&[b"a.ob", b"j.text$mn"]));
        assert_ne!(a, stable_id(&[b"a.obj", b".text$mn", b""]));
        // (A word's top bit, changed, moves to one bit alone: the lanes
        // rotate apart, so that no one change of the next word undoes it
        // in both. Rotated alike, it did: bit 28.)
        let words = |a: u64, b: u64| stable_id(&[&[a.to_le_bytes(), b.to_le_bytes()].concat()]);
        for bit in 0..64 {
            assert_ne!(words(1, 2), words(1 ^ 1 << 63, 2 ^ 1 << bit), "bit {bit}");
        }
        // (Fixed: a change of the hash makes every state file stale, so a
        // new format's version with it.)
        assert_eq!(a, 0x07ec_f918_fe50_01c0_5753_5dad_dd41_7468);
    }

    #[test]
    fn a_state_reads_back_as_written() {
        let mut s = State {
            sections: vec![SectionState {
                name: b".text".to_vec(),
                characteristics: 0x6000_0020,
                rva: 0x1000,
                virtual_size: 0x2345,
                file_offset: 0x400,
                raw_size: 0x2400,
            }],
            stub_room: 12,
            ..State::default()
        };
        s.places = Places::new(vec![(
            stable_id(&[b"a.obj", b".text$mn", b"f", &0u32.to_le_bytes()]),
            Place {
                rva: 0x1010,
                size: 0x40,
                room: 0xC,
            },
        )]);
        s.stubs = Stubs::from_map([(b"f".to_vec(), 0)].into_iter().collect());
        s.objects = vec![(1, 2), (3, 4)];
        s.stamps = vec![(1, [5, 6, 7, 8], 9, 15), (3, [10, 11, 12, 13], 14, 16)];
        s.shapes = vec![(1, 15), (3, 16)];
        s.command = 99;
        s.command_inputs = vec!["a.obj".to_owned(), "x.lib".to_owned()];
        s.order = 17;
        s.inputs = vec![
            ("a.obj".to_owned(), Some([1, 2, 3, 4])),
            ("b.obj".to_owned(), None),
        ];
        s.libraries = vec![("x.lib".to_owned(), Some([5, 6, 7, 8]))];
        s.layouts = vec![LibraryLayout {
            order: 0x123,
            names: vec![(4, 5)],
            found_by: vec![(6, 7)],
        }];
        s.kept = vec![(1, vec![1, 0, 1])];
        s.pch = vec![
            PchObject {
                signature: 0x1234,
                path: "pch.obj".to_owned(),
                member: None,
            },
            PchObject {
                signature: 0x5678,
                path: "x.lib(pch.obj)".to_owned(),
                member: Some((2, 1)),
            },
        ];
        s.image = Some([9, 10, 11, 12]);
        let dir = std::env::temp_dir().join(format!("turbonop-ilk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("p.ilk");
        save(&crate::ilk::write_side(&p), &s).unwrap();
        assert_eq!(load(&crate::ilk::read_side(&p)), Some(s));
        // Another linker's file, or a damaged one, isn't a state.
        std::fs::write(&p, b"Microsoft C/C++ MSF 7.00").unwrap();
        assert_eq!(load(&crate::ilk::read_side(&p)), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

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

    /// The GSI state reads back as written, only as the PDB's it is.
    #[test]
    fn a_gsi_state_reads_back_as_written() {
        let dir = side_dir("gsi");
        let path = dir.join("p.gsi");
        let key = |age| PdbKey { guid: [3; 16], age };
        let mut g = GsiState {
            records_len: 1000,
            live: 900,
            publics: 77,
            publics_bytes: 300,
            ..GsiState::default()
        };
        g.modules.insert(
            b"a.obj\0a.obj".to_vec(),
            ModuleGsi {
                index: 3,
                own: vec![(300, 20), (320, 24)],
                shared: vec![5, 6],
            },
        );
        g.shared.insert(
            5,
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

    /// A large table finds every record it has (its lookups placed by
    /// where a hash falls) and none it hasn't.
    #[test]
    fn a_large_known_table_finds_its_records() {
        use turbonop_pdb_write::merge::KnownIndices;
        let dir = side_dir("bighashes");
        let path = dir.join("p.hashes");
        let key = PdbKey {
            guid: [8; 16],
            age: 1,
        };
        let h = |i: u64| stable_id(&[&i.to_le_bytes()]);
        let types: Vec<u128> = (0..150_000).map(h).collect();
        let ids: Vec<u128> = (150_000..200_000).map(h).collect();
        save_hashes(
            &crate::ilk::write_side(&path),
            key,
            &[types.clone(), ids.clone()],
            None,
        )
        .unwrap();
        let t = KnownTable::open(&crate::ilk::read_side(&path), key).unwrap();
        for (i, &x) in types.iter().enumerate() {
            assert_eq!(t.index_of(x), Some(0x1000 + crate::n32(i)));
        }
        for (i, &x) in ids.iter().enumerate() {
            assert_eq!(t.index_of(x), Some(0x1000 + crate::n32(i)));
        }
        for i in 200_000..210_000 {
            assert_eq!(t.index_of(h(i)), None);
        }
        // (Hashes past either end.)
        assert_eq!(t.index_of(0), None);
        assert_eq!(t.index_of(u128::MAX), None);
        drop(t);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A state's fixed-size records rewritten in place read back as the
    /// state changed so.
    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn a_states_records_are_rewritten_in_place() {
        let dir = side_dir("records");
        let p = dir.join("p.ilk");
        let mut s = State::default();
        s.places = Places::new(
            (0..5u128)
                .map(|i| {
                    (
                        i * 7 + 1,
                        Place {
                            rva: 0x1000 * u32::try_from(i).unwrap(),
                            size: 16,
                            room: 4,
                        },
                    )
                })
                .collect(),
        );
        s.types = vec![(1, 2), (3, 4)];
        s.objects = vec![(1, 5), (3, 6)];
        s.stamps = vec![(1, [1, 2, 3, 4], 7, 8), (3, [5, 6, 7, 8], 9, 10)];
        s.shapes = vec![(1, 11), (3, 12)];
        s.sections = [&b".text"[..], b".data"]
            .iter()
            .enumerate()
            .map(|(i, n)| SectionState {
                name: n.to_vec(),
                characteristics: 0x6000_0020,
                rva: 0x1000 * (u32::try_from(i).unwrap() + 1),
                virtual_size: 0x800,
                file_offset: 0x400,
                raw_size: 0x1000,
            })
            .collect();
        s.inputs = vec![
            ("a.obj".to_owned(), None),
            ("bb.obj".to_owned(), Some([1, 1, 1, 1])),
        ];
        s.libraries = vec![("x.lib".to_owned(), None)];
        s.layouts = vec![LibraryLayout {
            order: 0xABC,
            names: vec![(1, 2)],
            found_by: vec![],
        }];
        s.image = Some([4, 3, 2, 1]);
        s.kept = vec![(1, vec![1, 0]), (3, vec![1])];
        s.stubs = Stubs::from_map(
            [(b"f".to_vec(), 3), (b"g".to_vec(), 7)]
                .into_iter()
                .collect(),
        );
        save(&crate::ilk::write_side(&p), &s).unwrap();
        // (A patch's load: all but the stubs, which it doesn't read.)
        let (patch, patch_offsets) = load_for_patch(&crate::ilk::read_side(&p)).unwrap();
        assert!(patch.stubs.unread && patch.stubs.raw.is_empty());
        let mut read = patch.clone();
        read_stubs(&crate::ilk::read_side(&p), &mut read, &patch_offsets).unwrap();
        assert_eq!(read.stubs, s.stubs);
        assert_eq!(patch.places, s.places);
        assert_eq!(
            (
                &patch.types,
                &patch.objects,
                &patch.stamps,
                &patch.inputs,
                &patch.image
            ),
            (&s.types, &s.objects, &s.stamps, &s.inputs, &s.image)
        );
        let (mut t, o) = load_with_offsets(&crate::ilk::read_side(&p)).unwrap();
        assert_eq!(t, s);
        assert_eq!(t.stubs.map().get(&b"g"[..]), Some(&7));
        assert_eq!(patch_offsets, o);
        t.places.set(
            15,
            Place {
                rva: 0x2000,
                size: 18,
                room: 2,
            },
        );
        t.types[1].1 = 40;
        t.objects[0].1 = 50;
        t.stamps[1] = (3, [0; 4], 90, 10);
        t.inputs[1].1 = Some([2, 2, 2, 2]);
        t.image = Some([9, 9, 9, 9]);
        t.shapes[1].1 = 70;
        t.sections[1].virtual_size = 0x2345;
        t.libraries[0].1 = Some([3, 1, 4, 1]);
        let changed = ChangedRecords {
            places: vec![t.places.index_of(15).unwrap()],
            types: vec![1],
            objects: vec![0],
            stamps: vec![1],
            shapes: vec![1],
            inputs: vec![1],
            libraries: vec![0],
            sections: vec![1],
        };
        update_records(&crate::ilk::write_side(&p), &t, &o, &changed).unwrap();
        assert_eq!(load(&crate::ilk::read_side(&p)), Some(t.clone()));
        // (A patch's overlay: a place added, one removed, an object's kept
        // bits changed; the state's records in place, the overlay apart.
        // Read back as changed.)
        let (mut u, uo) = load_with_offsets(&crate::ilk::read_side(&p)).unwrap();
        let added = Place {
            rva: 0x9000,
            size: 8,
            room: 0,
        };
        u.places.insert(100, added);
        u.places.remove(8);
        u.places.set(
            22,
            Place {
                rva: 0x7000,
                size: 16,
                room: 4,
            },
        );
        u.kept[0].1 = vec![0, 0];
        u.kept_overlay = vec![1];
        let changed = ChangedRecords {
            places: vec![
                u.places.index_of(100).unwrap(),
                u.places.index_of(22).unwrap(),
            ],
            ..ChangedRecords::default()
        };
        update_records(&crate::ilk::write_side(&p), &u, &uo, &changed).unwrap();
        crate::ilk::write_side(&p)
            .sibling(crate::ilk::kind::OVERLAY)
            .write(&encode_overlay(&u))
            .unwrap();
        let back = load(&crate::ilk::read_side(&p)).unwrap();
        assert_eq!(back.places, u.places);
        assert_eq!(back.places.get(&100), Some(added));
        assert_eq!(back.places.get(&8), None);
        assert_eq!(back.places.get(&22).map(|p| p.rva), Some(0x7000));
        assert_eq!(back.places.len(), 5);
        assert_eq!((&back.kept, &back.kept_overlay), (&u.kept, &vec![1]));
        // (One removed added back: where it was in the file.)
        let (mut v, _) = load_with_offsets(&crate::ilk::read_side(&p)).unwrap();
        v.places.insert(8, added);
        assert_eq!(
            v.places.index_of(8).map(|i| v.places.in_file(i)),
            Some(true)
        );
        assert_eq!(v.places.len(), 6);
        // (The states read hold the file mapped: their places are read
        // where they are.)
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A GSI state's changes appended to its file read back as the state
    /// changed so (a module and a record kept once changed, others gone).
    #[test]
    fn a_gsi_states_changes_read_back() {
        let dir = side_dir("gsilog");
        let path = dir.join("p.gsi");
        let key = |age| PdbKey { guid: [4; 16], age };
        let module =
            |index, own: Vec<(u32, u32)>, shared: Vec<Id>| ModuleGsi { index, own, shared };
        let record = |offset, count| SharedRecord {
            offset,
            len: 8,
            count,
        };
        let mut g = GsiState {
            records_len: 100,
            live: 90,
            publics: 1,
            publics_bytes: 20,
            ..GsiState::default()
        };
        g.modules
            .insert(b"a".to_vec(), module(0, vec![(20, 8)], vec![7]));
        g.modules
            .insert(b"b".to_vec(), module(1, vec![(28, 8)], vec![7, 9]));
        g.shared.insert(7, record(36, 2));
        g.shared.insert(9, record(44, 1));
        save_gsi(&crate::ilk::write_side(&path), key(1), &g).unwrap();
        assert_eq!(
            load_gsi(&crate::ilk::read_side(&path), key(1)),
            Some(g.clone())
        );
        // Module b changed: no more 9, its own record moved.
        g.modules
            .insert(b"b".to_vec(), module(1, vec![(100, 8)], vec![7]));
        g.shared.remove(&9);
        g.modules.remove(b"a".as_slice());
        g.shared.insert(7, record(36, 1));
        g.records_len = 108;
        save_gsi_changes(
            &crate::ilk::write_side(&path),
            key(1),
            key(2),
            &g,
            &[b"a".to_vec(), b"b".to_vec()],
            &[7, 9],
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

    /// The type servers' hashes: written, read back the same, by path; a
    /// damaged file is none.
    #[test]
    fn type_servers_hashes_survive_a_round_trip() {
        let dir = side_dir("tsh");
        let path = dir.join("p.tsh");
        let a = ServerHashes {
            counts: [5000, 3],
            chunks: [vec![1, 2], vec![3]],
            hashes: [vec![7; 5000], vec![8, 9, 10]],
            indices: [vec![0x1000; 5000], vec![0, 0x1001, 0x1002]],
        };
        let b = ServerHashes::default();
        let key = PdbKey {
            guid: [3; 16],
            age: 9,
        };
        save_server_hashes(
            &crate::ilk::write_side(&path),
            key,
            &[("a.pdb".into(), a.clone()), ("b.pdb".into(), b.clone())],
        )
        .unwrap();
        let got = load_server_hashes(&crate::ilk::read_side(&path));
        assert_eq!(got.key, Some(key));
        assert_eq!(got.servers.len(), 2);
        assert_eq!(got.servers.get("a.pdb"), Some(&a));
        assert_eq!(got.servers.get("b.pdb"), Some(&b));
        crate::ilk::truncate_side(&path);
        assert_eq!(
            load_server_hashes(&crate::ilk::read_side(&path)),
            TypeServers::default()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The references side file reads back as written (another link's is
    /// none); an object may stop referring to a name another object refers
    /// to that no library's member defines, but not refer anew, or no
    /// longer, to a member's.
    #[test]
    fn references_say_which_members_a_full_link_keeps() {
        let dir = side_dir("refs");
        let path = dir.join("p.refs");
        let object = |key, names: Vec<Id>| ObjectReferences {
            key,
            order: u32::try_from(key).unwrap(),
            layout: key * 10,
            sections: vec![(key * 100, 1), (key * 100 + 1, 2)],
            forms: vec![3, 4],
            kept: vec![true, false],
            plain: vec![true, false],
            // (The second an initializer table's piece: its name kept.)
            initializers: vec![0, key * 7],
            names,
            defines: vec![key * 1000],
            weaks: Vec::new(),
            comp_id: 0x0104_90A5,
            feat_00: 0x8001_0190,
        };
        // Names 1 and 2 are a member's (the object with order 20); 3 an
        // object's.
        let member = |order: u32, defines: Vec<Id>| ObjectReferences {
            order,
            defines,
            ..object(Id::from(order), vec![])
        };
        let refs = References {
            link: 77,
            members: vec![1, 2],
            objects: vec![
                object(5, vec![1, 2, 3]),
                object(6, vec![2]),
                member(20, vec![1, 2]),
            ],
        };
        save_references(&crate::ilk::write_side(&path), &refs).unwrap();
        assert_eq!(
            load_references(&crate::ilk::read_side(&path), 77),
            Some(refs.clone())
        );
        assert_eq!(load_references(&crate::ilk::read_side(&path), 78), None);
        // (A patch's: object 6's entry changed, appended with a new index;
        // the rest where they were. Again and again: written whole once as
        // many bytes are dead as live, the same references read back.)
        let size = |p: &std::path::Path| crate::ilk::read_side(p).read().map_or(0, |d| d.len());
        let mut changed = refs.clone();
        let whole = size(&path);
        for round in 0..12u128 {
            changed.objects[1].names = vec![2, 100 + round];
            changed.members = if round % 3 == 0 {
                vec![1, 2, 9]
            } else {
                vec![1, 2]
            };
            save_references(&crate::ilk::write_side(&path), &changed).unwrap();
            assert_eq!(
                load_references(&crate::ilk::read_side(&path), 77),
                Some(changed.clone()),
                "round {round}"
            );
            assert!(size(&path) < 4 * whole, "round {round}: compacted");
        }
        let appended = {
            let before = size(&path);
            changed.objects[1].names = vec![2, 999];
            save_references(&crate::ilk::write_side(&path), &changed).unwrap();
            size(&path) - before
        };
        assert!(appended < whole, "a patch appends ({appended} of {whole})");
        // (Dropping or adding 3 or 4, no member's: the same members. Dropping
        // 2, though object 6 refers to it too, or 1, or adding a member's
        // name: members perhaps in another order.)
        assert!(refs.may_refer_to(0, &[1, 2]));
        assert!(refs.may_refer_to(0, &[1, 2, 3, 4]));
        assert!(!refs.may_refer_to(0, &[1]));
        assert!(!refs.may_refer_to(0, &[2, 3]));
        // (Object 6 comes after 5, which refers to 1 and 2: its references
        // to them move no member.)
        assert!(refs.may_refer_to(1, &[]));
        assert!(refs.may_refer_to(1, &[1, 2]));
        // Another member (order 21) defines 1 and 7: object 6 refers anew to 7,
        // the member already pulled in by object 5's reference to 1; but
        // object 5 can't (nothing before it pulls the member in), nor can
        // 6 refer to 8, which no object in the image defines.
        let mut with_member = refs.clone();
        with_member.members = vec![1, 2, 7, 8];
        with_member.objects.push(member(21, vec![1, 7]));
        assert_eq!(
            with_member.may_refer_to_if(1, &[2, 7]),
            Some((vec![7], vec![]))
        );
        assert!(!with_member.may_refer_to(1, &[2, 7]));
        assert_eq!(with_member.may_refer_to_if(0, &[1, 2, 3, 7]), None);
        // (8, which no object defines, is an import's, if the image has it:
        // the caller's to check.)
        assert_eq!(
            with_member.may_refer_to_if(1, &[2, 8]),
            Some((vec![8], vec![8]))
        );
        // (And no longer: object 6 dropping 2, which 5 refers to too.)
        assert_eq!(with_member.may_refer_to_if(1, &[]), Some((vec![], vec![])));
        // An import (a member's name no object defines: 9): object 5 may
        // refer to it anew (the caller checks one library lists it, and the
        // image has it); 6 may stop referring to it while 5 still does, but
        // 5 may not stop while nothing else refers to it.
        let mut with_import = with_member.clone();
        with_import.members = vec![1, 2, 7, 8, 9];
        assert_eq!(
            with_import.may_refer_to_if(0, &[1, 2, 3, 9]),
            Some((vec![9], vec![9]))
        );
        with_import.objects[0].names = vec![1, 2, 3, 9];
        with_import.objects[1].names = vec![2, 9];
        // (5, before it, refers to 9 still: nothing moves, no DLL to check.)
        assert_eq!(with_import.may_refer_to_if(1, &[2]), Some((vec![], vec![])));
        with_import.objects[1].names = vec![2];
        assert_eq!(with_import.may_refer_to_if(0, &[1, 2, 3]), None);
        crate::ilk::truncate_side(&path);
        assert_eq!(load_references(&crate::ilk::read_side(&path), 77), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Globals added to a symbol table are found there, the others still
    /// are; one there already is an error; a moved one's address is
    /// rewritten in place.
    #[test]
    fn a_symbol_table_takes_added_and_moved_globals() {
        use crate::write::Target;
        let dir = side_dir("syms");
        let path = dir.join("p.syms");
        let place = |rva, stub| SymbolPlace {
            target: Target::Rva(rva),
            stub,
        };
        let globals: Vec<(&[u8], SymbolPlace)> = vec![
            (b"f", place(0x1000, Some(0x20))),
            (b"g", place(0x2000, None)),
        ];
        save_syms(
            &crate::ilk::write_side(&path),
            9,
            0x1_4000_0000,
            None,
            Some(0x20),
            &globals,
        )
        .unwrap();
        add_syms(
            &crate::ilk::write_side(&path),
            &[(b"h", 0x3000), (b"a", 0x3100)],
        )
        .unwrap();
        let t = SymbolTable::open(&crate::ilk::read_side(&path), 9).unwrap();
        assert_eq!(t.place(b"f"), Some(place(0x1000, Some(0x20))));
        assert_eq!(t.place(b"h"), Some(place(0x3000, None)));
        assert_eq!(t.place(b"a"), Some(place(0x3100, None)));
        assert_eq!(t.place(b"z"), None);
        let moved = t.moved_entries(&[(b"f", 0x4000)]);
        drop(t);
        write_moved(&crate::ilk::write_side(&path), &moved).unwrap();
        let t = SymbolTable::open(&crate::ilk::read_side(&path), 9).unwrap();
        assert_eq!(t.place(b"f"), Some(place(0x4000, Some(0x20))));
        drop(t);
        assert!(add_syms(&crate::ilk::write_side(&path), &[(b"g", 1)]).is_err());
        let t = SymbolTable::open(&crate::ilk::read_side(&path), 9).unwrap();
        write_gone(&crate::ilk::write_side(&path), t, &[stable_id(&[b"g"])]).unwrap();
        let t = SymbolTable::open(&crate::ilk::read_side(&path), 9).unwrap();
        assert_eq!(t.place(b"g").map(|p| p.target), Some(Target::None));
        assert_eq!(t.place(b"h"), Some(place(0x3000, None)));
        drop(t);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The initializer tables' pieces: the CRT's and the run-time checks',
    /// not their markers.
    #[test]
    fn initializer_pieces() {
        for piece in [
            &b".CRT$XCU"[..],
            b".CRT$XIC",
            b".CRT$XPX",
            b".CRT$XTX",
            b".rtc$IMZ",
            b".rtc$TMZ",
        ] {
            assert!(
                is_initializer_piece(piece),
                "{}",
                String::from_utf8_lossy(piece)
            );
        }
        for other in [
            &b".CRT$XCA"[..],
            b".CRT$XCZ",
            b".CRT$XLB",
            b".rtc$IAA",
            b".rtc$IZZ",
            b".rtc$TAA",
            b".rtc$TZZ",
            b".rdata",
            b".CRT",
        ] {
            assert!(
                !is_initializer_piece(other),
                "{}",
                String::from_utf8_lossy(other)
            );
        }
    }

    /// A library's members of one name are told apart by their place among
    /// them, not their offsets; its layout is its members' names in order
    /// and which member each name is the first of, not their contents.
    #[test]
    fn library_members_and_layouts() {
        use std::borrow::Cow;
        use turbonop_archive::IndexSymbol;
        use turbonop_archive::coff::{Index, NewMember, SizeLimit, Style};
        let archive = |members: &[(&[u8], &[u8])], symbols: &[(&[u8], u32)]| {
            let style = Style::LibExeBrepro;
            let fields = style.object_fields(0, false);
            let new: Vec<NewMember<'_>> = members
                .iter()
                .map(|&(name, data)| NewMember { name, fields, data })
                .collect();
            let index = Index {
                symbols: symbols
                    .iter()
                    .map(|&(n, member)| IndexSymbol {
                        name: Cow::Borrowed(n),
                        member,
                    })
                    .collect(),
                ..Index::default()
            };
            turbonop_archive::coff::write(&new, &index, style, SizeLimit::FourGiB).unwrap()
        };
        let symbols: &[(&[u8], u32)] = &[(b"f", 0), (b"g", 1), (b"h", 2)];
        let one = archive(
            &[(b"x.obj", b"aa"), (b"y.obj", b"b"), (b"x.obj", b"c")],
            symbols,
        );
        let a = turbonop_archive::Archive::parse(&one).unwrap();
        let mut ordinals: Vec<(u64, u32)> = member_ordinals(&a).into_iter().collect();
        ordinals.sort_unstable();
        assert_eq!(ordinals.iter().map(|o| o.1).collect::<Vec<_>>(), [0, 0, 1]);
        let layout = library_layout(&a);
        assert_eq!(
            first_names(&a),
            [vec![&b"f"[..]], vec![&b"g"[..]], vec![&b"h"[..]]]
        );
        // (A member's contents changed, its size too: the same layout.)
        let grown = archive(
            &[
                (b"x.obj", b"a longer member"),
                (b"y.obj", b"b"),
                (b"x.obj", b"c"),
            ],
            symbols,
        );
        let g = turbonop_archive::Archive::parse(&grown).unwrap();
        assert_eq!(library_layout(&g), layout);
        // (A member moved, each name the first of the same one's: the same
        // layout, as lib.exe's /REPLACE leaves it.)
        let moved = archive(
            &[(b"y.obj", b"b"), (b"x.obj", b"aa"), (b"x.obj", b"c")],
            &[(b"f", 1), (b"g", 0), (b"h", 2)],
        );
        let m = turbonop_archive::Archive::parse(&moved).unwrap();
        assert_eq!(library_layout(&m), layout);
        // (Members of one name in another order: another order.)
        let z = archive(
            &[(b"x.obj", b"aa"), (b"y.obj", b"b"), (b"z.obj", b"c")],
            symbols,
        );
        let z = library_layout(&turbonop_archive::Archive::parse(&z).unwrap());
        assert_ne!(z.order, layout.order);
        // (A name another's: those two members' names differ.)
        let renamed = archive(
            &[(b"x.obj", b"aa"), (b"y.obj", b"b"), (b"x.obj", b"c")],
            &[(b"f", 0), (b"g", 1), (b"h", 1)],
        );
        let r = turbonop_archive::Archive::parse(&renamed).unwrap();
        let now = library_layout(&r);
        assert_eq!(now.order, layout.order);
        let x0 = member_identity(b"x.obj", 0);
        let y = member_identity(b"y.obj", 0);
        let x1 = member_identity(b"x.obj", 1);
        assert_eq!(now.names_of(x0), layout.names_of(x0));
        assert_ne!(now.names_of(y), layout.names_of(y));
        assert_ne!(now.names_of(x1), layout.names_of(x1));
        assert!(now.names_of(member_identity(b"z.obj", 0)).is_none());
    }
}
