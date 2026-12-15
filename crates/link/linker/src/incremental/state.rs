//! The state itself (`State`): what the last link's inputs were and where it
//! placed everything, its bytes, and the overlay of what patches changed.

use super::libraries::LibraryLayout;
use super::places::{PLACE_BYTES, Place, Places};
use super::region::Reader;
use super::stamps::Stamp;
use crate::address::Rva;
use crate::identity::{ContentHash, LinkId, ObjectKey};
use crate::ilk::Side;
use turbonop_hash::Map;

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

/// An output section in the last link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionState {
    pub name: Vec<u8>,
    pub characteristics: u32,
    pub rva: Rva,
    pub virtual_size: u32,
    pub file_offset: u32,
    pub raw_size: u32,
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
    pub types: Vec<(ObjectKey, ContentHash)>,
    /// Each object's contents (its sections' bytes and relocations, and
    /// which of them the link kept), by the object's name: a hash, sorted
    /// by name's (an object the same as the last link's, its contributions
    /// in place, has the same module stream).
    pub objects: Vec<(ObjectKey, ContentHash)>,
    /// Each object's file's stamp, when it could be trusted, and its
    /// sections' and relocations' hash (its contents' but for which
    /// sections the link kept), by the object's name, sorted: an object
    /// whose file has the same stamp isn't read for its hash again.
    pub stamps: Vec<ObjectStamp>,
    /// Each object's shape (see [`shape`](super::objects::shape)), by the object's key, sorted.
    pub shapes: Vec<(ObjectKey, ContentHash)>,
    /// The link's identity: the side files it wrote beside the state (the
    /// symbol table) carry it too.
    pub link: LinkId,
    /// The command line's options' hash (see `Config::command`), and its
    /// inputs, in order (`Config::inputs`).
    pub command: ContentHash,
    pub command_inputs: Vec<String>,
    /// The `/ORDER` file's contents' hash (see `Config::order_contents`):
    /// with another, the contributions' places aren't kept.
    pub order: ContentHash,
    /// The objects on the command line (not libraries' members), and the
    /// other files the link read (libraries, resource files: if one changes,
    /// a relink can't be a patch): each one's path and its file's stamp, if
    /// it could be trusted.
    pub inputs: Vec<(String, Option<Stamp>)>,
    pub libraries: Vec<(String, Option<Stamp>)>,
    /// Each of `libraries`' layout (see [`library_layout`](super::libraries::library_layout); none, an
    /// order of 0, for a resource file): a patch takes a library's changed
    /// members only if it's the same, but for names its changed members
    /// define.
    pub layouts: Vec<LibraryLayout>,
    /// Each object's sections the link kept (a COMDAT that lost to another
    /// copy wasn't), by its key, sorted: a byte each.
    pub kept: Vec<(ObjectKey, Vec<u8>)>,
    /// The keys whose kept bits the overlay holds (changed by patches since
    /// the state was written whole), sorted.
    pub kept_overlay: Vec<ObjectKey>,
    /// The precompiled headers' objects: each one's signature and path
    /// (a library member's `library(member)`, as its file is named).
    pub pch: Vec<PchObject>,
    /// The image's file's stamp, once written (last in the file: see
    /// [`set_image_stamp`]).
    pub image: Option<Stamp>,
}

/// The objects' contents' hashes and their files' stamps (see
/// [`object_contents`](super::this_link::object_contents)).
pub type Contents = (
    Vec<(ObjectKey, ContentHash)>,
    Vec<ObjectStamp>,
    Vec<(ObjectKey, ContentHash)>,
    Vec<(ObjectKey, Vec<u8>)>,
);

/// An object's name's hash, its file's stamp, its sections' hash (see
/// [`State::stamps`]).
pub type ObjectStamp = (ObjectKey, Stamp, ContentHash, ContentHash);

impl State {
    pub(super) fn with_contents(mut self, (objects, stamps, shapes, kept): Contents) -> State {
        self.objects = objects;
        self.stamps = stamps;
        self.shapes = shapes;
        self.kept = kept;
        self
    }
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
    /// The stubs of `entries` (each name's stub), encoded (in
    /// names' order: the same state, the same bytes). Sorted on every core,
    /// and no map made (decoded if asked for): a full link's, of a million stubs.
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
            // (As many as its bytes can hold, eight each at least.)
            let most = (self.count as usize).min(self.raw.len() / 8);
            let mut m = turbonop_hash::map_with_capacity(most);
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
                x.rva.raw(),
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
        u32s(&mut out, &[p.rva.raw(), p.size, p.room]);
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
        link: r.identity()?,
        ..State::default()
    };
    for _ in 0..r.u32()? {
        let name = r.bytes()?.to_vec();
        let (characteristics, rva) = (r.u32()?, Rva::new(r.u32()?));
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
    // (Each stub is eight bytes at least: a count its bytes can't hold
    // isn't the state's.)
    if n as usize > raw.len() / 8 {
        return None;
    }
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
        s.types.push((r.identity()?, r.identity()?));
    }
    let n = r.u32()?;
    o.objects = at(&r);
    for _ in 0..n {
        s.objects.push((r.identity()?, r.identity()?));
    }
    let n = r.u32()?;
    o.stamps = at(&r);
    for _ in 0..n {
        let name = r.identity()?;
        let stamp = [r.u64()?, r.u64()?, r.u64()?, r.u64()?];
        s.stamps.push((name, stamp, r.identity()?, r.identity()?));
    }
    let n = r.u32()?;
    o.shapes = at(&r);
    for _ in 0..n {
        s.shapes.push((r.identity()?, r.identity()?));
    }
    s.command = r.identity()?;
    for _ in 0..r.u32()? {
        s.command_inputs
            .push(String::from_utf8(r.bytes()?.to_vec()).ok()?);
    }
    s.order = r.identity()?;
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
        let order = r.identity()?;
        let names = (0..r.u32()?)
            .map(|_| Some((r.identity()?, r.identity()?)))
            .collect::<Option<_>>()?;
        let found_by = (0..r.u32()?)
            .map(|_| Some((r.identity()?, r.identity()?)))
            .collect::<Option<_>>()?;
        s.layouts.push(LibraryLayout {
            order,
            names,
            found_by,
        });
    }
    for _ in 0..r.u32()? {
        let key = r.identity()?;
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
        for v in [p.rva.raw(), p.size, p.room] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    out.extend_from_slice(&crate::n32(gone.len()).to_le_bytes());
    for id in &gone {
        out.extend_from_slice(&id.to_le_bytes());
    }
    let kept: Vec<&(ObjectKey, Vec<u8>)> = s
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
    if r.identity::<LinkId>()? != s.link || r.u32()? as usize != s.places.base_len() {
        return None;
    }
    let n = r.count(28)?;
    let mut extra = Vec::with_capacity(n);
    for _ in 0..n {
        let id = r.identity()?;
        extra.push((
            id,
            Place {
                rva: Rva::new(r.u32()?),
                size: r.u32()?,
                room: r.u32()?,
            },
        ));
    }
    let n = r.count(16)?;
    let mut gone = Vec::with_capacity(n);
    for _ in 0..n {
        gone.push(r.identity()?);
    }
    s.places.apply_overlay(extra, &gone)?;
    let n = r.count(20)?;
    let mut keys = Vec::with_capacity(n);
    for _ in 0..n {
        let key = r.identity()?;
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
        for v in [p.rva.raw(), p.size, p.room] {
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

#[cfg(test)]
mod tests {
    use super::super::tests::side_dir;
    use super::*;
    use crate::identity::numbered::{contribution, hash, key, member, name};

    #[test]
    fn a_state_reads_back_as_written() {
        let mut s = State {
            sections: vec![SectionState {
                name: b".text".to_vec(),
                characteristics: 0x6000_0020,
                rva: Rva::new(0x1000),
                virtual_size: 0x2345,
                file_offset: 0x400,
                raw_size: 0x2400,
            }],
            stub_room: 12,
            ..State::default()
        };
        s.places = Places::new(vec![(
            crate::identity::ContributionId::of(&[
                b"a.obj",
                b".text$mn",
                b"f",
                &0u32.to_le_bytes(),
            ]),
            Place {
                rva: Rva::new(0x1010),
                size: 0x40,
                room: 0xC,
            },
        )]);
        s.stubs = Stubs::from_entries(vec![(b"f", 0)]);
        s.objects = vec![(key(1), hash(2)), (key(3), hash(4))];
        s.stamps = vec![
            (key(1), [5, 6, 7, 8], hash(9), hash(15)),
            (key(3), [10, 11, 12, 13], hash(14), hash(16)),
        ];
        s.shapes = vec![(key(1), hash(15)), (key(3), hash(16))];
        s.command = hash(99);
        s.command_inputs = vec!["a.obj".to_owned(), "x.lib".to_owned()];
        s.order = hash(17);
        s.inputs = vec![
            ("a.obj".to_owned(), Some([1, 2, 3, 4])),
            ("b.obj".to_owned(), None),
        ];
        s.libraries = vec![("x.lib".to_owned(), Some([5, 6, 7, 8]))];
        s.layouts = vec![LibraryLayout {
            order: hash(0x123),
            names: vec![(member(4), hash(5))],
            found_by: vec![(name(6), member(7))],
        }];
        s.kept = vec![(key(1), vec![1, 0, 1])];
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
        crate::ilk::write_side(&p).write(&encode(&s)).unwrap();
        assert_eq!(load(&crate::ilk::read_side(&p)), Some(s));
        // Another linker's file, or a damaged one, isn't a state.
        std::fs::write(&p, b"Microsoft C/C++ MSF 7.00").unwrap();
        assert_eq!(load(&crate::ilk::read_side(&p)), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A damaged state's count of stubs, more than its bytes hold, isn't a
    /// state's (it was a map reserved for billions); and stubs read with
    /// such a count reserve for what their bytes hold.
    #[test]
    fn a_count_of_stubs_past_their_bytes_is_no_state() {
        let s = State {
            stubs: Stubs::from_entries(vec![(b"f", 0), (b"g", 1)]),
            stub_room: 4,
            ..State::default()
        };
        let dir = side_dir("stub-count");
        let p = dir.join("p.ilk");
        crate::ilk::write_side(&p).write(&encode(&s)).unwrap();
        let (read, o) = load_with_offsets(&crate::ilk::read_side(&p)).unwrap();
        assert_eq!(read.stubs.map().len(), 2);
        // (The count, room and length before the stubs' bytes.)
        let mut bytes = crate::ilk::read_side(&p).read().unwrap().to_vec();
        let count = o.stubs.0 - 12;
        bytes[count..count + 4].copy_from_slice(&0x4000_0000u32.to_le_bytes());
        crate::ilk::write_side(&p).write(&bytes).unwrap();
        assert_eq!(load(&crate::ilk::read_side(&p)), None);
        let damaged = Stubs {
            count: u32::MAX,
            ..s.stubs.clone()
        };
        assert_eq!(damaged.map().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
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
                        contribution(i * 7 + 1),
                        Place {
                            rva: Rva::new(0x1000 * u32::try_from(i).unwrap()),
                            size: 16,
                            room: 4,
                        },
                    )
                })
                .collect(),
        );
        s.types = vec![(key(1), hash(2)), (key(3), hash(4))];
        s.objects = vec![(key(1), hash(5)), (key(3), hash(6))];
        s.stamps = vec![
            (key(1), [1, 2, 3, 4], hash(7), hash(8)),
            (key(3), [5, 6, 7, 8], hash(9), hash(10)),
        ];
        s.shapes = vec![(key(1), hash(11)), (key(3), hash(12))];
        s.sections = [&b".text"[..], b".data"]
            .iter()
            .enumerate()
            .map(|(i, n)| SectionState {
                name: n.to_vec(),
                characteristics: 0x6000_0020,
                rva: Rva::new(0x1000 * (u32::try_from(i).unwrap() + 1)),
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
            order: hash(0xABC),
            names: vec![(member(1), hash(2))],
            found_by: vec![],
        }];
        s.image = Some([4, 3, 2, 1]);
        s.kept = vec![(key(1), vec![1, 0]), (key(3), vec![1])];
        s.stubs = Stubs::from_entries(vec![(b"g", 7), (b"f", 3)]);
        crate::ilk::write_side(&p).write(&encode(&s)).unwrap();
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
            contribution(15),
            Place {
                rva: Rva::new(0x2000),
                size: 18,
                room: 2,
            },
        );
        t.types[1].1 = hash(40);
        t.objects[0].1 = hash(50);
        t.stamps[1] = (key(3), [0; 4], hash(90), hash(10));
        t.inputs[1].1 = Some([2, 2, 2, 2]);
        t.image = Some([9, 9, 9, 9]);
        t.shapes[1].1 = hash(70);
        t.sections[1].virtual_size = 0x2345;
        t.libraries[0].1 = Some([3, 1, 4, 1]);
        let changed = ChangedRecords {
            places: vec![t.places.index_of(contribution(15)).unwrap()],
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
            rva: Rva::new(0x9000),
            size: 8,
            room: 0,
        };
        u.places.insert(contribution(100), added);
        u.places.remove(contribution(8));
        u.places.set(
            contribution(22),
            Place {
                rva: Rva::new(0x7000),
                size: 16,
                room: 4,
            },
        );
        u.kept[0].1 = vec![0, 0];
        u.kept_overlay = vec![key(1)];
        let changed = ChangedRecords {
            places: vec![
                u.places.index_of(contribution(100)).unwrap(),
                u.places.index_of(contribution(22)).unwrap(),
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
        assert_eq!(back.places.get(&contribution(100)), Some(added));
        assert_eq!(back.places.get(&contribution(8)), None);
        assert_eq!(
            back.places.get(&contribution(22)).map(|p| p.rva),
            Some(Rva::new(0x7000))
        );
        assert_eq!(back.places.len(), 5);
        assert_eq!((&back.kept, &back.kept_overlay), (&u.kept, &vec![key(1)]));
        // (One removed added back: where it was in the file.)
        let (mut v, _) = load_with_offsets(&crate::ilk::read_side(&p)).unwrap();
        v.places.insert(contribution(8), added);
        assert_eq!(
            v.places
                .index_of(contribution(8))
                .map(|i| v.places.in_file(i)),
            Some(true)
        );
        assert_eq!(v.places.len(), 6);
        // (The states read hold the file mapped: their places are read
        // where they are.)
        let _ = std::fs::remove_dir_all(&dir);
    }
}
