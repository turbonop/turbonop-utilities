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

use std::path::Path;

use turbonop_hash::Map;

use crate::layout::{ChunkKind, Layout};
use crate::resolve::{FileKind, Resolved};

/// The state file's first bytes (and its format's version).
const MAGIC: &[u8; 8] = b"TNILK004";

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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Places(Vec<(Id, Place)>);

impl Places {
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
        let mut at = self.0.iter().peekable();
        for (id, i) in order {
            while at.next_if(|p| p.0 < id).is_some() {}
            if let Some(p) = at.peek().filter(|p| p.0 == id) {
                out[i as usize] = Some(p.1);
            }
        }
        out
    }

    /// The places, sorted (and each identity's first kept).
    pub fn new(mut v: Vec<(Id, Place)>) -> Places {
        turbonop_par::sort_by(&mut v, |a, b| a.0.cmp(&b.0));
        v.dedup_by_key(|p| p.0);
        Places(v)
    }

    pub fn get(&self, id: &Id) -> Option<&Place> {
        self.0
            .binary_search_by_key(id, |p| p.0)
            .ok()
            .map(|i| &self.0[i].1)
    }

    pub fn contains_key(&self, id: &Id) -> bool {
        self.get(id).is_some()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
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
    pub stubs: Map<Vec<u8>, u32>,
    pub stub_room: u32,
    /// Each object's types (its `.debug$T`'s contents), by the object's
    /// name: a hash, sorted by name's (what an in-place PDB could keep).
    pub types: Vec<(Id, Id)>,
    /// Each object's contents (its sections' bytes and relocations, and
    /// which of them the link kept), by the object's name: a hash, sorted
    /// by name's (an object the same as the last link's, its contributions
    /// in place, has the same module stream).
    pub objects: Vec<(Id, Id)>,
}

/// A contribution's identity (see the module's description): a stable
/// 128-bit hash of what names it; 0 for none.
pub type Id = u128;

/// A stable hash of `parts` (the same in every process, unlike
/// `turbonop_hash`'s, which is seeded for each): two lanes of
/// multiply-and-rotate over each part's length and bytes.
fn stable_id(parts: &[&[u8]]) -> Id {
    const K: [u64; 2] = [0x9E37_79B9_7F4A_7C15, 0xC2B2_AE3D_27D4_EB4F];
    let mut h = [0x243F_6A88_85A3_08D3u64, 0x1319_8A2E_0370_7344u64];
    let mut mix = |w: u64| {
        for (lane, k) in h.iter_mut().zip(K) {
            *lane = (*lane ^ w).wrapping_mul(k).rotate_left(29);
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

/// Each chunk's identity (see the module's description), by chunk; each
/// file's sections' worked out on every core.
pub fn identities(r: &Resolved, l: &Layout) -> Vec<Id> {
    // Each input section's: per file, (name, COMDAT symbol) and the
    // ordinal among those alike.
    let section_ids: Vec<Vec<Id>> = turbonop_par::map(&r.files, 16, |file| {
        let FileKind::Object { object, .. } = &file.kind else {
            return Vec::new();
        };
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
                && s.name != sec.name
            {
                leader[section] = Some(s.name);
            }
        }
        let mut seen: Map<(&[u8], &[u8]), u32> = Map::default();
        object
            .sections
            .iter()
            .enumerate()
            .map(|(i, sec)| {
                let lead = leader[i].unwrap_or(b"");
                let n = seen.entry((sec.name, lead)).or_insert(0);
                *n += 1;
                stable_id(&[
                    file.name.as_bytes(),
                    sec.name,
                    lead,
                    &(*n - 1).to_le_bytes(),
                ])
            })
            .collect()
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
                String::from_utf8_lossy(object.sections[s as usize].name).into_owned()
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
pub fn state(r: &Resolved, l: &Layout, ids: &[Id], contents: Option<Vec<(Id, Id)>>) -> State {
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
    let stubs = l
        .stubs
        .iter()
        .map(|(&g, &n)| (r.globals[g as usize].name.to_vec(), n))
        .collect();
    let stub_room = l
        .chunks
        .iter()
        .find(|c| c.kind == ChunkKind::Stubs)
        .map_or(0, |c| c.size / 5);
    State {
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
        types: object_types(r),
        objects: contents.unwrap_or_else(|| object_contents(r)),
    }
}

/// Each object's types' hash (its `.debug$T`'s contents: see
/// [`State::types`]), by its name's, sorted.
fn object_types(r: &Resolved) -> Vec<(Id, Id)> {
    let mut v: Vec<(Id, Id)> = turbonop_par::map(&r.files, 16, |file| {
        let FileKind::Object { object, .. } = &file.kind else {
            return None;
        };
        let types: Vec<&[u8]> = object
            .sections
            .iter()
            .filter(|s| s.name == b".debug$T")
            .map(|s| s.data)
            .collect();
        Some((stable_id(&[file.name.as_bytes()]), stable_id(&types)))
    })
    .into_iter()
    .flatten()
    .collect();
    v.sort_unstable();
    v
}

/// Each object's contents' hash (see [`State::objects`]), by its name's,
/// sorted.
pub fn object_contents(r: &Resolved) -> Vec<(Id, Id)> {
    let mut v: Vec<(Id, Id)> = turbonop_par::map(&r.files, 4, |file| {
        let FileKind::Object { object, kept, .. } = &file.kind else {
            return None;
        };
        // (Each section's name, characteristics, size and relocations, then
        // its bytes, as they are: not copied.)
        let kept: Vec<u8> = kept.iter().map(|&k| u8::from(k)).collect();
        let heads: Vec<Vec<u8>> = object
            .sections
            .iter()
            .map(|sec| {
                let mut head = Vec::with_capacity(sec.name.len() + 8 + 10 * sec.relocations.len());
                head.extend_from_slice(sec.name);
                head.extend_from_slice(&sec.characteristics.to_le_bytes());
                head.extend_from_slice(&sec.size.to_le_bytes());
                for rel in sec.relocations {
                    head.extend_from_slice(&rel.virtual_address.get().to_le_bytes());
                    head.extend_from_slice(&rel.symbol_table_index.get().to_le_bytes());
                    head.extend_from_slice(&rel.kind.get().to_le_bytes());
                }
                head
            })
            .collect();
        let mut parts: Vec<&[u8]> = Vec::with_capacity(2 * heads.len() + 1);
        parts.push(&kept);
        for (head, sec) in heads.iter().zip(&object.sections) {
            parts.push(head);
            parts.push(sec.data);
        }
        Some((stable_id(&[file.name.as_bytes()]), stable_id(&parts)))
    })
    .into_iter()
    .flatten()
    .collect();
    v.sort_unstable();
    v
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
            Some(was) if was.size == chunk.size => Outcome::Same,
            Some(was) if roomy && chunk.size <= was.size + was.room => Outcome::InRoom,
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
            Outcome::New => {
                let kind = kind_of(r, l, c);
                fall_back(format!("{kind} is new"), format!("{kind} is new"), &mut p);
            }
        }
    }
    p.removed = crate::n32(last.places.len()).saturating_sub(matched);
    // The stubs: each global keeps its number; new ones take the room.
    let new_stubs = l
        .stubs
        .keys()
        .filter(|&&g| !last.stubs.contains_key(r.globals[g as usize].name))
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
        } else if chunk.size == was.size || (roomy && chunk.size <= was.size + was.room) {
            at.insert(crate::n32(c), was.rva);
            // (Its room: what's left of the last link's.)
            if roomy {
                l.slack.set(crate::n32(c), was.size + was.room - chunk.size);
            }
        }
    }
    let mut next = last.stubs.values().max().map_or(0, |&n| n + 1);
    let mut globals: Vec<u32> = l.stubs.keys().copied().collect();
    globals.sort_unstable();
    for g in globals {
        let n = match last.stubs.get(r.globals[g as usize].name) {
            Some(&n) => n,
            None => {
                next += 1;
                next - 1
            }
        };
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
    pub contents: Option<Vec<(Id, Id)>>,
}

pub fn prepare(r: &Resolved, l: &mut Layout, ilk: &Path) -> Prepared {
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
    // The modules the same as the last link's.
    let mut unchanged = vec![false; r.files.len()];
    let mut contents: Option<Vec<(Id, Id)>> = None;
    // (Only with as many sections as the last link had: an absolute
    // symbol's section, in debug information, is the one after the last.)
    let sections =
        |names: &mut dyn Iterator<Item = &[u8]>| names.filter(|n| *n != b".reloc").count();
    let same_sections = sections(&mut l.sections.iter().map(|s| &s.name[..]))
        == sections(&mut last.sections.iter().map(|s| &s.name[..]));
    if pinned && same_sections {
        let now = contents.get_or_insert_with(|| object_contents(r));
        for (f, file) in r.files.iter().enumerate() {
            // (Not an import library's own pieces: the linker writes their
            // modules' symbols itself.)
            if !p.in_place.get(f).copied().unwrap_or(false) || file.idata.is_some() {
                continue;
            }
            let name = stable_id(&[file.name.as_bytes()]);
            let (Ok(a), Ok(b)) = (
                now.binary_search_by_key(&name, |o| o.0),
                last.objects.binary_search_by_key(&name, |o| o.0),
            ) else {
                continue;
            };
            unchanged[f] = now[a].1 == last.objects[b].1;
        }
    }
    let copied = unchanged.iter().filter(|&&u| u).count();
    let message = format!(
        "turbonop-link: incremental: {} the same, {} in their room, {} overflowed, {} added, {} removed{}
turbonop-link: incremental types: {types_same} objects the same, {types_changed} changed, {types_new} new",
        p.same,
        p.in_room,
        p.overflowed,
        p.added,
        p.removed,
        if pinned {
            format!("; pinned, {copied} modules the same")
        } else {
            format!("; a relink would link in full: {}", p.fall_back.join(" & "))
        }
    );
    Prepared {
        ids,
        message: Some(message),
        unchanged,
        contents,
    }
}

/// The record hashes file's first bytes (and its format's version).
const HASHES_MAGIC: &[u8; 8] = b"TNHSH001";

/// Writes the hashes of the PDB (whose GUID is `guid`)'s type and id
/// records (`hashes`: [`turbonop_pdb_write::merge::Merged::hashes`]) to
/// `path`, for the next link's merge.
pub fn save_hashes(path: &Path, guid: [u8; 16], hashes: &[Vec<u128>; 2]) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(40 + 16 * (hashes[0].len() + hashes[1].len()));
    out.extend_from_slice(HASHES_MAGIC);
    out.extend_from_slice(&guid);
    for h in hashes {
        out.extend_from_slice(&crate::n32(h.len()).to_le_bytes());
    }
    for h in hashes.iter().flatten() {
        out.extend_from_slice(&h.to_le_bytes());
    }
    std::fs::write(path, out)
}

/// The hashes at `path` of the PDB whose GUID is `guid`; `None` if they are
/// another PDB's (or none, or damaged).
pub fn load_hashes(path: &Path, guid: [u8; 16]) -> Option<[Vec<u128>; 2]> {
    let data = std::fs::read(path).ok()?;
    let mut r = Reader {
        data: data.strip_prefix(HASHES_MAGIC)?,
    };
    let (g, rest) = r.data.split_first_chunk::<16>()?;
    if *g != guid {
        return None;
    }
    r.data = rest;
    let (n, m) = (r.u32()? as usize, r.u32()? as usize);
    if r.data.len() != 16 * (n + m) {
        return None;
    }
    let all: Vec<u128> = r
        .data
        .as_chunks::<16>()
        .0
        .iter()
        .map(|c| u128::from_le_bytes(*c))
        .collect();
    let (t, i) = all.split_at(n);
    Some([t.to_vec(), i.to_vec()])
}

/// The kept globals file's first bytes (and its format's version).
const GLOBALS_MAGIC: &[u8; 8] = b"TNGLB001";

/// Writes each module's globals (`globals`: key and records) of the PDB
/// whose GUID is `guid` to `path`, for a relink that copies a module.
pub fn save_globals(
    path: &Path,
    guid: [u8; 16],
    globals: &[(Vec<u8>, Vec<u8>)],
) -> std::io::Result<()> {
    let mut out = Vec::new();
    out.extend_from_slice(GLOBALS_MAGIC);
    out.extend_from_slice(&guid);
    out.extend_from_slice(&crate::n32(globals.len()).to_le_bytes());
    for (key, records) in globals {
        for part in [key, records] {
            out.extend_from_slice(&crate::n32(part.len()).to_le_bytes());
            out.extend_from_slice(part);
        }
    }
    std::fs::write(path, out)
}

/// The modules' globals at `path`, of the PDB whose GUID is `guid`; `None`
/// if they are another PDB's (or none, or damaged).
pub fn load_globals(path: &Path, guid: [u8; 16]) -> Option<Map<Vec<u8>, Vec<u8>>> {
    let data = std::fs::read(path).ok()?;
    let mut r = Reader {
        data: data.strip_prefix(GLOBALS_MAGIC)?,
    };
    let (g, rest) = r.data.split_first_chunk::<16>()?;
    if *g != guid {
        return None;
    }
    r.data = rest;
    let n = r.u32()?;
    let mut out = turbonop_hash::map_with_capacity(n as usize);
    for _ in 0..n {
        let key = r.bytes()?.to_vec();
        out.insert(key, r.bytes()?.to_vec());
    }
    r.data.is_empty().then_some(out)
}

/// Writes `s` to `path`.
pub fn save(path: &Path, s: &State) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(64 + 64 * s.places.len());
    out.extend_from_slice(MAGIC);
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
    for (id, p) in &s.places.0 {
        out.extend_from_slice(&id.to_le_bytes());
        u32s(&mut out, &[p.rva, p.size, p.room]);
    }
    let mut stubs: Vec<(&Vec<u8>, &u32)> = s.stubs.iter().collect();
    stubs.sort_unstable();
    u32s(&mut out, &[crate::n32(stubs.len()), s.stub_room]);
    for (name, n) in stubs {
        bytes(&mut out, name);
        u32s(&mut out, &[*n]);
    }
    for list in [&s.types, &s.objects] {
        u32s(&mut out, &[crate::n32(list.len())]);
        for (name, hash) in list {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&hash.to_le_bytes());
        }
    }
    std::fs::write(path, out)
}

/// Reads the state at `path`; `None` if there is none, or it isn't one
/// (another linker's `.ilk`, an older format, a damaged file).
pub fn load(path: &Path) -> Option<State> {
    let data = std::fs::read(path).ok()?;
    let mut r = Reader {
        data: data.strip_prefix(MAGIC)?,
    };
    let mut s = State::default();
    for _ in 0..r.u32()? {
        let name = r.bytes()?.to_vec();
        s.sections.push(SectionState {
            name,
            characteristics: r.u32()?,
            rva: r.u32()?,
            virtual_size: r.u32()?,
            file_offset: r.u32()?,
            raw_size: r.u32()?,
        });
    }
    let n = r.u32()?;
    let mut places = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let id = r.u128()?;
        let place = Place {
            rva: r.u32()?,
            size: r.u32()?,
            room: r.u32()?,
        };
        places.push((id, place));
    }
    // (Written sorted: kept so, but checked.)
    if !places.is_sorted_by_key(|p| p.0) {
        return None;
    }
    s.places = Places(places);
    let (n, room) = (r.u32()?, r.u32()?);
    s.stub_room = room;
    for _ in 0..n {
        let name = r.bytes()?.to_vec();
        s.stubs.insert(name, r.u32()?);
    }
    for _ in 0..r.u32()? {
        s.types.push((r.u128()?, r.u128()?));
    }
    for _ in 0..r.u32()? {
        s.objects.push((r.u128()?, r.u128()?));
    }
    r.data.is_empty().then_some(s)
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

    fn u128(&mut self) -> Option<u128> {
        let (v, rest) = self.data.split_first_chunk::<16>()?;
        self.data = rest;
        Some(u128::from_le_bytes(*v))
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

    #[test]
    fn an_identity_is_stable_and_tells_its_parts_apart() {
        // (The same in every process: a value fixed here.)
        let a = stable_id(&[b"a.obj", b".text$mn"]);
        assert_eq!(a, stable_id(&[b"a.obj", b".text$mn"]));
        assert_ne!(a, 0);
        // (Where one part ends and the next begins counts.)
        assert_ne!(a, stable_id(&[b"a.ob", b"j.text$mn"]));
        assert_ne!(a, stable_id(&[b"a.obj", b".text$mn", b""]));
        // (Fixed: a change of the hash makes every state file stale, so a
        // new format's version with it.)
        assert_eq!(a, 0x07ec_f918_fe50_01c0_6f67_8e58_d7f2_2a31);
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
        s.stubs.insert(b"f".to_vec(), 0);
        let dir = std::env::temp_dir().join(format!("turbonop-ilk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("p.ilk");
        save(&p, &s).unwrap();
        assert_eq!(load(&p), Some(s));
        // Another linker's file, or a damaged one, isn't a state.
        std::fs::write(&p, b"Microsoft C/C++ MSF 7.00").unwrap();
        assert_eq!(load(&p), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
