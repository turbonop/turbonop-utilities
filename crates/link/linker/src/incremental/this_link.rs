//! The state that a full link leaves, from its layout.

use super::libraries::library_layouts;
use super::objects::{
    identity_name, object_key, pch_signature, section_identities, sections_hash, shape, types_hash,
};
use super::pinned::{Hashes, kind_name};
use super::places::{Place, Places};
use super::stamps::{Stamp, library_stamp, stamp};
use super::state::{Contents, ObjectStamp, PchObject, SectionState, State, Stubs};
use crate::identity::{ContentHash, ContributionId, LinkId, ObjectKey};
use crate::index::{ChunkId, List, Place as _, SectionId};
use crate::layout::{ChunkKind, Layout};
use crate::resolve::{FileKind, Resolved};
use std::path::Path;
use turbonop_hash::Map;

/// Each chunk's identity (see [`super`]), by chunk; each
/// file's sections' worked out on every core.
pub fn identities(r: &Resolved, l: &Layout) -> List<ChunkId, ContributionId> {
    // Each input section's: per file, (name, COMDAT symbol) and the
    // ordinal among those alike.
    let section_ids: Vec<List<SectionId, ContributionId>> =
        turbonop_par::map(r.files.as_slice(), 16, |file| {
            let FileKind::Object { object, .. } = &file.kind else {
                return List::default();
            };
            section_identities(&identity_name(file), object)
        });
    // The chunks: an input's by its section's; the linker's by group.
    let mut out = l.chunks.filled(ContributionId::NONE);
    for s in &l.sections {
        for (group, chunks) in &s.groups {
            let mut ordinal: Map<String, u32> = Map::default();
            for &c in chunks {
                let chunk = &l.chunks[c];
                out[c] = match chunk.kind {
                    ChunkKind::Input(f, sec) => section_ids
                        .get(f.index())
                        .and_then(|ids| ids.get(sec))
                        .copied()
                        .unwrap_or_default(),
                    // (A common symbol's, by its name.)
                    ChunkKind::Common(g) => {
                        ContributionId::of(&[b"[common]", group, r.globals[g].name])
                    }
                    _ => {
                        let kind = kind_name(chunk.kind);
                        let n = ordinal.entry(kind.clone()).or_insert(0);
                        *n += 1;
                        ContributionId::of(&[
                            b"[linker]",
                            group,
                            kind.as_bytes(),
                            &(*n - 1).to_le_bytes(),
                        ])
                    }
                };
            }
        }
    }
    out
}

/// The state this link leaves (`ids`: see [`identities`]).
/// (`hashes`: those [`prepare`](super::pinned::prepare) worked out already.)
pub fn state(
    r: &Resolved,
    l: &Layout,
    ids: &List<ChunkId, ContributionId>,
    hashes: Hashes,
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
    for (c, chunk) in l.chunks.enumerate() {
        // (Those made after the identities, `.reloc`'s, have none.)
        let Some(&id) = ids.get(c).filter(|&&id| id != ContributionId::NONE) else {
            continue;
        };
        places.push((
            id,
            Place {
                rva: chunk.rva,
                size: chunk.size,
                room: l.slack.of(c),
            },
        ));
    }
    let places = Places::new(places);
    lap("places");
    let stubs = Stubs::from_entries(
        l.stubs
            .iter()
            .map(|(&g, &n)| (r.globals[g].name, n))
            .collect(),
    );
    let stub_room = l
        .chunks
        .iter()
        .find(|c| c.kind == ChunkKind::Stubs)
        .map_or(0, |c| c.size / 5);
    lap("stubs");
    let types = hashes.types.unwrap_or_else(|| object_types(r));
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
    let contents = (hashes.contents).unwrap_or_else(|| object_contents(r, None, started));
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
        link: LinkId::NONE,
        command: r.config.command,
        command_inputs: r.config.inputs.clone(),
        order: r.config.found.order_contents,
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

/// Each object's types' hash (its `.debug$T`'s contents: see
/// [`State::types`]), by its name's, sorted.
pub(super) fn object_types(r: &Resolved) -> Vec<(ObjectKey, ContentHash)> {
    let mut v: Vec<(ObjectKey, ContentHash)> = turbonop_par::map(r.files.as_slice(), 16, |file| {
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
    let both = turbonop_par::map(r.files.as_slice(), 4, |file| {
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
        let contents = ContentHash::of(&[&sections.to_le_bytes(), &kept]);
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
    let mut contents: Vec<(ObjectKey, ContentHash)> = Vec::new();
    let mut stamps: Vec<ObjectStamp> = Vec::new();
    let mut shapes: Vec<(ObjectKey, ContentHash)> = Vec::new();
    let mut kept_bits: Vec<(ObjectKey, Vec<u8>)> = Vec::new();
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
