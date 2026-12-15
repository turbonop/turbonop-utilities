//! A relink pinned to the last one's layout: which contributions stay in
//! place, grow into their room, or overflow, and why it would fall back to a
//! full link.

use super::objects::object_key;
use super::places::Place;
use super::state::{Contents, State, load};
use super::this_link::{identities, object_contents, object_types};
use crate::identity::{ContentHash, ContributionId, ObjectKey};
use crate::ilk::Side;
use crate::index::{ChunkId, FileId, GlobalId, List};
use crate::layout::{ChunkKind, Layout};
use crate::resolve::{FileKind, Resolved};
use turbonop_hash::Map;

/// What kind of contribution chunk `c` is, for messages: its section's
/// name (an input's), or the linker's chunk's kind.
fn kind_of(r: &Resolved, l: &Layout, c: ChunkId) -> String {
    match l.chunks[c].kind {
        ChunkKind::Input(f, s) => match &r.files[f].kind {
            FileKind::Object { object, .. } => {
                String::from_utf8_lossy(object.sections[s].name(object)).into_owned()
            }
            FileKind::Import { .. } => "import".to_owned(),
        },
        k => kind_name(k),
    }
}

/// A chunk kind's name, without the indices that an edit renumbers.
pub(super) fn kind_name(k: ChunkKind) -> String {
    let name = format!("{k:?}");
    match name.split_once('(') {
        Some((n, _)) => n.to_owned(),
        None => name,
    }
}

/// How this link's objects' types compare with the last link's: the same,
/// changed, new (see [`State::types`]).
fn types_compared(now: &[(ObjectKey, ContentHash)], last: &State) -> (u32, u32, u32) {
    let (mut same, mut changed, mut new) = (0, 0, 0);
    for (name, types) in now {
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
    pub in_place: List<FileId, bool>,
}

/// Whether `chunk` stays at `was` in a relink: as large as it was, or with
/// room there to grow into (`roomy`), and as aligned as it needs.
fn stays(chunk: &crate::layout::Chunk, was: &Place, roomy: bool) -> bool {
    (chunk.size == was.size || roomy && chunk.size <= was.size.saturating_add(was.room))
        && was.rva.is_aligned(chunk.align.max(1))
}

/// The overflow sections an image may have: past them a relink that would
/// add more is a full link (each relink that overflows adds its own, up to
/// one of each kind; their headers have room for many more).
const MOST_OVERFLOWS: usize = 16;

/// What a relink of `l` (`ids`: see [`identities`]) pinned to `last` would
/// do.
pub fn plan(
    r: &Resolved,
    l: &Layout,
    ids: &List<ChunkId, ContributionId>,
    found: &List<ChunkId, Option<Place>>,
    last: &State,
) -> Plan {
    let mut p = Plan::default();
    // (Each kind of reason once: what precedes a contribution's identity,
    // or the whole.)
    let mut kinds = turbonop_hash::Set::<String>::default();
    let mut fall_back = |why: String, kind: String, p: &mut Plan| {
        if kinds.insert(kind) {
            p.fall_back.push(why);
        }
    };
    if r.config.found.order_contents != last.order {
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
    let pdata: turbonop_hash::Set<ChunkId> = l
        .sections
        .iter()
        .filter(|s| s.name == b".pdata")
        .flat_map(|s| s.chunks.iter().copied())
        .collect();
    let pdata_size: u64 = pdata.iter().map(|&c| u64::from(l.chunks[c].size)).sum();
    if let Some(was) = last.sections.iter().find(|s| s.name == b".pdata")
        && pdata_size > u64::from(crate::layout::align_up(was.virtual_size, l.section_align))
    {
        fall_back(
            ".pdata ran out of room".to_owned(),
            "pdata".to_owned(),
            &mut p,
        );
    }
    // (The last link's sections, by address, each to its end rounded up:
    // a place past them, and its room, is a damaged state's.)
    let mut spans: Vec<(u64, u64)> = last
        .sections
        .iter()
        .map(|s| {
            let start = u64::from(s.rva.raw());
            let size = u64::from(crate::layout::align_up(s.virtual_size, l.section_align));
            (start, start + size)
        })
        .collect();
    spans.sort_unstable();
    let within = |was: &Place| {
        let start = u64::from(was.rva.raw());
        let end = start + u64::from(was.size) + u64::from(was.room);
        let i = spans.partition_point(|s| s.0 <= start);
        i > 0 && end <= spans[i - 1].1
    };
    // Each chunk's outcome, on every core; then added up.
    #[derive(Clone, Copy)]
    enum Outcome {
        None,
        Outside,
        Matched,
        Same,
        InRoom,
        Overflowed,
        Added,
        Changed(u32),
        Misaligned,
        New,
    }
    let outcomes = l.chunks.map_places(1 << 14, |c| {
        let chunk = &l.chunks[c];
        if ids.get(c).copied().unwrap_or_default() == ContributionId::NONE {
            return Outcome::None;
        }
        let was = found[c].as_ref();
        if was.is_some_and(|was| !within(was)) {
            return Outcome::Outside;
        }
        // (The stubs' room is the stubs' own, and .pdata's its section's:
        // see above and below.)
        if chunk.kind == ChunkKind::Stubs || pdata.contains(&c) {
            return if was.is_some() {
                Outcome::Matched
            } else {
                Outcome::None
            };
        }
        let roomy = l.slack.has(c);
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
    p.in_place = r.files.filled(true);
    for (c, o) in outcomes.enumerate() {
        if let ChunkKind::Input(f, _) = l.chunks[c].kind
            && !matches!(o, Outcome::Same | Outcome::None | Outcome::Matched)
        {
            p.in_place[f] = false;
        }
    }
    for (c, &o) in outcomes.enumerate() {
        match o {
            Outcome::None => {}
            Outcome::Outside => {
                matched += 1;
                fall_back(
                    "a contribution's place isn't within the last link's sections".to_owned(),
                    "places".to_owned(),
                    &mut p,
                );
            }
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
        .filter(|&&g| !last.stubs.map().contains_key(r.globals[g].name))
        .count();
    if crate::n32(last.stubs.len() + new_stubs) > last.stub_room {
        fall_back(
            "the stubs' room ran out".to_owned(),
            "stubs".to_owned(),
            &mut p,
        );
    }
    // (A damaged state's stubs: numbers past their room, or a room past
    // the place the stubs had.)
    let stubs_place = l
        .chunks
        .enumerate()
        .find(|(_, chunk)| chunk.kind == ChunkKind::Stubs)
        .and_then(|(c, _)| found.get(c).copied().flatten());
    let room_fits = stubs_place.is_none_or(|was| {
        u64::from(last.stub_room) * 5 <= u64::from(was.size) + u64::from(was.room)
    });
    if !room_fits || last.stubs.map().values().any(|&n| n >= last.stub_room) {
        fall_back(
            "the stubs aren't within their room".to_owned(),
            "stubs".to_owned(),
            &mut p,
        );
    }
    p
}

/// Whether the last link's image, at `image`, has the sections its state
/// says (name, address, place in the file and size there, and a virtual
/// size within the headers', which are rounded up where the state's aren't): a relink pinned to them writes over that
/// image, and a damaged state's would make another, of any size. (Its
/// headers only, read from its start.)
fn sections_are_the_images(last: &State, image: Option<&std::path::Path>) -> bool {
    use std::io::Read;
    /// Enough for an image's headers: link.exe's and this linker's are a
    /// page or two.
    const HEADERS_READ: u64 = 1 << 16;
    let Some(image) = image else {
        return false;
    };
    let mut headers = Vec::new();
    let read =
        std::fs::File::open(image).and_then(|f| f.take(HEADERS_READ).read_to_end(&mut headers));
    if read.is_err() {
        return false;
    }
    let Ok(file) = turbonop_pe_image::ImageFile::parse(&headers) else {
        return false;
    };
    let on_disk = file.sections();
    on_disk.len() == last.sections.len()
        && on_disk.iter().zip(&last.sections).all(|(h, s)| {
            let name = &h.name[..h.name.iter().position(|&b| b == 0).unwrap_or(h.name.len())];
            s.name.starts_with(name)
                && h.virtual_address.get() == s.rva.raw()
                && h.pointer_to_raw_data.get() == s.file_offset
                && h.size_of_raw_data.get() == s.raw_size
                && s.virtual_size <= h.virtual_size.get()
        })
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
    found: &List<ChunkId, Option<Place>>,
    last: &State,
) -> crate::layout::Pins {
    let mut at = Map::default();
    for (c, chunk) in l.chunks.enumerate_mut() {
        let Some(was) = found.get(c).copied().flatten() else {
            continue;
        };
        let roomy = l.slack.has(c);
        if chunk.kind == ChunkKind::Stubs {
            // (The stubs where they were, as many as there was room for.)
            chunk.size = 5 * last.stub_room;
            at.insert(c, was.rva);
        } else if stays(chunk, &was, roomy) {
            at.insert(c, was.rva);
            // (Its room: what's left of the last link's.)
            if roomy {
                l.slack.set(c, was.size + was.room - chunk.size);
            }
        }
    }
    let mut globals: Vec<GlobalId> = l.stubs.keys().copied().collect();
    globals.sort_unstable();
    let had: Vec<Option<u32>> = globals
        .iter()
        .map(|&g| last.stubs.map().get(r.globals[g].name).copied())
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

/// The objects' hashes that [`prepare`] worked out, for the state this link
/// leaves (see [`state`](super::this_link::state)).
#[derive(Default)]
pub struct Hashes {
    /// Their contents'.
    pub contents: Option<Contents>,
    /// Their types'.
    pub types: Option<Vec<(ObjectKey, ContentHash)>>,
}

/// What [`prepare`] found: the chunks' identities; what it says; and, by
/// file, whether its module is the same as the last link's (the object's
/// contents the same, its contributions where they were, the relink
/// pinned): its stream can be copied.
pub struct Prepared {
    pub ids: List<ChunkId, ContributionId>,
    pub message: Option<String>,
    pub unchanged: List<FileId, bool>,
    pub hashes: Hashes,
}

/// An incremental link's first step, once laid out: the chunks'
/// identities (for the state it leaves: see [`state`](super::this_link::state)), and, if the last
/// link left its state, what a relink pinned to it does: if it can,
/// pinned (see [`Layout::pin`]). Says what it did.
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
            unchanged: r.files.filled(false),
            ids,
            message: None,
            hashes: Hashes::default(),
        };
    };
    note("state read");
    let found: List<ChunkId, Option<Place>> = last.places.find(ids.as_slice()).into();
    note("found");
    let mut p = plan(r, l, &ids, &found, &last);
    if p.fall_back.is_empty()
        && !sections_are_the_images(
            &last,
            crate::output_paths::output_path(&r.config).as_deref(),
        )
    {
        p.fall_back
            .push("the image's sections aren't the state's".to_owned());
    }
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
    let types = object_types(r);
    let (types_same, types_changed, types_new) = types_compared(&types, &last);
    note("types compared");
    // The modules the same as the last link's.
    let mut unchanged = r.files.filled(false);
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
        for (f, file) in r.files.enumerate() {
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
            for (f, file) in r.files.enumerate() {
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
                        let form = |list: &[(ObjectKey, ContentHash)]| {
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
    Prepared {
        ids,
        message: Some(message),
        unchanged,
        hashes: Hashes {
            contents,
            types: Some(types),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
