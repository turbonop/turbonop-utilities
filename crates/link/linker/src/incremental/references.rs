//! What each object refers to and defines, and how its sections were laid
//! out: what says whether an object that changed can be patched, and which
//! others reach what moved.

use super::objects::{
    definitions, identity_name, is_initializer_piece, may_drop, object_key, references,
    section_forms, section_identities, section_layouts, weak_names,
};
use super::region::Reader;
use crate::identity::{ContentHash, ContributionId, LinkId, NameHash, ObjectKey};
use crate::ilk::Side;
use crate::index::{FileId, GlobalId, Place, SectionId};
use crate::resolve::{FileKind, Resolved};
use turbonop_hash::Map;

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
    /// The link's id ([`State::link`](super::state::State::link)).
    pub link: LinkId,
    /// The names a library's member (an import's too) defines, each one's
    /// hash, sorted.
    pub members: Vec<NameHash>,
    /// Each object's (by key, sorted): its [`section_layouts`] and its
    /// [`references`].
    pub objects: Vec<ObjectReferences>,
}

/// One object's entry in [`References`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectReferences {
    pub key: ObjectKey,
    /// Its place among the link's files (the command line's objects
    /// first, in order): undefined names are searched for in the order
    /// they were first referred to.
    pub order: u32,
    /// Its [`section_layouts`]: what isn't any one section's, and each
    /// section's, by identity.
    pub layout: ContentHash,
    pub sections: Vec<(ContributionId, ContentHash)>,
    /// Each section's form (see [`section_forms`]), in the order of
    /// `sections`.
    pub forms: Vec<ContentHash>,
    /// Whether the link kept each section (a COMDAT another copy of which
    /// won isn't), in the order of `sections`.
    pub kept: Vec<bool>,
    /// Whether a patch may drop each (see [`is_droppable`](super::objects::is_droppable)): plain code or
    /// data, or a thread-local variable; not a piece of a table the image
    /// reads whole.
    pub plain: Vec<bool>,
    /// For each section that's a piece of an initializer table (see
    /// [`is_initializer_piece`]), its name's hash (else 0), in the
    /// order of `sections`: a patch puts the piece of that name the object
    /// has now in its place.
    pub initializers: Vec<NameHash>,
    pub names: Vec<NameHash>,
    /// The external names it defines, each one's hash, sorted.
    pub defines: Vec<NameHash>,
    /// The names it gives as weak externals (`??_E` destructors as
    /// aliases, `/ALTERNATENAME`-like defaults), sorted: a patch that
    /// removes it may take them out of the image (its file may be gone).
    pub weaks: Vec<NameHash>,
    /// Its `@comp.id` (0: none) and `@feat.00` (`u32::MAX`: none): what
    /// the Rich header and the VC_FEATURE record count it as, if a patch
    /// removes it (its file may be gone).
    pub comp_id: u32,
    pub feat_00: u32,
}

impl References {
    /// The link `r`'s (its id `link`).
    pub fn of(r: &Resolved, link: LinkId) -> References {
        use crate::resolve::Def;
        let files: Vec<(FileId, &crate::resolve::File)> = r.files.enumerate().collect();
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
            let mut by_id: Map<ContributionId, SectionId> = Map::default();
            by_id.reserve(ids.len());
            for (i, &id) in ids.enumerate() {
                by_id.entry(id).or_insert(i);
            }
            let index = |id: &ContributionId| by_id.get(id).copied();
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
                        .map_or(NameHash::NONE, |n| NameHash::of(&[n]))
                })
                .collect();
            Some(ObjectReferences {
                initializers,
                key: object_key(file),
                order: f.raw(),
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
        // (A global's file, through its aliases.)
        let file_of = |g: GlobalId| match r.globals[r.definition(g)].def {
            Def::Section { file, .. }
            | Def::Common { file, .. }
            | Def::ImportAddress(file)
            | Def::ImportThunk(file) => Some(file),
            _ => None,
        };
        let mut members: Vec<NameHash> = turbonop_par::map_range(r.globals.len(), 4096, |g| {
            let g = GlobalId::new(g);
            let f = file_of(g)?;
            r.files
                .get(f)?
                .library
                .map(|_| NameHash::of(&[r.globals[g].name]))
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
    pub fn index_of(&self, key: ObjectKey) -> Option<usize> {
        self.objects.binary_search_by_key(&key, |o| o.key).ok()
    }

    /// Whether a full link would pull in the same members, in the same
    /// order, if object `i` referred to `names` instead: each name it no
    /// longer refers to, or newly does, that a library's member defines is
    /// referred to by an object before it. (A member is pulled in where
    /// its name is first referred to: a first reference moved can reorder
    /// them, and the imports with them; one after another's moves none.
    /// Names it newly refers to are the caller's to find in the image.)
    /// If so, what it needs besides: the names it newly refers to whose
    /// member an earlier object's reference to another of its names pulls
    /// in: those returned, each to be listed by one library only (else a
    /// library searched first would give the name a member the image
    /// hasn't); and the imports' names it refers to anew or no longer,
    /// each of whose DLLs an earlier object must import from (else the
    /// DLLs' order would change). `None`: no.
    pub fn may_refer_to_if(
        &self,
        i: usize,
        names: &[NameHash],
    ) -> Option<(Vec<NameHash>, Vec<NameHash>)> {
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
        let moves_none = |n: &NameHash| {
            self.members.binary_search(n).is_err()
                || self
                    .objects
                    .iter()
                    .any(|o| o.order < me.order && o.names.binary_search(n).is_ok())
        };
        // (Each object in the image that defines it, its member, pulled in
        // by an earlier object's reference to another of its names.)
        let pulled_earlier = |n: &NameHash| {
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
        let import = |n: &NameHash| {
            !self
                .objects
                .iter()
                .any(|o| o.defines.binary_search(n).is_ok())
        };
        let referred_elsewhere = |n: &NameHash| {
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
pub fn intersect(a: &[NameHash], b: &[NameHash]) -> bool {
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
        out.push(u8::from(k) | u8::from(p) << 1 | u8::from(init != NameHash::NONE) << 2);
        // (An initializer table's piece: its name.)
        if init != NameHash::NONE {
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
fn decode_object_references(data: &[u8], key: ObjectKey, order: u32) -> Option<ObjectReferences> {
    let mut r = Reader { data };
    let ids = |r: &mut Reader<'_>| -> Option<Vec<NameHash>> {
        let n = r.u32()? as usize;
        let (b, rest) = r.data.split_at_checked(16 * n)?;
        r.data = rest;
        let v: Vec<NameHash> = b
            .as_chunks::<16>()
            .0
            .iter()
            .map(|c| NameHash::from_le_bytes(*c))
            .collect();
        v.is_sorted().then_some(v)
    };
    let layout = r.identity()?;
    let (comp_id, feat_00) = (r.u32()?, r.u32()?);
    let n = r.count(49)?;
    let mut sections = Vec::with_capacity(n);
    let mut kept = Vec::with_capacity(n);
    let mut plain = Vec::with_capacity(n);
    let mut forms = Vec::with_capacity(n);
    let mut initializers = Vec::with_capacity(n);
    for _ in 0..n {
        sections.push((r.identity()?, r.identity()?));
        forms.push(r.identity()?);
        let (&k, rest) = r.data.split_first()?;
        r.data = rest;
        kept.push(k & 1 != 0);
        plain.push(k & 2 != 0);
        initializers.push(if k & 4 != 0 {
            r.identity()?
        } else {
            NameHash::NONE
        });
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
    /// Whether it refers to the name (its hash) `n`: plainly, or
    /// as a weak external, whose definition elsewhere is what it gets.
    pub fn refers_to(&self, n: &NameHash) -> bool {
        self.names.binary_search(n).is_ok() || self.weaks.binary_search(n).is_ok()
    }
}

/// The references region's header and index, as read (see
/// [`save_references`]).
struct RefsHeader {
    link: LinkId,
    members: (u64, u32),
    members_hash: ContentHash,
    index: (u64, u32),
    dead: u64,
}

fn refs_header(data: &[u8]) -> Option<RefsHeader> {
    let mut r = Reader {
        data: data.strip_prefix(REFS_MAGIC)?,
    };
    let link = r.identity()?;
    let members = (r.u64()?, r.u32()?);
    let members_hash = r.identity()?;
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
fn refs_index(data: &[u8], h: &RefsHeader) -> Vec<(ObjectKey, u32, u64, u32, ContentHash)> {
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
                r.identity().unwrap_or_default(),
                r.u32().unwrap_or(0),
                r.u64().unwrap_or(0),
                r.u32().unwrap_or(0),
                r.identity().unwrap_or_default(),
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
    let entries: Vec<(Vec<u8>, ContentHash)> = turbonop_par::map(&refs.objects, 64, |o| {
        let e = encode_object_references(o);
        let h = ContentHash::of(&[&e]);
        (e, h)
    });
    let members_hash = ContentHash::of(&[&refs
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
        let old: Map<ObjectKey, (u64, u32, ContentHash)> = refs_index(&data, &h)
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
        let keys: turbonop_hash::Set<ObjectKey> = refs.objects.iter().map(|o| o.key).collect();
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
pub fn load_references(side: &Side, link: LinkId) -> Option<References> {
    let data = side.read_whole()?;
    let h = refs_header(&data)?;
    if h.link != link {
        return None;
    }
    let at = usize::try_from(h.members.0).ok()?;
    let members: Vec<NameHash> = data
        .get(at..at + 16 * h.members.1 as usize)?
        .as_chunks::<16>()
        .0
        .iter()
        .map(|c| NameHash::from_le_bytes(*c))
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

#[cfg(test)]
mod tests {
    use super::super::tests::side_dir;
    use super::*;
    use crate::identity::numbered::{contribution, hash, key, link, name};

    /// The references side file reads back as written (another link's is
    /// none); an object may stop referring to a name another object refers
    /// to that no library's member defines, but not refer anew, or no
    /// longer, to a member's.
    #[test]
    fn references_say_which_members_a_full_link_keeps() {
        let dir = side_dir("refs");
        let path = dir.join("p.refs");
        let object = |n: u32, names: Vec<NameHash>| ObjectReferences {
            key: key(n.into()),
            order: n,
            layout: hash(u128::from(n) * 10),
            sections: vec![
                (contribution(u128::from(n) * 100), hash(1)),
                (contribution(u128::from(n) * 100 + 1), hash(2)),
            ],
            forms: vec![hash(3), hash(4)],
            kept: vec![true, false],
            plain: vec![true, false],
            // (The second an initializer table's piece: its name kept.)
            initializers: vec![NameHash::NONE, name(u128::from(n) * 7)],
            names,
            defines: vec![name(u128::from(n) * 1000)],
            weaks: Vec::new(),
            comp_id: 0x0104_90A5,
            feat_00: 0x8001_0190,
        };
        // Names 1 and 2 are a member's (the object with order 20); 3 an
        // object's.
        let member = |order: u32, defines: Vec<NameHash>| ObjectReferences {
            order,
            defines,
            ..object(order, vec![])
        };
        let refs = References {
            link: link(77),
            members: vec![name(1), name(2)],
            objects: vec![
                object(5, vec![name(1), name(2), name(3)]),
                object(6, vec![name(2)]),
                member(20, vec![name(1), name(2)]),
            ],
        };
        let the_same = |refs: &References, i: usize, names: &[NameHash]| {
            refs.may_refer_to_if(i, names) == Some((vec![], vec![]))
        };
        save_references(&crate::ilk::write_side(&path), &refs).unwrap();
        assert_eq!(
            load_references(&crate::ilk::read_side(&path), link(77)),
            Some(refs.clone())
        );
        assert_eq!(
            load_references(&crate::ilk::read_side(&path), link(78)),
            None
        );
        // (A patch's: object 6's entry changed, appended with a new index;
        // the rest where they were. Again and again: written whole once as
        // many bytes are dead as live, the same references read back.)
        let size = |p: &std::path::Path| crate::ilk::read_side(p).read().map_or(0, |d| d.len());
        let mut changed = refs.clone();
        let whole = size(&path);
        for round in 0..12u128 {
            changed.objects[1].names = vec![name(2), name(100 + round)];
            changed.members = if round % 3 == 0 {
                vec![name(1), name(2), name(9)]
            } else {
                vec![name(1), name(2)]
            };
            save_references(&crate::ilk::write_side(&path), &changed).unwrap();
            assert_eq!(
                load_references(&crate::ilk::read_side(&path), link(77)),
                Some(changed.clone()),
                "round {round}"
            );
            assert!(size(&path) < 4 * whole, "round {round}: compacted");
        }
        let appended = {
            let before = size(&path);
            changed.objects[1].names = vec![name(2), name(999)];
            save_references(&crate::ilk::write_side(&path), &changed).unwrap();
            size(&path) - before
        };
        assert!(appended < whole, "a patch appends ({appended} of {whole})");
        // (Dropping or adding 3 or 4, no member's: the same members. Dropping
        // 2, though object 6 refers to it too, or 1, or adding a member's
        // name: members perhaps in another order.)
        assert!(the_same(&refs, 0, &[name(1), name(2)]));
        assert!(the_same(&refs, 0, &[name(1), name(2), name(3), name(4)]));
        assert!(!the_same(&refs, 0, &[name(1)]));
        assert!(!the_same(&refs, 0, &[name(2), name(3)]));
        // (Object 6 comes after 5, which refers to 1 and 2: its references
        // to them move no member.)
        assert!(the_same(&refs, 1, &[]));
        assert!(the_same(&refs, 1, &[name(1), name(2)]));
        // Another member (order 21) defines 1 and 7: object 6 refers anew to 7,
        // the member already pulled in by object 5's reference to 1; but
        // object 5 can't (nothing before it pulls the member in), nor can
        // 6 refer to 8, which no object in the image defines.
        let mut with_member = refs.clone();
        with_member.members = vec![name(1), name(2), name(7), name(8)];
        with_member.objects.push(member(21, vec![name(1), name(7)]));
        assert_eq!(
            with_member.may_refer_to_if(1, &[name(2), name(7)]),
            Some((vec![name(7)], vec![]))
        );
        assert!(!the_same(&with_member, 1, &[name(2), name(7)]));
        assert_eq!(
            with_member.may_refer_to_if(0, &[name(1), name(2), name(3), name(7)]),
            None
        );
        // (8, which no object defines, is an import's, if the image has it:
        // the caller's to check.)
        assert_eq!(
            with_member.may_refer_to_if(1, &[name(2), name(8)]),
            Some((vec![name(8)], vec![name(8)]))
        );
        // (And no longer: object 6 dropping 2, which 5 refers to too.)
        assert_eq!(with_member.may_refer_to_if(1, &[]), Some((vec![], vec![])));
        // An import (a member's name no object defines: 9): object 5 may
        // refer to it anew (the caller checks one library lists it, and the
        // image has it); 6 may stop referring to it while 5 still does, but
        // 5 may not stop while nothing else refers to it.
        let mut with_import = with_member.clone();
        with_import.members = vec![name(1), name(2), name(7), name(8), name(9)];
        assert_eq!(
            with_import.may_refer_to_if(0, &[name(1), name(2), name(3), name(9)]),
            Some((vec![name(9)], vec![name(9)]))
        );
        with_import.objects[0].names = vec![name(1), name(2), name(3), name(9)];
        with_import.objects[1].names = vec![name(2), name(9)];
        // (5, before it, refers to 9 still: nothing moves, no DLL to check.)
        assert_eq!(
            with_import.may_refer_to_if(1, &[name(2)]),
            Some((vec![], vec![]))
        );
        with_import.objects[1].names = vec![name(2)];
        assert_eq!(
            with_import.may_refer_to_if(0, &[name(1), name(2), name(3)]),
            None
        );
        crate::ilk::truncate_side(&path);
        assert_eq!(
            load_references(&crate::ilk::read_side(&path), link(77)),
            None
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
