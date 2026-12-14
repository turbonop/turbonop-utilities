//! What is known of a library across links: its members, and which of them
//! define what.

use crate::identity::{ContentHash, MemberId, NameHash};
use crate::resolve::{Resolved, member_ordinals};
use turbonop_hash::Map;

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
    pub order: ContentHash,
    pub names: Vec<(MemberId, ContentHash)>,
    pub found_by: Vec<(NameHash, MemberId)>,
}

impl LibraryLayout {
    /// The hash of the names member `identity` is the first of, if the
    /// library has it.
    pub fn names_of(&self, identity: MemberId) -> Option<ContentHash> {
        self.names
            .binary_search_by_key(&identity, |n| n.0)
            .ok()
            .map(|i| self.names[i].1)
    }
}

/// A library member's identity in a [`LibraryLayout`]: its name and its
/// ordinal among members of that name.
pub fn member_identity(name: &[u8], ordinal: u32) -> MemberId {
    MemberId::of(&[name, &ordinal.to_le_bytes()])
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
    let mut names: Vec<(MemberId, ContentHash)> = archive
        .files()
        .zip(first_names(archive))
        .map(|(m, list)| {
            let mut out = Vec::new();
            for n in list {
                out.extend_from_slice(&crate::n32(n.len()).to_le_bytes());
                out.extend_from_slice(n);
            }
            let ordinal = ordinals.get(&m.header_offset).copied().unwrap_or(0);
            (member_identity(&m.name, ordinal), ContentHash::of(&[&out]))
        })
        .collect();
    names.sort_unstable();
    LibraryLayout {
        order: ContentHash::of(&[&order]),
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
/// core; then none for each resource file (see [`State::layouts`](super::state::State::layouts)).
pub fn library_layouts(r: &Resolved) -> Vec<LibraryLayout> {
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
                            NameHash::of(&[r.globals[g].name]),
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

#[cfg(test)]
mod tests {
    use super::*;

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
