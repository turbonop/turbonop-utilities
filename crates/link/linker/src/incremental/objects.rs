//! What is known of an object across links: its identity and its sections',
//! and hashes of what an edit may change.

use crate::identity::{ContentHash, ContributionId, NameHash, ObjectKey};
use crate::index::{List, SectionId, SymbolId};
use turbonop_codeview::types::leaf;
use turbonop_hash::Map;

/// An object's shape: what of it reaches past its own bytes — what it
/// defines and refers to outside itself, its sections as the layout sees
/// them, and what each section's relocations point at — but not its bytes,
/// its sections' sizes, its local symbols, or where its relocations are.
/// Two objects of one shape (and sizes that fit) resolve, mark and lay out
/// alike, and nothing else in the image refers to them differently.
pub fn shape(object: &crate::object::Object) -> ContentHash {
    shape_of(object, true)
}

// (An object's shape without its references is its layout: see
// [`section_layouts`], which keeps it section by section.)

/// The names an object refers to without defining them (its undefined
/// external symbols'), each one's hash, sorted, once each.
pub fn references(object: &crate::object::Object) -> Vec<NameHash> {
    let mut out: Vec<NameHash> = object
        .symbols
        .iter()
        .filter(|s| matches!(s.kind, crate::object::SymbolKind::Undefined))
        .map(|s| NameHash::of(&[s.name(object)]))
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
pub fn section_layouts(
    name: &str,
    object: &crate::object::Object,
) -> (ContentHash, Vec<(ContributionId, ContentHash)>) {
    layouts_of(name, object, true)
}

/// [`section_layouts`]' sections without the externals each defines: two
/// sections of one form but other layouts differ only in which externals
/// they define, and where (functions added to, or removed from, an object's
/// one `.text$mn`, the others moved within it).
pub fn section_forms(
    name: &str,
    object: &crate::object::Object,
) -> Vec<(ContributionId, ContentHash)> {
    layouts_of(name, object, false).1
}

/// [`section_layouts`], the externals' values in them if `values`.
fn layouts_of(
    name: &str,
    object: &crate::object::Object,
    values: bool,
) -> (ContentHash, Vec<(ContributionId, ContentHash)>) {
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
    let mut each: List<SectionId, Vec<u8>> = object.sections.map(|sec| {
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
                let id = ids.get(parent).copied().unwrap_or_default();
                put(
                    &mut out,
                    &[b"associative ".as_slice(), &id.to_le_bytes()].concat(),
                );
            }
            Some(sel) => put(&mut out, format!("{sel:?}").as_bytes()),
        }
        out
    });
    // (A symbol's section, by its identity.)
    let section_id = |section: SectionId| ids.get(section).copied().unwrap_or_default();
    for sym in object.symbols.iter().filter(|s| s.is_external()) {
        match sym.kind {
            SymbolKind::Defined { section, value } => {
                if values && let Some(out) = each.get_mut(section) {
                    put(out, sym.name(object));
                    put(out, &sym.ty.to_le_bytes());
                    put(out, &value.to_le_bytes());
                }
            }
            SymbolKind::Undefined => {}
            SymbolKind::Weak { default, search } => {
                put(&mut rest, sym.name(object));
                let to = object.symbols.get(default);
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
    let mut sections: Vec<(ContributionId, ContentHash)> = ids
        .iter()
        .zip(&mut each)
        .map(|(&id, out)| (id, ContentHash::of(&[out])))
        .collect();
    sections.sort_unstable();
    (ContentHash::of(&[&rest]), sections)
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
/// one's hash, sorted, once each.
pub fn definitions(object: &crate::object::Object) -> Vec<NameHash> {
    let mut out: Vec<NameHash> = object
        .symbols
        .iter()
        .filter(|s| {
            matches!(
                s.kind,
                crate::object::SymbolKind::Defined { .. } | crate::object::SymbolKind::Common(_)
            )
        })
        .map(|s| NameHash::of(&[s.name(object)]))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The names `object` gives as weak externals, each one's
/// hash, sorted (see [`ObjectReferences::weaks`](super::references::ObjectReferences::weaks)).
pub fn weak_names(object: &crate::object::Object) -> Vec<NameHash> {
    let mut out: Vec<NameHash> = object
        .symbols
        .iter()
        .filter(|s| matches!(s.kind, crate::object::SymbolKind::Weak { .. }))
        .map(|s| NameHash::of(&[s.name(object)]))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// [`shape`], or without what it refers to.
fn shape_of(object: &crate::object::Object, references: bool) -> ContentHash {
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
    let target = |i: SymbolId| -> Vec<u8> {
        let Some(sym) = object.symbols.get(i) else {
            return b"?".to_vec();
        };
        if sym.is_external() {
            [b"e:".as_slice(), sym.name(object)].concat()
        } else {
            match sym.kind {
                SymbolKind::Local { section, .. } => format!("s:{}", section.raw()).into_bytes(),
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
                put(format!("d {} {value}", section.raw()).as_bytes());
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
            .map(|r| target(SymbolId::of(r)))
            .collect();
        targets.sort_unstable();
        targets.dedup();
        put(&crate::n32(targets.len()).to_le_bytes());
        for t in &targets {
            put(t);
        }
    }
    ContentHash::of(&[&out])
}

/// An object's key in the state: its name, its library and its place
/// among the library's members of its name (a name alone isn't one
/// object's: an import library's pieces, or two libraries' members, share
/// theirs). Not its offset: that moves when an earlier member changes.
pub fn object_key(file: &crate::resolve::File) -> ObjectKey {
    key_of(&file.name, file.library, file.member_ordinal)
}

/// [`object_key`], of an object named `name`, a member of the library
/// `library` (its place among its members of its name: `ordinal`), if
/// one.
pub fn key_of(name: &str, library: Option<u32>, ordinal: Option<u32>) -> ObjectKey {
    let library = library.unwrap_or(u32::MAX).to_le_bytes();
    let member = ordinal.map_or(u64::MAX, u64::from).to_le_bytes();
    ObjectKey::of(&[name.as_bytes(), &library, &member])
}

/// [`ContentHash::of`]'s like, of many megabytes (a precompiled header's
/// records): each megabyte's on its own core, then theirs (another hash
/// than that's of the same bytes).
pub fn hash_parallel(parts: &[&[u8]]) -> ContentHash {
    const CHUNK: usize = 1 << 20;
    let chunks: Vec<&[u8]> = parts.iter().flat_map(|p| p.chunks(CHUNK)).collect();
    let ids: Vec<ContentHash> = turbonop_par::map(&chunks, 1, |c| ContentHash::of(&[c]));
    let joined: Vec<u8> = ids.iter().flat_map(|h| h.to_le_bytes()).collect();
    let lens: Vec<u8> = parts
        .iter()
        .flat_map(|p| (p.len() as u64).to_le_bytes())
        .collect();
    ContentHash::of(&[&joined, &lens])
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
/// alike (see [`identities`](super::this_link::identities)).
pub fn section_identities(
    name: &str,
    object: &crate::object::Object,
) -> List<SectionId, ContributionId> {
    // (A COMDAT's symbol: the first symbol defined in it other than
    // the section's own.)
    use crate::object::SymbolKind;
    let mut leader: List<SectionId, Option<&[u8]>> = object.sections.filled(None);
    for s in &object.symbols {
        let (SymbolKind::Defined { section, .. } | SymbolKind::Local { section, .. }) = s.kind
        else {
            continue;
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
    let lead_of = |i: SectionId| -> Vec<u8> {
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
                    if object.sections.get(parent).is_some() =>
                {
                    at = parent;
                }
                _ => break,
            }
        }
        Vec::new()
    };
    let leads: List<SectionId, Vec<u8>> = object.sections.places().map(lead_of).collect();
    let mut seen: Map<(&[u8], &[u8]), u32> = Map::default();
    object
        .sections
        .enumerate()
        .map(|(i, sec)| {
            let lead = leads[i].as_slice();
            let n = seen.entry((sec.name(object), lead)).or_insert(0);
            *n += 1;
            ContributionId::of(&[
                name.as_bytes(),
                sec.name(object),
                lead,
                &(*n - 1).to_le_bytes(),
            ])
        })
        .collect()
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
            if kind == leaf::LF_ENDPRECOMP && at + 8 <= d.len() {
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

/// An object's sections' hash: each one's name, characteristics, size and
/// relocations, then its bytes, as they are (not copied); and its symbols'
/// (which name what its relocations refer to, and where). See
/// [`State::stamps`](super::state::State::stamps).
pub fn sections_hash(object: &crate::object::Object) -> ContentHash {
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
    ContentHash::of(&parts)
}

/// An object's types' hash: its `.debug$T`'s contents (see
/// [`State::types`](super::state::State::types)).
pub fn types_hash(object: &crate::object::Object) -> ContentHash {
    let types: Vec<&[u8]> = object
        .sections
        .iter()
        .filter(|s| s.name(object) == b".debug$T")
        .map(|s| s.data(object))
        .collect();
    ContentHash::of(&types)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::numbered::hash;

    #[test]
    fn an_identity_is_stable_and_tells_its_parts_apart() {
        // (The same in every process: a value fixed here.)
        let a = ContentHash::of(&[b"a.obj", b".text$mn"]);
        assert_eq!(a, ContentHash::of(&[b"a.obj", b".text$mn"]));
        assert_ne!(a, ContentHash::NONE);
        // (Where one part ends and the next begins counts.)
        assert_ne!(a, ContentHash::of(&[b"a.ob", b"j.text$mn"]));
        assert_ne!(a, ContentHash::of(&[b"a.obj", b".text$mn", b""]));
        // (A word's top bit, changed, moves to one bit alone: the lanes
        // rotate apart, so that no one change of the next word undoes it
        // in both. Rotated alike, it did: bit 28.)
        let words =
            |a: u64, b: u64| ContentHash::of(&[&[a.to_le_bytes(), b.to_le_bytes()].concat()]);
        for bit in 0..64 {
            assert_ne!(words(1, 2), words(1 ^ 1 << 63, 2 ^ 1 << bit), "bit {bit}");
        }
        // (Fixed: a change of the hash makes every state file stale, so a
        // new format's version with it.)
        assert_eq!(a, hash(0x07ec_f918_fe50_01c0_5753_5dad_dd41_7468));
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
}
