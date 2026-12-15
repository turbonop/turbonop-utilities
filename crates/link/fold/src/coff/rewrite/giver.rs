//! Rewriting a member that gives up copies ([`strip`]): its units'
//! sections removed, their names made alias weak externals, and its
//! `.chks64` kept for what stays as it was ([`checksums`]).

use super::*;

/// A member (its `object`, as read, edited in place) with the copies it
/// gives up removed.
pub(super) fn strip<'a>(
    mut object: Object<'a>,
    parsed: &Parsed<'a>,
    removals: &[usize],
    anchors: &[&[u8]],
    edit: Option<&precomp::Edit>,
) -> Skeleton<'a> {
    let as_read = AsRead::of(&object);
    let facts = &parsed.facts;
    let mut removed = vec![false; object.sections.len()];
    for &u in removals {
        for s in &facts.units[u].sections {
            removed[s.index()] = true;
        }
    }
    // With its types shared, its precomputed type hashes (lld's .debug$H)
    // would be stale. Its section checksums (.chks64) are kept for the
    // sections that stay as they were (see `checksums`), or, in a form
    // not known, dropped.
    let sections = object.sections.len();
    for (i, s) in object.sections.iter().enumerate() {
        let name = s.name.as_bytes();
        if (name == b".chks64" && s.size() as usize != CHECKSUM_SIZE * sections)
            || (edit.is_some() && name == b".debug$H")
        {
            removed[i] = true;
        }
    }
    // The side tables, from the symbols as read.
    let fields = tables::strip(&mut object, &facts.tables, &removed);
    // The symbols that become alias weak externals: made after the edit,
    // since an auxiliary record moves the symbol table indices the side
    // tables hold.
    let mut weak: Vec<SymbolId> = Vec::new();
    // (And the aliases a library folded before has, in the new form.)
    renew_alias_default(&mut object);
    for &u in removals {
        let unit = &facts.units[u];
        for &id in &unit.symbols {
            if !object.symbols[id.index()].is_external() {
                continue;
            }
            // A moved copy's name stays defined here, as an alias (see
            // `alias_default`).
            weak.push(id);
            let s = &mut object.symbols[id.index()];
            s.section = SectionNumber::Undefined;
            s.value = 0;
            s.aux = Aux::None;
        }
    }
    let renumbering = object
        .remove_sections(|id, _| removed[id.index()])
        .expect("a foldable unit is referred to only by external symbols");
    let before = object.symbol_table_indices();
    let mut tag = None;
    // (Alias record, the plain record the relocations now name.)
    let mut retarget: Vec<(SymbolId, SymbolId)> = Vec::new();
    for id in weak {
        let id = renumbering
            .symbol(id)
            .expect("a unit's external symbols stay, undefined");
        let tag = *tag.get_or_insert_with(|| {
            object.push_symbol(Symbol::new(
                Name::new(alias_default(object.machine).to_vec()),
                0,
                SectionNumber::Undefined,
                0,
                StorageClass::EXTERNAL,
            ))
        });
        // Two records of the name: the alias first, then a plain undefined
        // external, which the relocations name. link.exe's ICF takes a
        // reference through a weak external for another target than one to
        // the name, so with the alias alone, code calling a moved function
        // stopped folding with identical code elsewhere (measured: 4,870
        // more functions in llvm-nm under /OPT:REF). And lld-link reads the
        // records in order: a plain undefined name first loads the member
        // the index names for it (95 more in llvm-nm), while after the alias
        // it loads nothing.
        let s = &object.symbols[id.index()];
        let plain = Symbol::new(
            s.name.clone(),
            0,
            SectionNumber::Undefined,
            s.kind,
            StorageClass::EXTERNAL,
        );
        retarget.push((id, object.push_symbol(plain)));
        let s = &mut object.symbols[id.index()];
        s.storage_class = StorageClass::WEAK_EXTERNAL;
        s.aux = Aux::WeakExternal(WeakExternal {
            tag,
            search: weak_search::ALIAS,
        });
    }
    if !retarget.is_empty() {
        let mut to: Vec<Option<SymbolId>> = vec![None; object.symbols.len()];
        for &(from, plain) in &retarget {
            to[from.index()] = Some(plain);
        }
        for sec in &mut object.sections {
            for r in &mut sec.relocations {
                if let Some(p) = to.get(r.symbol.index()).copied().flatten() {
                    r.symbol = p;
                }
            }
        }
    }
    // The anchors come before every external and weak external record (see
    // `anchors_first`).
    let first = anchors_first(&object);
    // All at once: inserting each renumbers every reference in the object
    // (on clangSema.lib, with hundreds of anchors in a member, rewriting
    // took 11 to 15 s instead of 0.15 s).
    let new: Vec<Symbol<'_>> = anchors
        .iter()
        .map(|a| {
            Symbol::new(
                Name::new(a.to_vec()),
                0,
                SectionNumber::Undefined,
                0,
                StorageClass::EXTERNAL,
            )
        })
        .collect();
    object.insert_symbols(SymbolId(first as u32), new);
    let now = object.symbol_table_indices();
    tables::renumber(&mut object, &fields, &renumbering, &|i| {
        let id = before
            .binary_search(&i)
            .expect("a table's entry names a symbol's primary record");
        now[if id >= first { id + anchors.len() } else { id }]
    });
    if let Some(edit) = edit {
        // Its types and symbols, renumbered into the shared types, and a
        // reference to the precompiled-types member, as a /Yu object's.
        let mut changed = vec![None; object.sections.len()];
        for (id, data) in &edit.sections {
            let id = renumbering
                .section(*id)
                .expect("a shared member's debug sections stay");
            object.sections[id.index()].data = SectionData::Bytes(Cow::Owned(data.clone()));
            changed[id.index()] = Some(object.sections[id.index()].size());
        }
        for s in &mut object.symbols {
            if let (SectionNumber::Section(id), Aux::Section(d)) = (s.section, &mut s.aux)
                && let Some(Some(size)) = changed.get(id.index())
            {
                d.length = *size;
            }
        }
        object.forget_layout();
        object.push_symbol(Symbol::new(
            Name::new(edit.symbol.clone()),
            0,
            SectionNumber::Undefined,
            0,
            StorageClass::EXTERNAL,
        ));
    }
    checksums(&as_read, &mut object, &renumbering);
    object
        .write_skeleton(HOLE)
        .expect("a rewritten member fits its format")
}

/// Where a member that gave up copies gets its references to the anchors:
/// before its first external or weak external record, so after only the
/// static records (`.file`, `@comp.id`, `@feat.00`, section symbols) that
/// precede it.
///
/// This keeps link.exe's load order. A library sweep goes through the
/// undefined names in the order they became undefined, a loaded member's
/// in the order of its records (measured: a member's anchors were found in
/// its symbol table's order, and then the names of the members loaded after
/// it). With the anchors last, a sweep reached a member's moved names (still
/// undefined, the synthesized members not yet loaded) before its anchors,
/// and some sweeps ended early once an anchored member loaded: the members
/// they would have gone on to load came in a later pass, in another order,
/// and two of `llvm-nm`'s 55 C++ initializers moved. (Reproduced with five
/// of `LLVMObject.lib`'s members and one synthesized member; which records
/// end the sweep, and why, isn't known: hand-made objects of the same
/// shape didn't.) With the anchors first, the synthesized members load
/// before the sweep reaches the moved names, and `llvm-nm` loads its 637
/// members in the original order.
pub(super) fn anchors_first(object: &Object<'_>) -> usize {
    object
        .symbols
        .iter()
        .position(|s| s.is_external() || s.storage_class == StorageClass::WEAK_EXTERNAL)
        .unwrap_or(object.symbols.len())
}

/// What [`checksums`] needs of a member as read, before it is edited in
/// place: where each section's bytes were (a section that still has them
/// is as it was), and its `.chks64`'s bytes.
pub(super) struct AsRead<'a> {
    pub(super) sections: Vec<(*const u8, usize)>,
    pub(super) checksums: Option<Cow<'a, [u8]>>,
}

impl<'a> AsRead<'a> {
    pub(super) fn of(object: &Object<'a>) -> Self {
        AsRead {
            sections: object
                .sections
                .iter()
                .map(|s| (s.bytes().as_ptr(), s.bytes().len()))
                .collect(),
            checksums: object
                .sections
                .iter()
                .find(|s| s.name.as_bytes() == b".chks64")
                .map(|s| match s.data.borrowed() {
                    Some(b) => Cow::Borrowed(b),
                    None => Cow::Owned(s.bytes().to_vec()),
                }),
        }
    }
}

/// Rewrites a changed member's `.chks64` (one 8-byte checksum for each
/// section, in section order, as cl writes it): the checksums of the
/// sections that stay as they were (the same bytes as in `original`), and
/// 0 (as cl gives `.bss`) for those that changed. link.exe takes the
/// contributions' CRCs in its PDB from them (likely: without them, every
/// contribution of a changed member had none), and neither linker checks
/// them in a full link (phase 0).
pub(super) fn checksums(original: &AsRead<'_>, object: &mut Object<'_>, renumbering: &Renumbering) {
    let Some(c) = object
        .sections
        .iter()
        .position(|s| s.name.as_bytes() == b".chks64")
    else {
        return;
    };
    let Some(old) = &original.checksums else {
        return;
    };
    let mut of_new = vec![None; object.sections.len()];
    for i in 0..original.sections.len() {
        if let Some(n) = renumbering.section(SectionId(i as u32)) {
            of_new[n.index()] = Some(i);
        }
    }
    let mut data = Vec::with_capacity(CHECKSUM_SIZE * object.sections.len());
    for (j, s) in object.sections.iter().enumerate() {
        let b = s.bytes();
        let entry = match of_new[j] {
            Some(i) if j != c && original.sections[i] == (b.as_ptr(), b.len()) => {
                &old[CHECKSUM_SIZE * i..CHECKSUM_SIZE * (i + 1)]
            }
            _ => &[0; CHECKSUM_SIZE][..],
        };
        data.extend_from_slice(entry);
    }
    let size = data.len() as u32;
    object.sections[c].data = SectionData::Bytes(Cow::Owned(data));
    for s in &mut object.symbols {
        if s.section == SectionNumber::Section(SectionId(c as u32))
            && let Aux::Section(d) = &mut s.aux
        {
            d.length = size;
        }
    }
    object.forget_layout();
}
