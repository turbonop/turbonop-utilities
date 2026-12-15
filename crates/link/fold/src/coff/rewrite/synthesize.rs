//! Writing a synthesized member ([`synthesize`]): the surviving copies,
//! their outside references, its anchor, and its environment.

use super::*;

/// The most sections a regular object can have; past it, big-obj.
pub(super) const MAX_REGULAR_SECTIONS: usize = turbonop_coff::section_number::MAX_REGULAR as usize;

/// A synthesized member, named `name`.
pub(super) fn synthesize<'a>(
    s: &Synth,
    objects: Objects<'_, 'a>,
    parsed: &[Parsed<'a>],
    plan: Option<&precomp::Plan>,
    anchor: &[u8],
    name: &[u8],
) -> Skeleton<'a> {
    let (m0, _) = s.units[0];
    let first = objects.get(m0);
    let facts0 = &parsed[m0].facts;
    let mut o = Object::new(Format::Regular, first.machine);

    // Directives and the absolute symbols first, as compilers write them.
    if !facts0.mismatches.is_empty() {
        let mut text = Vec::new();
        for d in &facts0.mismatches {
            text.push(b' ');
            text.extend_from_slice(d);
        }
        let id = o.push_section(Section::new(
            Name::new(b".drectve".to_vec()),
            scn::LNK_INFO | scn::LNK_REMOVE | scn::aligned(1),
            SectionData::Bytes(Cow::Owned(text)),
        ));
        o.push_symbol(section_symbol(
            b".drectve",
            id,
            SectionDefinition::default(),
        ));
    }
    if let Some(v) = facts0.comp_id {
        o.push_symbol(Symbol::new(
            Name::new(b"@comp.id".to_vec()),
            v,
            SectionNumber::Absolute,
            0,
            StorageClass::STATIC,
        ));
    }
    if let Some(v) = facts0.feat00 {
        o.push_symbol(Symbol::new(
            Name::new(b"@feat.00".to_vec()),
            v,
            SectionNumber::Absolute,
            0,
            StorageClass::STATIC,
        ));
    }
    for (name, v) in &facts0.markers {
        o.push_symbol(Symbol::new(
            Name::new(name.clone()),
            *v,
            SectionNumber::Absolute,
            0,
            StorageClass::STATIC,
        ));
    }

    // What is placed as a unit: the folded units, then the copies of the
    // local units they reach (`--locals=copy`).
    let mut placements: Vec<(usize, usize)> = s.units.clone();
    // Each copy's placement, or its piece's symbol here once made.
    let mut copy_at: Vec<usize> = vec![usize::MAX; s.copies.len()];
    for (i, c) in s.copies.iter().enumerate() {
        if let locals::Node::Unit(v) = c.node {
            copy_at[i] = placements.len();
            placements.push((c.member, v as usize));
        }
    }
    let folded = s.units.len();

    // The units' CodeView, renumbered into the member's own (phase 2.4);
    // its per-object .debug$S first, as compilers write it.
    let mut debug = debug::Builder::new(parsed, objects, plan);
    debug.begin(&mut o, &placements);

    // The units: their sections and symbols. Relocations are filled in after, once every
    // unit's symbols are in.
    let mut placed: Vec<Placed> = Vec::with_capacity(placements.len());
    let mut defined: HashMap<Vec<u8>, SymbolId> = HashMap::default();
    // The local COMDAT symbols' names of the local units copied, which two
    // copies mustn't share.
    let mut local_comdats: HashMap<Vec<u8>, u32> = HashMap::default();
    // Each unit section's giver (member, section), by its section here: for
    // the section checksums.
    let mut given: HashMap<u32, (usize, SectionId)> = HashMap::default();
    for (k, &(m, u)) in placements.iter().enumerate() {
        let object = objects.get(m);
        let unit = &parsed[m].facts.units[u];
        let mut p = Placed {
            sections: HashMap::default(),
            symbols: HashMap::default(),
        };
        for &id in &unit.sections {
            let sec = &object.sections[id.index()];
            let copy = if tables::moves_with_unit(sec.name.as_bytes()) {
                let mut copy = sec.clone();
                copy.relocations = Vec::new();
                copy
            } else if is_debug(sec.name.as_bytes()) {
                debug.section(k, m, id, sec)
            } else {
                let mut copy = sec.clone();
                copy.relocations = Vec::new();
                copy
            };
            let new = o.push_section(copy);
            given.insert(new.0, (m, id));
            p.sections.insert(id.0, new);
        }
        let mut leader_named = false;
        for &id in &unit.symbols {
            let sym = &object.symbols[id.index()];
            let Some(old) = sym.section.id() else {
                continue;
            };
            let Some(&new) = p.sections.get(&old.0) else {
                continue;
            };
            let mut copy = sym.clone();
            copy.section = SectionNumber::Section(new);
            copy.aux = match &sym.aux {
                Aux::Section(d) => {
                    let mut d = *d;
                    d.number = if d.selection == ComdatSelection::ASSOCIATIVE {
                        d.number.and_then(|n| p.sections.get(&n.0).copied())
                    } else {
                        None
                    };
                    Aux::Section(d)
                }
                // Function definitions' links to .bf and line numbers don't
                // survive a move; MSVC and LLVM write none.
                Aux::Function(_) => Aux::None,
                other => other.clone(),
            };
            // A copied local unit's COMDAT symbol: another copy's name gets
            // a suffix, as one object can't have two COMDATs of one name.
            if k >= folded
                && !leader_named
                && old == unit.leader
                && !matches!(sym.aux, Aux::Section(_))
            {
                leader_named = true;
                let n = local_comdats
                    .entry(sym.name.as_bytes().to_vec())
                    .or_insert(0);
                if *n > 0 {
                    let mut v = sym.name.as_bytes().to_vec();
                    v.extend_from_slice(format!("$turbonop-lib{n}").as_bytes());
                    copy.name = Name::new(v);
                }
                *n += 1;
            }
            let new_id = o.push_symbol(copy);
            if sym.is_external() {
                defined.insert(o.symbols[new_id.index()].name.as_bytes().to_vec(), new_id);
            }
            p.symbols.insert(id.0, new_id);
        }
        placed.push(p);
    }

    // The pieces copied: each a section of its own, with one symbol.
    let mut pieces: Vec<(usize, SectionId, SymbolId)> = Vec::new();
    for (i, c) in s.copies.iter().enumerate() {
        let locals::Node::Piece(p) = c.node else {
            continue;
        };
        let object = objects.get(c.member);
        let piece = &parsed[c.member].facts.pieces[p as usize];
        let source = &object.sections[piece.section.index()];
        let bytes = &source.bytes()[piece.start as usize..piece.end as usize];
        let id = o.push_section(Section::new(
            Name::new(source.name.as_bytes().to_vec()),
            source.characteristics,
            SectionData::Bytes(Cow::Owned(bytes.to_vec())),
        ));
        o.push_symbol(section_symbol(
            source.name.as_bytes(),
            id,
            SectionDefinition::default(),
        ));
        let label = &object.symbols[piece.labels[0].index()];
        let symbol = o.push_symbol(Symbol::new(
            label.name.clone(),
            0,
            SectionNumber::Section(id),
            label.kind,
            StorageClass::STATIC,
        ));
        copy_at[i] = pieces.len();
        pieces.push((i, id, symbol));
    }
    let mut exact = HashMap::default();
    let mut by_contents = HashMap::default();
    for (i, c) in s.copies.iter().enumerate() {
        exact.insert((c.member, c.node), i);
        by_contents
            .entry(contents(parsed, c.member, c.node))
            .or_insert(i);
    }
    let copies = Copies {
        parsed,
        placements: &placements,
        copy_at: &copy_at,
        pieces: &pieces,
        exact,
        by_contents,
    };

    // Relocations: inside a unit, to its own symbols; to a local it
    // reaches, to the copy's; outside, by name, to a symbol defined here or
    // to an undefined external.
    let mut names = Names {
        defined,
        undefined: HashMap::default(),
        weak: HashMap::default(),
    };
    for (k, &(m, u)) in placements.iter().enumerate() {
        let object = objects.get(m);
        let unit = &parsed[m].facts.units[u];
        for &id in &unit.sections {
            let Some(&new) = placed[k].sections.get(&id.0) else {
                continue;
            };
            let mut relocations = Vec::with_capacity(object.sections[id.index()].relocations.len());
            for r in &object.sections[id.index()].relocations {
                let symbol = match placed[k].symbols.get(&r.symbol.0) {
                    Some(&inside) => inside,
                    None => match copies.local(m, unit.edges(), r.symbol, &placed) {
                        Some(copy) => copy,
                        None => names.outside(&mut o, object, &object.symbols[r.symbol.index()]),
                    },
                };
                relocations.push(Relocation {
                    offset: debug.offset(k, id, r.offset),
                    symbol,
                    kind: r.kind,
                });
            }
            o.sections[new.index()].relocations = relocations;
        }
    }
    for &(i, id, _) in &pieces {
        let c = &s.copies[i];
        let locals::Node::Piece(p) = c.node else {
            continue;
        };
        let object = objects.get(c.member);
        let piece = &parsed[c.member].facts.pieces[p as usize];
        let source = &object.sections[piece.section.index()];
        let mut relocations = Vec::with_capacity(piece.relocations.len());
        for &ri in &piece.relocations {
            let r = &source.relocations[ri as usize];
            let symbol = match copies.local(c.member, &piece.edges, r.symbol, &placed) {
                Some(copy) => copy,
                None => names.outside(&mut o, object, &object.symbols[r.symbol.index()]),
            };
            relocations.push(Relocation {
                offset: r.offset - piece.start,
                symbol,
                kind: r.kind,
            });
        }
        o.sections[id.index()].relocations = relocations;
    }
    let table_fields = tables::place(
        &mut o,
        &placements,
        parsed,
        objects,
        &placed,
        &mut |o, k, old| {
            let (m, u) = placements[k];
            let object = objects.get(m);
            match copies.local(m, parsed[m].facts.units[u].edges(), old, &placed) {
                Some(copy) => copy,
                None => names.outside(o, object, &object.symbols[old.index()]),
            }
        },
    );
    debug.finish(&mut o, m0, name);
    o.push_symbol(Symbol::new(
        Name::new(anchor.to_vec()),
        0,
        SectionNumber::Absolute,
        0,
        StorageClass::EXTERNAL,
    ));
    if o.sections.len() > MAX_REGULAR_SECTIONS {
        o.set_format(Format::BigObj)
            .expect("a new object converts to big-obj");
    }
    tables::finish(&mut o, &table_fields);
    synthesized_checksums(&mut o, &given, objects, &placements);
    o.sync_section_definitions();
    o.write_skeleton(HOLE)
        .expect("a synthesized member fits its format")
}

/// A member's `.chks64` of cl's form (8 bytes for each section), if it
/// has one.
pub(super) fn checksums_of<'o>(object: &'o Object<'_>) -> Option<&'o [u8]> {
    let s = object
        .sections
        .iter()
        .find(|s| s.name.as_bytes() == b".chks64")?;
    let b = s.bytes();
    (b.len() == CHECKSUM_SIZE * object.sections.len()).then_some(b)
}

/// A synthesized member's `.chks64`, if every member it was made from
/// (`placements`') has one: each section's checksum its giver's (`given`)
/// if it has the giver's bytes, else 0 (as [`checksums`] gives a changed
/// member's). link.exe orders the copies of a section `/OPT:ICF` folds by
/// these: without them, a synthesized member's copy led where the
/// library's own member's did not (clang's compact libraries).
pub(super) fn synthesized_checksums(
    o: &mut Object<'_>,
    given: &HashMap<u32, (usize, SectionId)>,
    objects: Objects<'_, '_>,
    placements: &[(usize, usize)],
) {
    let mut members: Vec<usize> = placements.iter().map(|&(m, _)| m).collect();
    members.sort_unstable();
    members.dedup();
    if members
        .iter()
        .any(|&m| checksums_of(objects.get(m)).is_none())
    {
        return;
    }
    let count = o.sections.len() + 1;
    let mut data = Vec::with_capacity(CHECKSUM_SIZE * count);
    for (j, s) in o.sections.iter().enumerate() {
        let entry = given.get(&(j as u32)).and_then(|&(m, id)| {
            let giver = objects.get(m);
            let sums = checksums_of(giver)?;
            (giver.sections[id.index()].bytes() == s.bytes())
                .then(|| &sums[CHECKSUM_SIZE * id.index()..CHECKSUM_SIZE * (id.index() + 1)])
        });
        data.extend_from_slice(entry.unwrap_or(&[0; CHECKSUM_SIZE]));
    }
    // (And its own: 0.)
    data.extend_from_slice(&[0; CHECKSUM_SIZE]);
    let id = o.push_section(Section::new(
        Name::new(b".chks64".to_vec()),
        scn::LNK_INFO | scn::LNK_REMOVE,
        SectionData::Bytes(Cow::Owned(data)),
    ));
    o.push_symbol(section_symbol(b".chks64", id, SectionDefinition::default()));
}

/// Where a synthesized member's copies of locals went.
pub(super) struct Copies<'c, 'p, 'a> {
    pub(super) parsed: &'p [Parsed<'a>],
    /// What is placed as a unit (member, unit).
    pub(super) placements: &'c [(usize, usize)],
    /// Each copy's placement (a local unit) or position in `pieces`.
    pub(super) copy_at: &'c [usize],
    /// The pieces made: (copy, section, symbol).
    pub(super) pieces: &'c [(usize, SectionId, SymbolId)],
    /// Each copy by (member, node), and by contents.
    pub(super) exact: HashMap<(usize, locals::Node), usize>,
    pub(super) by_contents: HashMap<(u8, u128), usize>,
}

impl Copies<'_, '_, '_> {
    /// The symbol here for member `m`'s local `target`, which a placed
    /// unit or a piece copied reaches through `edges`, if it is one.
    pub(super) fn local(
        &self,
        m: usize,
        edges: &[locals::Edge],
        target: SymbolId,
        placed: &[Placed],
    ) -> Option<SymbolId> {
        let e = edges.iter().find(|e| e.symbol == target)?;
        let i = self.find(m, e.node)?;
        match e.node {
            locals::Node::Unit(_) => {
                let k = self.copy_at[i];
                let (cm, cu) = self.placements[k];
                let source = *self.parsed[cm].facts.units[cu]
                    .symbols
                    .get(e.position as usize)?;
                placed[k].symbols.get(&source.0).copied()
            }
            locals::Node::Piece(_) => Some(self.pieces[self.copy_at[i]].2),
        }
    }

    /// The copy that stands for member `m`'s `node`: its own, or (under
    /// `merge`) one with the same contents.
    pub(super) fn find(&self, m: usize, node: locals::Node) -> Option<usize> {
        if let Some(&i) = self.exact.get(&(m, node)) {
            return Some(i);
        }
        self.by_contents
            .get(&contents(self.parsed, m, node))
            .copied()
    }
}

/// What `merge` makes one copy of: a local's kind and contents.
pub(super) fn contents(parsed: &[Parsed<'_>], m: usize, node: locals::Node) -> (u8, u128) {
    let f = &parsed[m].facts;
    match node {
        locals::Node::Unit(v) => (1, f.units[v as usize].structural()),
        locals::Node::Piece(p) => (2, f.pieces[p as usize].closure),
    }
}

/// Where one unit's sections and symbols went in a synthesized member, by
/// their numbers in the member they came from.
pub(super) struct Placed {
    pub(super) sections: HashMap<u32, SectionId>,
    pub(super) symbols: HashMap<u32, SymbolId>,
}

/// The symbols a synthesized member names things outside its units by.
pub(super) struct Names {
    /// External symbols defined here, by name.
    pub(super) defined: HashMap<Vec<u8>, SymbolId>,
    /// Undefined externals and weak externals made here, by name.
    pub(super) undefined: HashMap<Vec<u8>, SymbolId>,
    pub(super) weak: HashMap<Vec<u8>, SymbolId>,
}

impl Names {
    /// A symbol by name: defined here, or an undefined external.
    pub(super) fn by_name(&mut self, o: &mut Object<'_>, name: &[u8], kind: u16) -> SymbolId {
        if let Some(&d) = self.defined.get(name) {
            return d;
        }
        *self.undefined.entry(name.to_vec()).or_insert_with(|| {
            o.push_symbol(Symbol::new(
                Name::new(name.to_vec()),
                0,
                SectionNumber::Undefined,
                kind,
                StorageClass::EXTERNAL,
            ))
        })
    }

    /// The symbol here for `target`, a symbol of `object` outside the
    /// units: by name, or a weak external made again here, its default by
    /// name.
    pub(super) fn outside(
        &mut self,
        o: &mut Object<'_>,
        object: &Object<'_>,
        target: &Symbol<'_>,
    ) -> SymbolId {
        let Some((search, default)) = units::weak_default(object, target) else {
            return self.by_name(o, target.name.as_bytes(), target.kind);
        };
        let name = target.name.as_bytes();
        if let Some(&w) = self.weak.get(name) {
            return w;
        }
        // (A library folded before: its aliases' default, in the new form.)
        let default = if default == LEGACY_ALIAS_DEFAULT {
            alias_default(object.machine)
        } else {
            default
        };
        let tag = self.by_name(o, default, 0);
        let mut w = Symbol::new(
            Name::new(name.to_vec()),
            0,
            SectionNumber::Undefined,
            target.kind,
            StorageClass::WEAK_EXTERNAL,
        );
        w.aux = Aux::WeakExternal(WeakExternal { tag, search });
        let id = o.push_symbol(w);
        self.weak.insert(name.to_vec(), id);
        id
    }
}

/// Adds a section of `data` and its section symbol.
pub(super) fn push_section(
    o: &mut Object<'_>,
    name: &[u8],
    characteristics: u32,
    data: Vec<u8>,
) -> SectionId {
    let id = o.push_section(Section::new(
        Name::new(name.to_vec()),
        characteristics,
        SectionData::Bytes(Cow::Owned(data)),
    ));
    o.push_symbol(section_symbol(name, id, SectionDefinition::default()));
    id
}

/// Section `id`'s symbol, named `name`, with its definition `def`.
pub(super) fn section_symbol(
    name: &[u8],
    id: SectionId,
    def: SectionDefinition,
) -> Symbol<'static> {
    let mut s = Symbol::new(
        Name::new(name.to_vec()),
        0,
        SectionNumber::Section(id),
        0,
        StorageClass::STATIC,
    );
    s.aux = Aux::Section(def);
    s
}
