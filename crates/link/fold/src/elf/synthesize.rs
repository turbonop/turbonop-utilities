//! Writing a synthesized member ([`synthesize`]): the surviving copies,
//! their symbols and relocations, its anchor, and their DWARF.

use super::*;

/// What a synthesized member's DWARF came to.
#[derive(Clone, Debug, Default)]
pub(super) struct Debugged {
    /// Why it has none, if its units had some.
    pub(super) dropped: Option<&'static str>,
    pub(super) roots: usize,
    pub(super) tombstoned: usize,
    pub(super) bytes: u64,
}

/// A synthesized member holding `units` (each its member and its index
/// there), with their FDEs and CIEs, in the first one's environment. It is
/// synthesized member `me`; `moved_into` gives each moved name's
/// synthesized member, and `anchors` each one's anchor.
pub(super) fn synthesize<'a>(
    parsed: &[Parsed<'a>],
    units: &[(usize, usize)],
    me: usize,
    moved_into: &Map<&[u8], usize>,
    anchors: &[Vec<u8>],
    debug: Option<&Result<dwarf::Source<'_>, &'static str>>,
) -> Result<(Vec<u8>, Debugged), String> {
    let anchor = &anchors[me];
    let mut deps: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    let (m0, _) = *units.first().ok_or("no units")?;
    let first = parsed[m0].obj.as_ref().ok_or("unread")?;
    let class = first.class();
    let endian = first.endian();
    let header: Header = first.header;
    let (symsize, relasize) = match class {
        Class::Elf32 => (16, 12),
        Class::Elf64 => (24, 24),
    };
    let mut sections: Vec<Section<'a>> = vec![Section {
        name: Cow::Borrowed(b""),
        name_offset: 0,
        kind: SectionType::NULL,
        flags: 0,
        addr: 0,
        link: 0,
        info: 0,
        addralign: 0,
        entsize: 0,
        nobits_size: 0,
        data: Data::NoBits,
    }];
    // Each (member, section) copied: its index here.
    let mut placed: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for &(m, u) in units {
        let obj = parsed[m].obj.as_ref().ok_or("unread")?;
        let unit = &parsed[m].units[u];
        let g = &obj.sections[unit.group];
        placed.insert((m, unit.group), sections.len());
        sections.push(g.clone());
        for &s in &unit.sections {
            placed.insert((m, s), sections.len());
            sections.push(obj.sections[s].clone());
        }
    }
    // SHF_LINK_ORDER links to the copies.
    for &(m, u) in units {
        let obj = parsed[m].obj.as_ref().ok_or("unread")?;
        for &s in &parsed[m].units[u].sections {
            let sec = &obj.sections[s];
            if sec.flags & section_flags::LINK_ORDER != 0 {
                let to = *placed
                    .get(&(m, sec.link as usize))
                    .ok_or("SHF_LINK_ORDER to a section not copied")?;
                sections[placed[&(m, s)]].link = to as u32;
            }
        }
    }
    // Environment sections.
    for &i in &parsed[m0].env_sections {
        let mut s = first.sections[i].clone();
        s.link = 0;
        sections.push(s);
    }
    // .eh_frame: the CIEs the FDEs name, then the FDEs.
    let eh_template = parsed[m0].eh_frame.map(|i| first.sections[i].clone());
    let mut eh_pieces: Vec<(usize, usize, bool)> = Vec::new(); // (member, record, is cie)
    // Each CIE copied: its place among the pieces.
    let mut cie_place: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for &(m, u) in units {
        if let Some(eh) = &parsed[m].eh {
            for &f in &parsed[m].units[u].fdes {
                if let Some(c) = eh.cie(f) {
                    cie_place.entry((m, c)).or_insert_with(|| {
                        eh_pieces.push((m, c, true));
                        eh_pieces.len() - 1
                    });
                }
            }
        }
    }
    let cies = eh_pieces.len();
    for &(m, u) in units {
        for &f in &parsed[m].units[u].fdes {
            eh_pieces.push((m, f, false));
        }
    }
    let eh_index = if eh_pieces.is_empty() {
        None
    } else {
        let mut s = eh_template.ok_or("FDEs without .eh_frame")?;
        s.link = 0;
        s.info = 0;
        sections.push(s);
        Some(sections.len() - 1)
    };
    // Its relocations, as the first member's (`.rela.eh_frame` or
    // `.rel.eh_frame`).
    let eh_rel_template = parsed[m0].eh_rel.map(|r| first.sections[r].clone());
    let rela_eh = match (eh_index, eh_rel_template) {
        (Some(eh), Some(mut s)) => {
            s.info = eh as u32;
            s.data = Data::Relocations(Vec::new().into());
            sections.push(s);
            Some(sections.len() - 1)
        }
        (Some(eh), None) => {
            sections.push(Section {
                name: Cow::Borrowed(b".rela.eh_frame"),
                name_offset: 0,
                kind: SectionType::RELA,
                flags: section_flags::INFO_LINK,
                addr: 0,
                link: 0,
                info: eh as u32,
                addralign: 8,
                entsize: relasize,
                nobits_size: 0,
                data: Data::Relocations(Vec::new().into()),
            });
            Some(sections.len() - 1)
        }
        _ => None,
    };
    // The units' DWARF (see the module's documentation).
    let mut debugged = Debugged::default();
    let built = match debug {
        _ if units.iter().any(|&(m, _)| m != m0) => Err("units of more than one member"),
        Some(Ok(src)) => {
            let moved: BTreeSet<usize> = units
                .iter()
                .flat_map(|&(m, u)| parsed[m].units[u].sections.iter().copied())
                .collect();
            dwarf::build(src, &moved, None)
        }
        Some(Err(e)) => Err(*e),
        None => Ok(None),
    };
    let built = match built {
        Ok(b) => b,
        Err(e) => {
            debugged.dropped = Some(e);
            None
        }
    };
    // Each output debug section's index here, and its relocations'.
    let mut debug_index: Vec<usize> = Vec::new();
    let mut debug_rela: Vec<Option<usize>> = Vec::new();
    if let Some(b) = &built {
        debugged.roots = b.roots;
        debugged.tombstoned = b.tombstoned;
        for s in &b.sections {
            if s.bytes.is_empty() && s.rels.is_empty() {
                debug_index.push(usize::MAX);
                debug_rela.push(None);
                continue;
            }
            debugged.bytes += s.bytes.len() as u64;
            sections.push(Section {
                name: Cow::Borrowed(s.name),
                name_offset: 0,
                kind: SectionType::PROGBITS,
                flags: if s.strings {
                    section_flags::MERGE | section_flags::STRINGS
                } else {
                    0
                },
                addr: 0,
                link: 0,
                info: 0,
                addralign: 1,
                entsize: u64::from(s.strings),
                nobits_size: 0,
                data: Data::Bytes(Cow::Owned(s.bytes.clone())),
            });
            let at = sections.len() - 1;
            debug_index.push(at);
            if s.rels.is_empty() {
                debug_rela.push(None);
                continue;
            }
            let mut name = b".rela".to_vec();
            name.extend_from_slice(s.name);
            sections.push(Section {
                name: Cow::Owned(name),
                name_offset: 0,
                kind: SectionType::RELA,
                flags: section_flags::INFO_LINK,
                addr: 0,
                link: 0,
                info: at as u32,
                addralign: 8,
                entsize: relasize,
                nobits_size: 0,
                data: Data::Relocations(Vec::new().into()),
            });
            debug_rela.push(Some(sections.len() - 1));
        }
    }
    let symtab = sections.len();
    sections.push(Section {
        name: Cow::Borrowed(b".symtab"),
        name_offset: 0,
        kind: SectionType::SYMTAB,
        flags: 0,
        addr: 0,
        link: (symtab + 1) as u32,
        info: 0,
        addralign: 8,
        entsize: symsize,
        nobits_size: 0,
        data: Data::Symbols(Vec::new()),
    });
    sections.push(Section {
        name: Cow::Borrowed(b".strtab"),
        name_offset: 0,
        kind: SectionType::STRTAB,
        flags: 0,
        addr: 0,
        link: 0,
        info: 0,
        addralign: 1,
        entsize: 0,
        nobits_size: 0,
        data: Data::Bytes(Cow::Borrowed(b"\0")),
    });
    sections.push(Section {
        name: Cow::Borrowed(b".shstrtab"),
        name_offset: 0,
        kind: SectionType::STRTAB,
        flags: 0,
        addr: 0,
        link: 0,
        info: 0,
        addralign: 1,
        entsize: 0,
        nobits_size: 0,
        data: Data::Bytes(Cow::Borrowed(b"\0")),
    });
    let shstrndx = sections.len() - 1;

    // Symbols: locals (sections' and the units'), then globals.
    let mut locals: Vec<Symbol<'a>> = vec![Symbol {
        name: Cow::Borrowed(b""),
        name_offset: 0,
        value: 0,
        size: 0,
        info: 0,
        other: 0,
        shndx: 0,
        xindex: false,
    }];
    let mut globals: Vec<Symbol<'a>> = Vec::new();
    // (member, old symbol) -> (local?, index in its list).
    let mut sym_map: BTreeMap<(usize, usize), (bool, usize)> = BTreeMap::new();
    let mut global_of: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut section_symbol: BTreeMap<usize, usize> = BTreeMap::new();
    for &(m, u) in units {
        parsed[m].obj.as_ref().ok_or("unread")?;
        let all = parsed[m].symbols();
        // (The unit's own, found once by `parse`: a scan of every symbol
        // for each unit was quadratic in a large member.)
        for &i in &parsed[m].units[u].symbols {
            let s = &all[i];
            let new_sec = placed[&(m, s.shndx as usize)] as u32;
            let mut c = s.clone();
            c.set_section(SectionId(new_sec));
            if s.bind() == SymbolBinding::LOCAL {
                if s.kind() == SymbolType::SECTION {
                    let at = *section_symbol.entry(new_sec as usize).or_insert_with(|| {
                        locals.push(c.clone());
                        locals.len() - 1
                    });
                    sym_map.insert((m, i), (true, at));
                } else {
                    locals.push(c);
                    sym_map.insert((m, i), (true, locals.len() - 1));
                }
            } else {
                global_of.insert(s.name.to_vec(), globals.len());
                sym_map.insert((m, i), (false, globals.len()));
                globals.push(c);
            }
        }
    }
    // A section symbol for every copied section a relocation may name.
    let mut section_sym = |locals: &mut Vec<Symbol<'a>>, sec: usize| -> usize {
        *section_symbol.entry(sec).or_insert_with(|| {
            locals.push(Symbol {
                name: Cow::Borrowed(b""),
                name_offset: 0,
                value: 0,
                size: 0,
                info: symbol_info(SymbolBinding::LOCAL, SymbolType::SECTION),
                other: 0,
                shndx: sec as u32,
                xindex: sec as u32 >= turbonop_elf::section_index::LORESERVE,
            });
            locals.len() - 1
        })
    };
    // The symbol a relocation of member m names, here.
    let mut target = |locals: &mut Vec<Symbol<'a>>,
                      globals: &mut Vec<Symbol<'a>>,
                      m: usize,
                      si: usize|
     -> Result<(bool, usize), String> {
        if let Some(&t) = sym_map.get(&(m, si)) {
            return Ok(t);
        }
        let s = parsed[m]
            .symbols()
            .get(si)
            .ok_or("a relocation names no symbol")?;
        if si == 0 {
            return Ok((true, 0));
        }
        if s.bind() == SymbolBinding::LOCAL {
            // A section symbol of a copied section (a local symbol of a
            // unit is mapped already).
            if s.kind() == SymbolType::SECTION
                && let Some(&sec) = placed.get(&(m, s.shndx as usize))
            {
                return Ok((true, section_sym(locals, sec)));
            }
            return Err("a relocation names a local symbol not copied".into());
        }
        if let Some(&g) = global_of.get(&*s.name) {
            return Ok((false, g));
        }
        let mut u = s.clone();
        u.value = 0;
        u.size = 0;
        if let Some(&k) = moved_into.get(&*s.name)
            && k != me
        {
            // Moved into another synthesized member: a weak reference,
            // and that member's anchor (as a giver refers to it).
            u.info = symbol_info(SymbolBinding::WEAK, s.kind());
            deps.insert(k);
        } else if s.shndx != section_index::UNDEF {
            // Defined in its member but not moved: a strong reference, so
            // that it loads that member (a weak one wouldn't).
            u.info = symbol_info(SymbolBinding::GLOBAL, s.kind());
        }
        u.set_special(section_index::UNDEF);
        global_of.insert(s.name.to_vec(), globals.len());
        globals.push(u);
        Ok((false, globals.len() - 1))
    };
    // Relocations, groups' signatures, and .eh_frame.
    let mut fix_ups: Vec<FixUp> = Vec::new();
    for &(m, u) in units {
        let obj = parsed[m].obj.as_ref().ok_or("unread")?;
        let unit = &parsed[m].units[u];
        for &s in &unit.sections {
            let sec = &obj.sections[s];
            if let Data::Relocations(rs) = &sec.data {
                let mut out = Vec::with_capacity(rs.len());
                for r in rs {
                    let t = target(
                        &mut locals,
                        &mut globals,
                        m,
                        obj.relocation_symbol(r).index(),
                    )?;
                    out.push((r, m, t));
                }
                fix_ups.push((placed[&(m, s)], m, out));
            }
        }
        let g = &obj.sections[unit.group];
        let sig = target(&mut locals, &mut globals, m, g.info as usize)?;
        fix_ups.push((
            placed[&(m, unit.group)],
            m,
            vec![(
                Relocation {
                    offset: 0,
                    info: 0,
                    addend: 0,
                },
                m,
                sig,
            )],
        ));
    }
    let mut eh_relocs: Vec<(Relocation, (bool, usize))> = Vec::new();
    let eh_bytes;
    if let Some(eh) = eh_index {
        let big = endian == Endian::Big;
        let mut pieces: Vec<(Vec<u8>, Option<usize>, usize)> = Vec::new();
        let mut origin: Vec<(usize, usize)> = Vec::new();
        for &(m, rec, is_cie) in &eh_pieces {
            let e = parsed[m].eh.as_ref().ok_or("no records")?;
            let obj = parsed[m].obj.as_ref().ok_or("unread")?;
            let data = section_bytes(&obj.sections[e.section]);
            let r = &e.records[rec];
            let cie = if is_cie {
                None
            } else {
                let c = e.cie(rec).ok_or("an FDE without its CIE")?;
                Some(*cie_place.get(&(m, c)).ok_or("a CIE not copied")?)
            };
            pieces.push((data[r.start..r.end()].to_vec(), cie, r.id_at));
            origin.push((m, rec));
        }
        debug_assert!(cies <= pieces.len());
        let refs: Vec<(&[u8], Option<usize>, usize)> = pieces
            .iter()
            .map(|(b, c, i)| (b.as_slice(), *c, *i))
            .collect();
        let (bytes, starts) = eh_frame::build(&refs, big);
        eh_bytes = bytes;
        for (k, &(m, rec)) in origin.iter().enumerate() {
            let obj = parsed[m].obj.as_ref().ok_or("unread")?;
            let e = parsed[m].eh.as_ref().ok_or("no records")?;
            let start = e.records[rec].start as u64;
            for rel in e.rels(rec) {
                let tgt = target(
                    &mut locals,
                    &mut globals,
                    m,
                    obj.relocation_symbol(rel).index(),
                )?;
                eh_relocs.push((
                    Relocation {
                        offset: rel.offset - start + starts[k] as u64,
                        ..*rel
                    },
                    tgt,
                ));
            }
        }
        sections[eh].data = Data::Bytes(Cow::Owned(eh_bytes));
    }
    // The DWARF's relocations.
    if let Some(b) = &built {
        let symbols0 = parsed[m0].symbols();
        for (j, s) in b.sections.iter().enumerate() {
            let Some(rela) = debug_rela[j] else {
                continue;
            };
            let mut out = Vec::with_capacity(s.rels.len());
            for r in &s.rels {
                let t = match &r.target {
                    dwarf::Target::Section(sec) => {
                        let at = *placed
                            .get(&(m0, *sec))
                            .ok_or("debug information naming a section not copied")?;
                        (true, section_sym(&mut locals, at))
                    }
                    dwarf::Target::Debug(k) => {
                        let at = debug_index[*k];
                        if at == usize::MAX {
                            return Err("debug information naming an empty section".into());
                        }
                        (true, section_sym(&mut locals, at))
                    }
                    dwarf::Target::Global(si) => {
                        let sym = symbols0
                            .get(*si as usize)
                            .ok_or("debug information naming no symbol")?;
                        match global_of.get(&*sym.name) {
                            Some(&g) => (false, g),
                            None => {
                                // A weak reference: it loads nothing.
                                let mut u = sym.clone();
                                u.value = 0;
                                u.size = 0;
                                u.info = symbol_info(SymbolBinding::WEAK, sym.kind());
                                u.set_special(section_index::UNDEF);
                                global_of.insert(sym.name.to_vec(), globals.len());
                                globals.push(u);
                                (false, globals.len() - 1)
                            }
                        }
                    }
                };
                out.push((
                    Relocation {
                        offset: r.offset,
                        info: u64::from(r.rtype),
                        addend: r.addend,
                    },
                    m0,
                    t,
                ));
            }
            fix_ups.push((rela, m0, out));
        }
    }
    // The anchor.
    globals.push(Symbol {
        name: Cow::Owned(anchor.clone()),
        name_offset: 0,
        value: 0,
        size: 0,
        info: symbol_info(SymbolBinding::WEAK, SymbolType::NOTYPE),
        other: SymbolVisibility::HIDDEN.0,
        shndx: section_index::ABS,
        xindex: false,
    });
    // The anchors of the synthesized members this one's units refer into,
    // first among the globals (as givers have theirs).
    let refs: Vec<Symbol<'a>> = deps
        .iter()
        .map(|&k| Symbol {
            name: Cow::Owned(anchors[k].clone()),
            name_offset: 0,
            value: 0,
            size: 0,
            info: symbol_info(SymbolBinding::GLOBAL, SymbolType::NOTYPE),
            other: SymbolVisibility::HIDDEN.0,
            shndx: section_index::UNDEF,
            xindex: false,
        })
        .collect();
    let nrefs = refs.len();
    let nlocal = locals.len();
    let index = |(local, i): (bool, usize)| -> u32 {
        if local {
            i as u32
        } else {
            (nlocal + nrefs + i) as u32
        }
    };
    let globals: Vec<Symbol<'a>> = refs.into_iter().chain(globals).collect();
    // The OS ABI: GNU with STB_GNU_UNIQUE or STT_GNU_IFUNC symbols (as GNU
    // as sets it), else what the first member had without them.
    let mut header = header;
    let gnu = locals
        .iter()
        .chain(&globals)
        .any(|s| s.bind() == SymbolBinding::GNU_UNIQUE || s.kind() == SymbolType::GNU_IFUNC);
    let os_abi = &mut header.ident[identification::EI_OSABI];
    if gnu {
        *os_abi = OsAbi::GNU.0;
    } else if *os_abi == OsAbi::GNU.0 {
        *os_abi = OsAbi::NONE.0;
    }
    let mut obj = Object::new(header, sections);
    obj.shstrndx = shstrndx as u32;
    // Relocations and signatures with the final indexes.
    for (sec, _m, rels) in fix_ups {
        let is_group = matches!(obj.sections[sec].data, Data::Group(_));
        if is_group {
            let sig = rels.first().map_or(0, |&(_, _, t)| index(t));
            obj.sections[sec].info = sig;
            obj.sections[sec].link = symtab as u32;
            if let Data::Group(Group { members, .. }) = &mut obj.sections[sec].data {
                // Members renumbered (each copied right after its group).
                let base = sec as u32;
                let n = members.len() as u32;
                *members = (1..=n).map(|k| SectionId(base + k)).collect();
            }
            continue;
        }
        let mut out = Vec::with_capacity(rels.len());
        for (r, _, t) in rels {
            let mut r = r;
            obj.set_relocation_symbol(&mut r, SymbolId(index(t)));
            out.push(r);
        }
        obj.sections[sec].data = Data::Relocations(out.into());
        obj.sections[sec].link = symtab as u32;
    }
    // Relocation sections' targets.
    for &(m, u) in units {
        let parsed_obj = parsed[m].obj.as_ref().ok_or("unread")?;
        for &s in &parsed[m].units[u].sections {
            if parsed_obj.sections[s].is_relocations() {
                let t = parsed_obj.sections[s].info as usize;
                let new = *placed
                    .get(&(m, t))
                    .ok_or("a relocation section for a section not copied")?;
                obj.sections[placed[&(m, s)]].info = new as u32;
            }
        }
    }
    if let Some(r) = rela_eh {
        let mut out = Vec::with_capacity(eh_relocs.len());
        for (rel, t) in eh_relocs {
            let mut rel = rel;
            obj.set_relocation_symbol(&mut rel, SymbolId(index(t)));
            out.push(rel);
        }
        obj.sections[r].data = Data::Relocations(out.into());
        obj.sections[r].link = symtab as u32;
    }
    let mut all = locals;
    all.extend(globals);
    obj.sections[symtab].info = nlocal as u32;
    obj.sections[symtab].data = Data::Symbols(all);
    obj.write()
        .map(|b| (b, debugged))
        .map_err(|e| e.to_string())
}
