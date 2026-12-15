//! Writing a synthesized member ([`build_synth`]): the surviving atoms,
//! their symbols, relocations, and unwind information, and their DWARF.

use super::*;

/// An unwind entry of a synthesized member: its function's place (an atom
/// placed, and the offset in it), the entry's bytes, its personality's
/// name, and its LSDA's place.
pub(super) struct UnwindOut {
    pub(super) func: (usize, u64),
    pub(super) entry: Vec<u8>,
    pub(super) personality: Option<Vec<u8>>,
    pub(super) lsda: Option<(usize, u64)>,
}

/// A CIE of a synthesized member: its bytes and relocations (each its
/// offset in the record, the relocation, and its symbol's name).
pub(super) type CieOut = (Vec<u8>, Vec<(u64, Relocation, Vec<u8>)>);

/// An FDE of a synthesized member: its bytes, its CIE (an index into the
/// CIEs), the offset of its CIE pointer, and its pointers (each to an atom
/// placed).
pub(super) struct FdeOut {
    pub(super) bytes: Vec<u8>,
    pub(super) cie: usize,
    pub(super) id_at: u64,
    pub(super) pointers: Vec<EhPointer>,
}

pub(super) fn put_u64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// Pads `b` to `len` bytes: with NOPs in code (as LLVM pads it: x86-64's
/// one-byte `nop`, arm64's `nop`), with zeros elsewhere.
/// x86's one-byte `nop`.
pub(super) const X86_NOP: u8 = 0x90;

/// AArch64's `nop`.
pub(super) const ARM64_NOP: u32 = 0xD503_201F;

pub(super) fn pad_to(b: &mut Vec<u8>, len: usize, flags: u32, cputype: CpuType) {
    use turbonop_macho::{CpuType, section_flags};
    let code = flags
        & (section_flags::S_ATTR_PURE_INSTRUCTIONS | section_flags::S_ATTR_SOME_INSTRUCTIONS)
        != 0;
    while b.len() < len {
        match cputype {
            CpuType::X86_64 if code => b.push(X86_NOP),
            CpuType::ARM64 if code && b.len().is_multiple_of(4) && len - b.len() >= 4 => {
                b.extend_from_slice(&ARM64_NOP.to_le_bytes());
            }
            _ => b.push(0),
        }
    }
}

/// An atom placed in a synthesized member: whose, where.
pub(super) struct Placed {
    pub(super) member: usize,
    pub(super) unit: usize,
    pub(super) atom: usize,
    pub(super) section: usize,
    pub(super) offset: u64,
}

/// What a synthesized member's DWARF describes: how many of its units with
/// debug information, unless it was dropped (why); its root DIEs, its
/// addresses written as tombstones, and its bytes.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SynthDebug {
    pub(super) described: usize,
    pub(super) dropped: Option<&'static str>,
    pub(super) roots: usize,
    pub(super) tombstoned: usize,
    pub(super) bytes: u64,
}

/// The bytes of synthesized member `i`.
pub(super) fn build_synth(
    parsed: &[Parsed<'_>],
    synth: &[Synth],
    i: usize,
    name_to: &BTreeMap<Vec<u8>, usize>,
    debug: Option<&Result<debug::MemberDwarf<'_>, &'static str>>,
    supplied: Option<&Supplies>,
) -> Result<(Vec<u8>, SynthDebug), String> {
    let s = &synth[i];
    let (m0, _) = s.units[0];
    let base = parsed[m0].obj.as_ref().ok_or("no object")?;
    let (_, env_commands) = environment(base);
    let header = Header {
        reserved: 0,
        ..base.header
    };
    // Sections, in the order units first need them.
    let mut sections: Vec<Section<'static>> = Vec::new();
    let mut key_of: Vec<([u8; 16], [u8; 16], u32)> = Vec::new();
    let mut symbols: Vec<Symbol<'static>> = Vec::new();
    let mut by_name: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
    let mut anchors_needed: BTreeSet<usize> = BTreeSet::new();
    let undefined = |symbols: &mut Vec<Symbol<'static>>,
                     by_name: &mut BTreeMap<Vec<u8>, u32>,
                     n: &[u8],
                     weak: bool|
     -> u32 {
        // (A weak reference only if every reference is: as the link of
        // the givers would have it.)
        if let Some(&i) = by_name.get(n) {
            let y = &mut symbols[i as usize];
            if !weak && y.is_undefined() {
                y.n_desc &= !N_WEAK_REF;
            }
            return i;
        }
        symbols.push(Symbol {
            name: Cow::Owned(n.to_vec()),
            name_offset: 0,
            n_type: SymbolType::UNDF.0 | nlist::N_EXT,
            n_sect: 0,
            n_desc: if weak { N_WEAK_REF } else { 0 },
            n_value: 0,
            indirect: None,
        });
        let k = (symbols.len() - 1) as u32;
        by_name.insert(n.to_vec(), k);
        k
    };
    // Every unit's atoms placed (each unit's own, then its LSDAs).
    let mut placed: Vec<Placed> = Vec::new();
    let mut unit_placed: Vec<Vec<usize>> = Vec::with_capacity(s.units.len());
    let mut pads: Vec<(usize, u64)> = Vec::new();
    for &(m, k) in &s.units {
        let o = parsed[m].obj.as_ref().ok_or("no object")?;
        let u = &parsed[m].units[k];
        let mut here = Vec::with_capacity(u.atoms.len());
        for (ai, atom) in u.atoms.iter().enumerate() {
            let src = o
                .section(SectionId(atom.section as u32))
                .ok_or("no section")?;
            let key = (src.segname, src.sectname, src.flags);
            let si = match key_of.iter().position(|k| *k == key) {
                Some(i) => i,
                None => {
                    key_of.push(key);
                    sections.push(Section {
                        sectname: src.sectname,
                        segname: src.segname,
                        addr: 0,
                        align: src.align,
                        flags: src.flags,
                        reserved1: 0,
                        reserved2: 0,
                        reserved3: 0,
                        contents: if src.bytes().is_some() {
                            Contents::Bytes(Cow::Owned(Vec::new()))
                        } else {
                            Contents::Zerofill(0)
                        },
                        relocations: Vec::new(),
                    });
                    sections.len() - 1
                }
            };
            let sec = &mut sections[si];
            sec.align = sec.align.max(src.align);
            let a = 1u64 << src.align.min(15);
            let end = sec.size();
            let at = end.div_ceil(a) * a;
            let len = atom.range.end - atom.range.start;
            if at > end && end > 0 {
                // The alignment gap is an atom of its own (a local label), so
                // that the unit before it keeps its size.
                pads.push((si, end));
            }
            match (&mut sec.contents, src.bytes()) {
                (Contents::Bytes(b), Some(sb)) => {
                    let b = b.to_mut();
                    pad_to(b, at as usize, src.flags, base.header.cputype);
                    b.extend_from_slice(&sb[atom.range.start as usize..atom.range.end as usize]);
                }
                (Contents::Zerofill(n), None) => *n = at + len,
                _ => return Err("a unit's section kind differs".into()),
            }
            here.push(placed.len());
            placed.push(Placed {
                member: m,
                unit: k,
                atom: ai,
                section: si,
                offset: at,
            });
        }
        unit_placed.push(here);
    }
    // Symbols take offsets now and addresses once the sections are placed.
    let mut unit_syms: Vec<BTreeMap<u32, u32>> = vec![BTreeMap::new(); s.units.len()];
    for (ui, here) in unit_placed.iter().enumerate() {
        for &pi in here {
            let p = &placed[pi];
            let o = parsed[p.member].obj.as_ref().ok_or("no object")?;
            let atom = &parsed[p.member].units[p.unit].atoms[p.atom];
            let src = o
                .section(SectionId(atom.section as u32))
                .ok_or("no section")?;
            for &yi in &atom.symbols {
                let y = &o.symbols[yi as usize];
                let off = y.n_value.wrapping_sub(src.addr) - atom.range.start + p.offset;
                symbols.push(Symbol {
                    name: Cow::Owned(y.name.to_vec()),
                    name_offset: 0,
                    n_type: y.n_type,
                    n_sect: (p.section + 1) as u8,
                    n_desc: y.n_desc,
                    // (An offset until the section's address is known.)
                    n_value: off,
                    indirect: None,
                });
                let ni = (symbols.len() - 1) as u32;
                unit_syms[ui].insert(yi, ni);
                if y.is_external() {
                    by_name.insert(y.name.to_vec(), ni);
                }
            }
        }
    }
    for &(si, off) in &pads {
        symbols.push(Symbol {
            name: Cow::Borrowed(PAD),
            name_offset: 0,
            n_type: SymbolType::SECT.0,
            n_sect: (si + 1) as u8,
            n_desc: 0,
            n_value: off,
            indirect: None,
        });
    }
    // Relocations, unwind entries, and FDEs.
    let mut relocs: Vec<Vec<Relocation>> = vec![Vec::new(); sections.len()];
    let mut unwind: Vec<UnwindOut> = Vec::new();
    let mut cies: Vec<CieOut> = Vec::new();
    let mut fdes: Vec<FdeOut> = Vec::new();
    let mut eh_template: Option<(u32, u32)> = None;
    for (ui, &(m, k)) in s.units.iter().enumerate() {
        let o = parsed[m].obj.as_ref().ok_or("no object")?;
        let u = &parsed[m].units[k];
        for &pi in &unit_placed[ui] {
            let p = &placed[pi];
            let atom = &u.atoms[p.atom];
            let src = o
                .section(SectionId(atom.section as u32))
                .ok_or("no section")?;
            for &ri in &atom.relocations {
                let mut r = src.relocations[ri];
                r.address = u32::try_from(u64::from(r.address) - atom.range.start + p.offset)
                    .map_err(|_| "a section too large")?;
                if r.external {
                    let y = &o.symbols[r.symbolnum as usize];
                    r.symbolnum = if y.is_external() {
                        if let Some(&t) = name_to.get(y.name.as_ref())
                            && t != i
                        {
                            anchors_needed.insert(t);
                        }
                        undefined(
                            &mut symbols,
                            &mut by_name,
                            &y.name,
                            y.is_undefined() && y.n_desc & N_WEAK_REF != 0,
                        )
                    } else {
                        *unit_syms[ui]
                            .get(&r.symbolnum)
                            .ok_or("a local symbol outside the unit")?
                    };
                }
                relocs[p.section].push(r);
            }
        }
        let main = u.main();
        let src = o
            .section(SectionId(main.section as u32))
            .ok_or("no section")?;
        if let Some(ui_sec) = parsed[m].unwind_section {
            let us = o
                .section(SectionId(ui_sec as u32))
                .ok_or("no unwind section")?;
            let b = us.bytes().unwrap_or(&[]);
            for &(e, lsda) in &u.unwind {
                let e = e as usize;
                let entry = b
                    .get(e..e + 32)
                    .ok_or("an unwind entry past its section")?
                    .to_vec();
                let start = u64::from_le_bytes(entry[..8].try_into().unwrap_or([0; 8]));
                let off = start.wrapping_sub(src.addr) - main.range.start;
                let personality = us
                    .relocations
                    .iter()
                    .find(|r| u64::from(r.address) == e as u64 + 16)
                    .map(|r| o.symbols[r.symbolnum as usize].name.to_vec());
                unwind.push(UnwindOut {
                    func: (unit_placed[ui][0], off),
                    entry,
                    personality,
                    lsda: lsda.map(|(a, off)| (unit_placed[ui][a], off)),
                });
            }
        }
        if let Some(ei) = parsed[m].eh_section
            && !u.fdes.is_empty()
        {
            let es = o.section(SectionId(ei as u32)).ok_or("no __eh_frame")?;
            eh_template.get_or_insert((es.align, es.flags));
            let b = es.bytes().unwrap_or(&[]);
            for f in &u.fdes {
                let cie_bytes = b[f.cie.start as usize..f.cie.end as usize].to_vec();
                let cie_rels: Vec<(u64, Relocation, Vec<u8>)> = es
                    .relocations
                    .iter()
                    .filter(|r| f.cie.contains(&u64::from(r.address)))
                    .map(|r| {
                        (
                            u64::from(r.address) - f.cie.start,
                            *r,
                            o.symbols[r.symbolnum as usize].name.to_vec(),
                        )
                    })
                    .collect();
                let key = (cie_bytes, cie_rels);
                let cie = match cies.iter().position(|c| *c == key) {
                    Some(c) => c,
                    None => {
                        cies.push(key);
                        cies.len() - 1
                    }
                };
                let mut pointers = vec![EhPointer {
                    atom: unit_placed[ui][f.pc.atom],
                    ..f.pc
                }];
                if let Some(l) = f.lsda {
                    pointers.push(EhPointer {
                        atom: unit_placed[ui][l.atom],
                        ..l
                    });
                }
                fdes.push(FdeOut {
                    bytes: b[f.record.start as usize..f.record.end as usize].to_vec(),
                    cie,
                    id_at: f.id_at,
                    pointers,
                });
            }
        }
    }
    let anchor_names: Vec<Vec<u8>> = anchors_needed
        .iter()
        .map(|&t| synth[t].anchor.clone())
        .collect();
    for a in &anchor_names {
        undefined(&mut symbols, &mut by_name, a, false);
    }
    // The anchor.
    symbols.push(Symbol {
        name: Cow::Owned(s.anchor.clone()),
        name_offset: 0,
        n_type: SymbolType::ABS.0 | nlist::N_EXT | nlist::N_PEXT,
        n_sect: 0,
        n_desc: 0,
        n_value: 0,
        indirect: None,
    });
    // The unwind section.
    let unwind_si = if unwind.is_empty() {
        None
    } else {
        let us = parsed[m0]
            .unwind_section
            .and_then(|ui| base.section(SectionId(ui as u32)))
            .or_else(|| {
                s.units.iter().find_map(|&(m, _)| {
                    parsed[m]
                        .unwind_section
                        .and_then(|ui| parsed[m].obj.as_ref()?.section(SectionId(ui as u32)))
                })
            })
            .ok_or("no unwind section to copy")?;
        sections.push(Section {
            sectname: us.sectname,
            segname: us.segname,
            addr: 0,
            align: us.align,
            flags: us.flags,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            contents: Contents::Bytes(Cow::Owned(Vec::new())),
            relocations: Vec::new(),
        });
        relocs.push(Vec::new());
        Some(sections.len() - 1)
    };
    // `__eh_frame`: the CIEs, then the FDEs (their pointers set once the
    // sections are placed); the CIEs' relocations (personalities) by name.
    let mut eh_patches: Vec<(u64, EhPointer)> = Vec::new();
    let eh_si = match eh_template {
        Some((align, flags)) if !fdes.is_empty() => {
            let mut pieces: Vec<(&[u8], Option<usize>, usize)> = Vec::new();
            for (b, _) in &cies {
                pieces.push((b, None, 4));
            }
            for f in &fdes {
                pieces.push((&f.bytes, Some(f.cie), f.id_at as usize));
            }
            let (bytes, starts) = crate::elf::eh_frame::build(&pieces, false);
            let mut rs = Vec::new();
            for (c, (_, rels)) in cies.iter().enumerate() {
                for (off, r, name) in rels {
                    let mut r = *r;
                    r.address = u32::try_from(starts[c] as u64 + off)
                        .map_err(|_| "an __eh_frame too large")?;
                    r.symbolnum = undefined(&mut symbols, &mut by_name, name, false);
                    rs.push(r);
                }
            }
            for (j, f) in fdes.iter().enumerate() {
                let start = starts[cies.len() + j] as u64;
                for q in &f.pointers {
                    eh_patches.push((start, *q));
                }
            }
            sections.push(Section {
                sectname: name_field(b"__eh_frame"),
                segname: name_field(b"__TEXT"),
                addr: 0,
                align,
                flags,
                reserved1: 0,
                reserved2: 0,
                reserved3: 0,
                contents: Contents::Bytes(Cow::Owned(bytes)),
                relocations: Vec::new(),
            });
            relocs.push(rs);
            Some(sections.len() - 1)
        }
        _ => None,
    };
    // The units' DWARF (see the `debug` module).
    let mut stats = SynthDebug {
        described: s
            .units
            .iter()
            .filter(|&&(m, k)| parsed[m].units[k].debug)
            .count(),
        ..SynthDebug::default()
    };
    let mut debug_secs: Vec<(usize, debug::Refs)> = Vec::new();
    if stats.described > 0 {
        let built = match debug {
            _ if s.units.iter().any(|&(m, _)| m != m0) => Err("units of more than one member"),
            Some(Ok(d)) => {
                let ks: Vec<usize> = s.units.iter().map(|&(_, k)| k).collect();
                debug::build(d, &ks, supplied)
            }
            Some(Err(e)) => Err(*e),
            None => Err("no DWARF read"),
        };
        match built {
            Ok(Some(out)) => {
                stats.roots = out.roots;
                stats.tombstoned = out.tombstoned;
                let like = |name: &[u8]| {
                    base.sections()
                        .find(|x| x.segment_name() == b"__DWARF" && x.name() == name)
                        .map(|x| (x.align, x.flags))
                };
                for (sec, refs) in debug::sections(&out, &like) {
                    stats.bytes += sec.size();
                    sections.push(sec);
                    relocs.push(Vec::new());
                    debug_secs.push((sections.len() - 1, refs));
                }
            }
            Ok(None) => stats.dropped = Some("no DWARF describes them"),
            Err(e) => stats.dropped = Some(e),
        }
    }
    // Zero-fill sections last, as LLVM orders them (renumbering symbols).
    let mut order: Vec<usize> = (0..sections.len()).collect();
    order.sort_by_key(|&k| (sections[k].bytes().is_none(), k));
    let mut new_of = vec![0usize; sections.len()];
    for (n, &k) in order.iter().enumerate() {
        new_of[k] = n;
    }
    for y in &mut symbols {
        if SymbolType::from_n_type(y.n_type) == SymbolType::SECT {
            y.n_sect = (new_of[usize::from(y.n_sect) - 1] + 1) as u8;
        }
    }
    for p in &mut placed {
        p.section = new_of[p.section];
    }
    let mut slots: Vec<Option<(Section<'static>, Vec<Relocation>)>> =
        sections.into_iter().zip(relocs).map(Some).collect();
    let mut sections: Vec<Section<'static>> = Vec::with_capacity(slots.len());
    let mut relocs: Vec<Vec<Relocation>> = Vec::with_capacity(slots.len());
    for &k in &order {
        let (s, r) = slots[k].take().expect("each once");
        sections.push(s);
        relocs.push(r);
    }
    let unwind_si = unwind_si.map(|k| new_of[k]);
    let eh_si = eh_si.map(|k| new_of[k]);
    for d in &mut debug_secs {
        d.0 = new_of[d.0];
    }
    // Addresses, as LLVM lays them out.
    let mut addr = 0u64;
    for s in sections.iter_mut().filter(|s| s.bytes().is_some()) {
        let a = 1u64 << s.align.min(15);
        addr = addr.div_ceil(a) * a;
        s.addr = addr;
        addr += s.size();
    }
    for s in sections.iter_mut().filter(|s| s.bytes().is_none()) {
        let a = 1u64 << s.align.min(15);
        addr = addr.div_ceil(a) * a;
        s.addr = addr;
        addr += s.size();
    }
    for y in &mut symbols {
        if SymbolType::from_n_type(y.n_type) == SymbolType::SECT {
            y.n_value += sections[usize::from(y.n_sect) - 1].addr;
        }
    }
    let address_of = |sections: &[Section<'_>], (pi, off): (usize, u64)| -> (usize, u64) {
        let p = &placed[pi];
        (p.section, sections[p.section].addr + p.offset + off)
    };
    // Unwind entries: the function's address, a local relocation to its
    // section; the personality by name; the LSDA's address, a local
    // relocation to its section.
    if let Some(ui) = unwind_si {
        let mut entries: Vec<(usize, u64, UnwindOut)> = unwind
            .into_iter()
            .map(|e| {
                let (sec, a) = address_of(&sections, e.func);
                (sec, a, e)
            })
            .collect();
        entries.sort_by_key(|e| (e.0, e.1));
        let mut bytes = Vec::with_capacity(entries.len() * 32);
        let mut rs = Vec::new();
        for (sec, a, e) in entries {
            let at = bytes.len() as u32;
            let mut entry = e.entry;
            put_u64(&mut entry, 0, a);
            if e.personality.is_some() {
                put_u64(&mut entry, 16, 0);
            }
            rs.push(Relocation::plain(at, (sec + 1) as u32, false, 0, 3));
            if let Some(p) = e.personality {
                let k = undefined(&mut symbols, &mut by_name, &p, false);
                rs.push(Relocation::plain(at + 16, k, true, 0, 3));
            }
            if let Some(l) = e.lsda {
                let (lsec, la) = address_of(&sections, l);
                put_u64(&mut entry, 24, la);
                rs.push(Relocation::plain(at + 24, (lsec + 1) as u32, false, 0, 3));
            }
            bytes.extend_from_slice(&entry);
        }
        // (LLVM writes a section's relocations last to first.)
        rs.reverse();
        relocs[ui] = rs;
        sections[ui].contents = Contents::Bytes(Cow::Owned(bytes));
    }
    // FDEs' pointers: PC-relative, to the atoms placed.
    if let Some(ei) = eh_si {
        let eh_addr = sections[ei].addr;
        let mut writes = Vec::with_capacity(eh_patches.len());
        for (start, q) in eh_patches {
            let field = start + q.at;
            let (_, target) = address_of(&sections, (q.atom, q.offset));
            let v = target.wrapping_sub(eh_addr + field);
            writes.push((field as usize, usize::from(q.size), v));
        }
        if let Contents::Bytes(b) = &mut sections[ei].contents {
            let b = b.to_mut();
            for (at, n, v) in writes {
                b[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
            }
        }
    }
    // The DWARF's addresses: each moved unit's atom.
    if !debug_secs.is_empty() {
        let mut atom_at: BTreeMap<usize, (usize, u64)> = BTreeMap::new();
        if let Some(Ok(d)) = debug {
            for (ui, &(_, k)) in s.units.iter().enumerate() {
                atom_at.insert(
                    d.unit_atom[k],
                    address_of(&sections, (unit_placed[ui][0], 0)),
                );
            }
        }
        for (si, refs) in std::mem::take(&mut debug_secs) {
            if let Contents::Bytes(b) = &mut sections[si].contents {
                let (rs, t) = debug::fill(b.to_mut(), &refs, &|id| atom_at.get(&id).copied())?;
                stats.tombstoned += t;
                relocs[si] = rs;
            }
        }
    }
    // Local relocations inside the units' bytes encode addresses: none here
    // (a unit with one doesn't fold).
    for (s, r) in sections.iter_mut().zip(relocs) {
        let mut r = r;
        r.sort_by_key(|r| core::cmp::Reverse(r.address));
        s.relocations = r;
    }
    let segment = Segment {
        segname: name_field(b""),
        vmaddr: 0,
        maxprot: 7,
        initprot: 7,
        flags: 0,
        sections,
    };
    let mut commands = vec![Command::Segment(segment)];
    commands.extend(env_commands);
    commands.push(Command::Symtab);
    commands.push(Command::Dysymtab(Default::default()));
    let mut obj = Object::new(header, commands);
    obj.symbols = symbols;
    obj.sort_symbols();
    // Names moved into other synthesized members after the anchors that
    // load those, as for givers.
    move_last(&mut obj, |y| {
        name_to.get(y.name.as_ref()).is_some_and(|&t| t != i)
    });
    obj.update_dysymtab();
    obj.forget_layout();
    obj.write().map(|b| (b, stats)).map_err(|e| e.to_string())
}
