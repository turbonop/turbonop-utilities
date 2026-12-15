//! Rewriting a member that gives up copies ([`rewrite_giver`]).

use super::*;

/// Moves the undefined names `late` says to the end of the symbol table
/// (after the anchors, which LLVM's order puts last among the rest),
/// renumbering every reference.
pub(super) fn move_last(o: &mut Object<'_>, late: impl Fn(&Symbol<'_>) -> bool) {
    let mut order: Vec<usize> = (0..o.symbols.len()).collect();
    order.sort_by_key(|&i| (o.symbols[i].is_undefined() && late(&o.symbols[i]), i));
    if order.iter().enumerate().all(|(n, &i)| n == i) {
        return;
    }
    let order: Vec<SymbolId> = order.into_iter().map(|i| SymbolId(i as u32)).collect();
    o.reorder_symbols(&order)
        .expect("a sort is an order of the symbols");
}

/// Member `p` without its units `gone`, referring to the synthesized
/// members `anchors`: its bytes, the debug relocations removed, and the
/// bytes of units removed.
pub(super) fn rewrite_giver(
    p: &Parsed<'_>,
    gone: &[usize],
    anchors: &BTreeSet<usize>,
    synth: &[Synth],
    shared: bool,
) -> Rewritten {
    let mut o = p.obj.clone().ok_or("no object")?;
    // What of its DWARF the cut can't move (see `adjust`), read first.
    let plan = adjust::Plan::read(&o).map_err(|e| format!("its DWARF: {e}"))?;
    if let Some(p) = &plan {
        p.strip(&mut o);
    }
    let cputype = o.header.cputype;
    let endian = o.endian();
    let mut removed = 0u64;
    // The address ranges going.
    let ranges: Vec<(usize, Range<u64>, Range<u64>)> = gone
        .iter()
        .flat_map(|&k| p.units[k].atoms.iter())
        .map(|u| {
            let a = o.section(SectionId(u.section as u32)).map_or(0, |s| s.addr);
            (
                u.section,
                u.range.clone(),
                a + u.range.start..a + u.range.end,
            )
        })
        .collect();
    // (In the section the relocation names: an address at a section's end,
    // as a range list's end has, isn't the next section's first atom.)
    let mut by_section: BTreeMap<usize, Vec<Range<u64>>> = BTreeMap::new();
    for (si, _, r) in &ranges {
        by_section.entry(*si).or_default().push(r.clone());
    }
    for v in by_section.values_mut() {
        v.sort_by_key(|r| r.start);
    }
    let in_gone = |section: usize, a: u64| {
        by_section.get(&section).is_some_and(|v| {
            let k = v.partition_point(|r| r.start <= a);
            k.checked_sub(1).is_some_and(|k| v[k].contains(&a))
        })
    };
    let gone_syms: BTreeSet<u32> = gone
        .iter()
        .flat_map(|&k| {
            p.units[k]
                .atoms
                .iter()
                .flat_map(|a| a.symbols.iter().copied())
        })
        .collect();
    // 1. Debug sections' relocations to what goes: removed, their places
    // all ones (the tombstone address: 0 is an address of the object).
    let mut tomb = 0;
    let mut gone_info: BTreeSet<u32> = BTreeSet::new();
    let nsec = o.section_count();
    for si in 0..nsec {
        let Some(s) = o.section(SectionId(si as u32)) else {
            continue;
        };
        if s.segment_name() != b"__DWARF" || s.name() == b"__debug_line" {
            // (The line program is encoded again below, without the rows
            // of what goes.)
            continue;
        }
        let mut drop = BTreeSet::new();
        for (ri, r) in s.relocations.iter().enumerate() {
            let hit = if r.external {
                gone_syms.contains(&r.symbolnum) && !o.symbols[r.symbolnum as usize].is_external()
            } else if relocation::names_section(cputype, r) {
                relocation::local_address(cputype, endian, s, ri)
                    .is_some_and(|a| in_gone(r.symbolnum as usize - 1, a))
            } else {
                false
            };
            if hit {
                drop.insert(ri);
            }
        }
        if drop.is_empty() {
            continue;
        }
        // (Whole fixups.)
        let fx = relocation::fixups(cputype, &s.relocations);
        let mut all = BTreeSet::new();
        for f in fx {
            if f.clone().any(|i| drop.contains(&i)) {
                all.extend(f);
            }
        }
        let s = o.sections_mut().nth(si).ok_or("no section")?;
        let places: Vec<(u32, u8)> = all
            .iter()
            .map(|&i| (s.relocations[i].address, s.relocations[i].length))
            .collect();
        if s.name() == b"__debug_info" {
            gone_info.extend(places.iter().map(|p| p.0));
        }
        if let Contents::Bytes(b) = &mut s.contents {
            let b = b.to_mut();
            for (at, len) in places {
                let n = 1usize << len.min(3);
                if let Some(x) = b.get_mut(at as usize..at as usize + n) {
                    x.fill(0xFF);
                }
            }
        }
        let mut i = 0;
        s.relocations.retain(|_| {
            let keep = !all.contains(&i);
            i += 1;
            keep
        });
        tomb += all.len();
    }
    // 2. Cut the units and their unwind entries.
    let mut cuts: BTreeMap<usize, Vec<Range<u64>>> = BTreeMap::new();
    for (si, r, _) in &ranges {
        removed += r.end - r.start;
        cuts.entry(*si).or_default().push(r.clone());
    }
    if let Some(ui) = p.unwind_section {
        for &k in gone {
            for &(e, _) in &p.units[k].unwind {
                cuts.entry(ui).or_default().push(e..e + UNWIND_ENTRY);
            }
        }
    }
    if let Some(ei) = p.eh_section {
        for &k in gone {
            for f in &p.units[k].fdes {
                cuts.entry(ei).or_default().push(f.record.clone());
            }
        }
    }
    let cuts: Vec<(usize, Vec<Range<u64>>)> = cuts
        .into_iter()
        .map(|(s, mut v)| {
            v.sort_by_key(|r| r.start);
            (s, v)
        })
        .collect();
    let mut pruned = None;
    let mut supplies = None;
    let old: Vec<(u64, u64)> = o.sections().map(|s| (s.addr, s.size())).collect();
    let cuts: Vec<(SectionId, Vec<Range<u64>>)> = cuts
        .into_iter()
        .map(|(s, v)| (SectionId(s as u32), v))
        .collect();
    let cut = o.cut(&cuts).map_err(|e| e.to_string())?;
    if !cut.dangling.is_empty() {
        return Err("a relocation still reaches what was cut".into());
    }
    if !cut.unadjusted.is_empty() {
        return Err("an address the cut couldn't move".into());
    }
    if let Some(plan) = plan {
        let mut per = vec![Vec::new(); old.len()];
        for (s, v) in &cuts {
            per[s.index()].clone_from(v);
        }
        let map = adjust::AddressMap {
            old,
            new: o.sections().map(|s| s.addr).collect(),
            cuts: per,
        };
        plan.apply(&mut o, &map)
            .map_err(|e| format!("its DWARF: {e}"))?;
        // The classes it still defines in every link that loads it (none,
        // where that isn't known).
        if shared {
            supplies = reach::reach(&o, &gone_syms).ok().flatten();
        }
        // Its DWARF without what described the lost code (see `prune`),
        // or as it is.
        let mut t = o.clone();
        match prune::prune(&mut t, &gone_info, &gone_syms) {
            Ok(Some(st)) => {
                o = t;
                pruned = Some(Ok(st));
            }
            Ok(None) => {}
            Err(e) => pruned = Some(Err(e)),
        }
    }
    // 3. Symbols: moved names become weak references, locals of the units
    // go; the anchors are added.
    let mut keep = vec![true; o.symbols.len()];
    for &(i, now) in &cut.orphaned_symbols {
        let y = &mut o.symbols[i.index()];
        if section_label(y) {
            y.n_value = now;
            continue;
        }
        if !gone_syms.contains(&i.0) {
            return Err("a symbol in a cut range outside the units".into());
        }
        if y.is_external() {
            y.n_type = SymbolType::UNDF.0 | nlist::N_EXT;
            y.n_sect = 0;
            y.n_value = 0;
            y.n_desc = N_WEAK_REF;
        } else {
            keep[i.index()] = false;
        }
    }
    o.remove_symbols(|id, _| !keep[id.index()])
        .map_err(|e| e.to_string())?;
    for &a in anchors {
        o.symbols.push(Symbol {
            name: Cow::Owned(synth[a].anchor.clone()),
            name_offset: 0,
            n_type: SymbolType::UNDF.0 | nlist::N_EXT,
            n_sect: 0,
            n_desc: 0,
            n_value: 0,
            indirect: None,
        });
    }
    o.sort_symbols();
    // The moved names last, after the anchors (the undefined names are
    // otherwise in LLVM's order): see the module's documentation.
    let moved: BTreeSet<Vec<u8>> = gone
        .iter()
        .flat_map(|&k| p.units[k].names.iter().cloned())
        .collect();
    move_last(&mut o, |y| moved.contains(y.name.as_ref()));
    o.update_dysymtab();
    o.forget_layout();
    let data = o.write().map_err(|e| e.to_string())?;
    Ok((data, tomb, removed, pruned, supplies))
}
