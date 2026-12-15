//! Rewriting a member that gives up copies ([`rewrite`]): its units'
//! sections removed or tombstoned, and its symbols and relocations
//! renumbered ([`patched`]).

use super::*;

/// The member `parsed` with the units `moved` (its indexes) taken out.
pub(super) fn rewrite(
    parsed: &Parsed<'_>,
    moved: &[usize],
    anchors: &[Vec<u8>],
    input: &[u8],
    report: &mut Report,
) -> Result<Written, String> {
    let obj0 = parsed.obj.as_ref().ok_or("unread")?;
    let mut obj = obj0.clone();
    let n = obj.sections.len();
    let endian = obj.endian();
    let machine = obj.header.machine;
    let mut removed = vec![false; n];
    let mut moved_unit = vec![false; parsed.units.len()];
    for &u in moved {
        moved_unit[u] = true;
        let unit = &parsed.units[u];
        removed[unit.group] = true;
        for &s in &unit.sections {
            removed[s] = true;
        }
    }
    // (The member's symbols as read: `obj`'s are changed below.)
    let symbols: &[Symbol<'_>] = parsed.symbols();
    let in_removed =
        |s: &Symbol<'_>| s.in_section() && removed.get(s.shndx as usize).copied().unwrap_or(false);

    // .eh_frame without the moved units' FDEs.
    if let Some(eh) = &parsed.eh {
        let mut gone = vec![false; eh.records.len()];
        for &u in moved {
            for &f in &parsed.units[u].fdes {
                gone[f] = true;
            }
        }
        if gone.iter().any(|&g| g) {
            let records = &eh.records;
            let data = section_bytes(&obj.sections[eh.section]).to_vec();
            let big = endian == Endian::Big;
            let kept: Vec<usize> = (0..records.len()).filter(|&k| !gone[k]).collect();
            // Each kept record's place among the kept.
            let mut place = vec![usize::MAX; records.len()];
            for (i, &k) in kept.iter().enumerate() {
                place[k] = i;
            }
            let pieces: Vec<(&[u8], Option<usize>, usize)> = kept
                .iter()
                .map(|&k| {
                    let r = &records[k];
                    let cie = eh.cie(k).map(|c| place[c]).filter(|&c| c != usize::MAX);
                    (&data[r.start..r.end()], cie, r.id_at)
                })
                .collect();
            let (bytes, starts) = eh_frame::build(&pieces, big);
            // Bytes after the records (a terminator) stay at the end.
            let tail = records.last().map_or(0, eh_frame::Record::end);
            let mut bytes = bytes;
            bytes.extend_from_slice(&data[tail.min(data.len())..]);
            // The kept records' relocations, moved with them, in order.
            let mut out = Vec::with_capacity(eh.rels.len());
            for (i, &k) in kept.iter().enumerate() {
                let shift = starts[i] as u64;
                let start = records[k].start as u64;
                out.extend(eh.rels(k).iter().map(|rel| Relocation {
                    offset: rel.offset - start + shift,
                    ..*rel
                }));
            }
            // (One relocation section for .eh_frame: compilers write one.)
            let mut first = true;
            for (r, t) in relocation_sections(&obj) {
                if t != eh.section {
                    continue;
                }
                obj.sections[r].data = Data::Relocations(
                    if first {
                        std::mem::take(&mut out)
                    } else {
                        Vec::new()
                    }
                    .into(),
                );
                first = false;
            }
            obj.sections[eh.section].data = Data::Bytes(Cow::Owned(bytes));
        }
    }
    // Debug relocations to the moved units' locals: tombstones (section,
    // offset, size, value), in order.
    let mut tombstones: Vec<(usize, usize, usize, u64)> = Vec::new();
    for (r, t) in relocation_sections(&obj) {
        let Some(target) = obj.sections.get(t) else {
            continue;
        };
        if !is_debug(&target.name) || target.flags & section_flags::ALLOC != 0 || removed[t] {
            continue;
        }
        let value = tombstone(&target.name);
        let hit = |rel: &Relocation| {
            let si = obj0.relocation_symbol(rel).index();
            symbols
                .get(si)
                .is_some_and(|s| s.bind() == SymbolBinding::LOCAL && si != 0 && in_removed(s))
        };
        // (No pass first to see whether any is hit: renumbering the
        // symbols copies every relocation section anyway.)
        let Data::Relocations(mut rels) =
            std::mem::replace(&mut obj.sections[r].data, Data::NoBits)
        else {
            continue;
        };
        // (The section isn't copied: the tombstones are written over its
        // bytes as the member is, see `patched`.)
        let len = section_bytes(&obj.sections[t]).len();
        let mut bad = false;
        rels.retain(|rel| {
            if !hit(rel) {
                return true;
            }
            match debug_reloc_size(machine, obj0.relocation_type(rel)) {
                Some(size) => {
                    // (As `put` does: a tombstone past the end isn't.)
                    let at = rel.offset as usize;
                    if at.checked_add(size).is_some_and(|end| end <= len) {
                        tombstones.push((t, at, size, value));
                    }
                    report.tombstoned += 1;
                }
                None => bad = true,
            }
            false
        });
        if bad {
            return Err("a debug relocation not tombstoned".into());
        }
        obj.sections[r].data = Data::Relocations(rels);
    }
    // The symbols: moved definitions undefined, the moved locals gone.
    let mut keep_symbols = vec![true; symbols.len()];
    if let Some(table) = obj.symbols_mut() {
        for (i, s) in table.iter_mut().enumerate() {
            if i == 0 || !in_removed(s) {
                continue;
            }
            if s.bind() == SymbolBinding::LOCAL {
                keep_symbols[i] = false;
            } else {
                // A weak reference, of its type (STT_TLS must stay). Weak,
                // so that it loads nothing itself: the anchor loads the
                // synthesized member that defines it. (A strong one made
                // lld and mold take the name from the first library on the
                // command line with a copy of it, and load that member:
                // mold ranks a lazy definition by its file's place, and
                // lld meets the reference before the synthesized member,
                // at the archive's end, is known.)
                s.info = symbol_info(SymbolBinding::WEAK, s.kind());
                s.value = 0;
                s.size = 0;
                s.set_special(section_index::UNDEF);
            }
        }
        for a in anchors {
            table.push(Symbol {
                name: Cow::Owned(a.clone()),
                name_offset: 0,
                value: 0,
                size: 0,
                // Strong: a weak reference loads nothing.
                info: symbol_info(SymbolBinding::GLOBAL, SymbolType::NOTYPE),
                other: SymbolVisibility::HIDDEN.0,
                shndx: section_index::UNDEF,
                xindex: false,
            });
            keep_symbols.push(true);
        }
    }
    // (What stays refers to nothing removed: a unit's locals are named
    // from outside it only by `.eh_frame`'s FDEs and the debug sections'
    // relocations, which went above.)
    let renumbering = obj
        .retain(
            |id, _| !removed[id.index()],
            |id, _| keep_symbols[id.index()],
        )
        .map_err(|e| e.to_string())?;
    // The anchors first among the globals: lld and mold take an archive
    // member the moment a loaded object's undefined symbol meets a lazy
    // one, in symbol-table order, and the first library on the command line
    // with any definition of a name gives it. With the anchors first, the
    // synthesized members (which define the moved names) come in before
    // another library's copy of one of those names could be taken.
    let t = obj.symtab().ok_or("no symbol table")?;
    let count = obj.symbols().len();
    let first_global = (obj.sections[t.index()].info as usize).min(count);
    let from = count - anchors.len();
    let order: Vec<SymbolId> = (0..first_global)
        .chain(from..count)
        .chain(first_global..from)
        .map(|i| SymbolId(i as u32))
        .collect();
    let moved = obj.reorder_symbols(&order).map_err(|e| e.to_string())?;
    // Each old symbol's new index.
    let map = |old: u64| {
        let old = SymbolId(u32::try_from(old).ok()?);
        moved.symbol(renumbering.symbol(old)?)
    };
    // .llvm_addrsig: symbol indexes (ULEB128), renumbered.
    for s in &mut obj.sections {
        if s.kind == SectionType::LLVM_ADDRSIG
            && let Data::Bytes(b) = &s.data
        {
            let mut out = Vec::with_capacity(b.len());
            let mut at = 0;
            while at < b.len() {
                // (At most ten bytes.)
                let v = leb128::read_unsigned_bounded(b, &mut at, leb128::MAX_LEN_64)
                    .map_err(|_| "a malformed .llvm_addrsig")?;
                if let Some(new) = map(v) {
                    leb128::write_unsigned(&mut out, u64::from(new.0));
                }
            }
            s.data = Data::Bytes(Cow::Owned(out));
        }
    }
    let standard = match obj.class() {
        Class::Elf32 => size_of::<turbonop_elf::raw::Symbol32>(),
        Class::Elf64 => size_of::<turbonop_elf::raw::Symbol64>(),
    } as u64;
    // (What the index's reader, turbonop-elf, reads.)
    let readable = (obj.sections.len() as u64) < turbonop_elf::MAX_ENTRIES
        && (obj.symbols().len() as u64) < turbonop_elf::MAX_ENTRIES
        && obj.symtab().is_some_and(|t| {
            let entsize = obj.sections[t.index()].entsize;
            entsize == 0 || entsize == standard
        });
    let index = readable.then(|| Index {
        lto: obj
            .sections
            .iter()
            .any(|s| s.name.starts_with(b".gnu.lto_")),
        symbols: ObjectView::symbols(&&obj)
            .filter(|s| {
                s.definition != Definition::Undefined
                    && (s.binding != Binding::Local
                        || matches!(s.definition, Definition::Common { .. }))
            })
            .map(|s| IndexSymbol {
                name: s.name.to_vec(),
                symbol: ObjectSymbol { name: &[], ..s },
            })
            .collect(),
    });
    let parts = obj.write_parts().map_err(|e| e.to_string())?;
    // The tombstones at their places in the member.
    let mut at_member: Vec<(u64, usize, u64)> = Vec::with_capacity(tombstones.len());
    for &(t, at, size, value) in &tombstones {
        let new = renumbering
            .section(SectionId(t as u32))
            .ok_or("a tombstone in a section removed")?;
        at_member.push((parts.offsets[new.index()] + at as u64, size, value));
    }
    Ok(patched(input, parts, &at_member, endian, index))
}

/// The member written as `parts`, as a [`Written`] (parts of `input` where
/// they are its bytes), with `tombstones` (offset, size, value) written
/// over it in order.
pub(super) fn patched(
    input: &[u8],
    parts: turbonop_elf_object::Parts<'_>,
    tombstones: &[(u64, usize, u64)],
    endian: Endian,
    index: Option<Index>,
) -> Written {
    let mut w = Written {
        size: parts.size,
        index,
        ..Written::default()
    };
    let range = input.as_ptr_range();
    let mut at = 0u64;
    // Each part's place in the member, and where its bytes are.
    let mut placed: Vec<(u64, Part)> = Vec::with_capacity(parts.parts.len());
    for p in parts.parts {
        let len = p.len();
        if len == 0 {
            continue;
        }
        let part = match p {
            Cow::Borrowed(b)
                if range.contains(&b.as_ptr()) && b.as_ptr_range().end <= range.end =>
            {
                Part::Input {
                    start: b.as_ptr() as usize - input.as_ptr() as usize,
                    len,
                }
            }
            other => {
                w.made.push(other.into_owned());
                Part::Made {
                    buffer: w.made.len() - 1,
                    start: 0,
                    len,
                }
            }
        };
        placed.push((at, part));
        at += len as u64;
    }
    if tombstones.is_empty() {
        w.parts = placed.into_iter().map(|(_, p)| p).collect();
        return w;
    }
    // The tombstones' stretches, overlapping ones merged: each stretch's
    // bytes are the member's there with its tombstones written in order.
    let mut order: Vec<usize> = (0..tombstones.len()).collect();
    order.sort_by_key(|&k| (tombstones[k].0, k));
    let mut stretches: Vec<(u64, u64, Vec<usize>)> = Vec::new();
    for k in order {
        let (off, size, _) = tombstones[k];
        let end = off + size as u64;
        match stretches.last_mut() {
            Some(last) if off < last.1 => {
                last.1 = last.1.max(end);
                last.2.push(k);
            }
            _ => stretches.push((off, end, vec![k])),
        }
    }
    // The member's bytes in [lo, hi), appended to `out`.
    let bytes_in =
        |placed: &[(u64, Part)], made: &[Vec<u8>], lo: u64, hi: u64, out: &mut Vec<u8>| {
            let mut i = placed.partition_point(|x| x.0 <= lo) - 1;
            let mut at = lo;
            while at < hi {
                let (start, part) = placed[i];
                let (bytes, len) = match part {
                    Part::Input { start, len } => (&input[start..], len),
                    Part::Made { buffer, start, len } => (&made[buffer][start..], len),
                };
                let from = (at - start) as usize;
                let to = len.min((hi - start) as usize);
                out.extend_from_slice(&bytes[from..to]);
                at = start + to as u64;
                i += 1;
            }
        };
    let buffer = w.made.len();
    let mut patch = Vec::new();
    let mut spans: Vec<(u64, u64, usize)> = Vec::with_capacity(stretches.len());
    for (lo, hi, mut ks) in stretches {
        ks.sort_unstable();
        let mut bytes: Vec<u8> = Vec::with_capacity((hi - lo) as usize);
        bytes_in(&placed, &w.made, lo, hi, &mut bytes);
        for k in ks {
            let (off, size, value) = tombstones[k];
            put(&mut bytes, (off - lo) as usize, size, value, endian);
        }
        spans.push((lo, hi, patch.len()));
        patch.extend_from_slice(&bytes);
    }
    // The parts, cut around the stretches.
    let mut out: Vec<Part> = Vec::with_capacity(placed.len() + 2 * spans.len());
    let cut = |p: Part, from: usize, len: usize| match p {
        Part::Input { start, .. } => Part::Input {
            start: start + from,
            len,
        },
        Part::Made { buffer, start, .. } => Part::Made {
            buffer,
            start: start + from,
            len,
        },
    };
    let mut next = spans.iter().peekable();
    for (i, &(start, part)) in placed.iter().enumerate() {
        let end = placed.get(i + 1).map_or(w.size, |x| x.0);
        let mut at = start;
        while at < end {
            match next.peek() {
                Some(&&(lo, hi, from)) if lo < end => {
                    if lo > at {
                        out.push(cut(part, (at - start) as usize, (lo - at) as usize));
                    }
                    if lo >= at {
                        // (A stretch is written whole where it starts.)
                        out.push(Part::Made {
                            buffer,
                            start: from,
                            len: (hi - lo) as usize,
                        });
                    }
                    at = at.max(hi);
                    if hi <= end {
                        next.next();
                    } else {
                        break;
                    }
                }
                _ => {
                    out.push(cut(part, (at - start) as usize, (end - at) as usize));
                    at = end;
                }
            }
        }
    }
    w.made.push(patch);
    w.parts = out;
    w
}
