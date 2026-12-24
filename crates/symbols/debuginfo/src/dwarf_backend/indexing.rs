//! The index of a file's units.

use super::*;

impl<'data> DwarfInfo<'data> {
    /// See [`crate::DebugInfo::prepare`].
    pub(crate) fn prepare(&self) {
        self.index();
        self.parents();
    }

    pub(super) fn index(&self) -> &Index {
        turbonop_par::once(&self.index, || self.build_index())
    }

    pub(super) fn build_index(&self) -> Index {
        let mut index = Index::default();
        let mut compilands = 0u32;
        let mut skeletons: HashMap<u64, Skeleton> = HashMap::default();
        for (file, split) in (0u32..).zip(std::iter::once(None).chain(self.splits.iter().map(Some)))
        {
            let s = self.sections_of(file, &[]);
            let rows = split.and_then(|p| p.rows.as_deref());
            // (A debug map's object file is whole units, not split ones.)
            let split = split.filter(|p| p.map.is_none());
            for section in [UnitSection::Info, UnitSection::Types] {
                let mut rest = Unit::iter(s, section, 0).take_while(|u| u.end <= MAX_OFFSET);
                loop {
                    let run: Vec<Unit<'_>> = rest.by_ref().take(UNITS_AT_ONCE).collect();
                    if run.is_empty() {
                        break;
                    }
                    let mut units = Vec::with_capacity(run.len());
                    for mut u in run {
                        u.source = file;
                        // A package's unit: where its contributions are.
                        let row = match rows {
                            None => Row::default(),
                            Some(rows) => {
                                let key = (section == UnitSection::Types, u.offset);
                                let i = rows.partition_point(|r| (r.types, r.start) <= key);
                                match i.checked_sub(1).map(|i| rows[i]) {
                                    Some(r) if r.types == key.0 && u.offset < r.end => r,
                                    _ => continue,
                                }
                            }
                        };
                        let Some(abbrev_offset) = u.abbrev_offset.checked_add(row.abbrev) else {
                            continue;
                        };
                        u.abbrev_offset = abbrev_offset;
                        units.push((u, row));
                    }
                    self.read_abbrevs(&s, file, &units, &mut index.abbrevs);
                    // Each unit's own DIE.
                    let abbrevs = &index.abbrevs;
                    let roots = balanced(
                        Threads::Own,
                        units.len(),
                        |_| ROOT_COST,
                        |i| {
                            let (mut u, _) = units[i];
                            let abbrevs = abbrevs.get(&(file, u.abbrev_offset))?;
                            let mut r = u.dies();
                            let a = r.next(abbrevs)?;
                            let mut attrs = Vec::new();
                            r.attrs(&u, a, &mut attrs)?;
                            u.set_bases(&attrs);
                            Some((u, a.tag, attrs))
                        },
                    );
                    for ((_, row), root) in units.iter().zip(roots) {
                        let Some((mut u, tag, attrs)) = root else {
                            continue;
                        };
                        let abbrev_offset = u.abbrev_offset;
                        let attr = |name: u16| {
                            attrs
                                .iter()
                                .find(|a| a.name == name)
                                .and_then(|a| u.uint(&a.value))
                        };
                        let rust = attr(DW_AT_LANGUAGE) == Some(u64::from(DW_LANG_RUST));
                        let dwo_id = u.dwo_id.or_else(|| attr(DW_AT_GNU_DWO_ID));
                        let ranges_base = attr(DW_AT_GNU_RANGES_BASE).unwrap_or(0);
                        if split.is_some() {
                            // Split units' bases are of their contributions
                            // (past DWARF 5's list headers).
                            u.split = true;
                            u.str_offsets_base = u.str_offsets_base.saturating_add(row.str_offsets);
                            if u.version >= 5 {
                                let header = if u.dwarf64 { 20 } else { 12 };
                                u.loclists_base = row.loc.saturating_add(header);
                                u.rnglists_base = row.rnglists.saturating_add(header);
                            } else {
                                u.loclists_base = row.loc;
                            }
                        }
                        let is_type = u.unit_type == DW_UT_TYPE || u.unit_type == DW_UT_SPLIT_TYPE;
                        if let Some((sig, at)) = u.type_signature() {
                            index
                                .signatures
                                .entry(sig)
                                .or_insert_with(|| to_ref(file, section, at));
                        }
                        let is_compile = !is_type
                            && matches!(
                                tag,
                                DW_TAG_COMPILE_UNIT | DW_TAG_PARTIAL_UNIT | DW_TAG_SKELETON_UNIT
                            );
                        let compiland = if split.is_none() {
                            is_compile.then(|| {
                                compilands += 1;
                                compilands - 1
                            })
                        } else if is_compile {
                            // A split unit: its skeleton's compiland, with its
                            // addresses (and no other split unit's).
                            let Some(k) = dwo_id.and_then(|id| skeletons.remove(&id)) else {
                                continue;
                            };
                            u.addr_base = k.addr_base;
                            u.low_pc = k.low_pc;
                            if u.version < 5 {
                                u.rnglists_base = k.ranges_base;
                            }
                            Some(k.compiland)
                        } else {
                            None
                        };
                        if let (None, Some(c), Some(id)) = (split, compiland, dwo_id) {
                            skeletons.entry(id).or_insert(Skeleton {
                                addr_base: u.addr_base,
                                low_pc: u.low_pc,
                                ranges_base,
                                compiland: c,
                            });
                        }
                        index.units.push(UnitMeta {
                            file,
                            section,
                            offset: u.offset,
                            end: u.end,
                            abbrev_offset,
                            split: u.split,
                            addr_base: u.addr_base,
                            str_offsets_base: u.str_offsets_base,
                            rnglists_base: u.rnglists_base,
                            loclists_base: u.loclists_base,
                            low_pc: u.low_pc,
                            compiland,
                            rust,
                        });
                    }
                }
            }
        }
        let split_of: HashMap<u32, usize> = (0..)
            .zip(&index.units)
            .filter(|(_, m)| m.split)
            .filter_map(|(i, m)| Some((m.compiland?, i)))
            .collect();
        for (i, m) in index.units.iter().enumerate() {
            if m.file == 0 || self.is_object(m.file) {
                index.order.push(i);
                if let Some(&j) = m.compiland.and_then(|c| split_of.get(&c)) {
                    index.order.push(j);
                }
            } else if m.compiland.is_none() {
                index.order.push(i);
            }
        }
        index
    }

    /// The abbreviation tables `units` (of `file`, whose sections are `s`)
    /// name, each read once, on every core, into `known`; a damaged one is
    /// left out.
    pub(super) fn read_abbrevs(
        &self,
        s: &Sections<'_>,
        file: u32,
        units: &[(Unit<'_>, Row)],
        known: &mut HashMap<(u32, u64), Abbrevs>,
    ) {
        let mut wanted: Vec<u64> = units
            .iter()
            .map(|(u, _)| u.abbrev_offset)
            .filter(|&at| !known.contains_key(&(file, at)))
            .collect();
        wanted.sort_unstable();
        wanted.dedup();
        // (A table's length isn't known until it is read: as if each ended
        // where the next starts.)
        let end = s.abbrev.len() as u64;
        let cost = |i: usize| {
            let next = wanted.get(i + 1).copied().unwrap_or(end);
            next.min(end).saturating_sub(wanted[i])
        };
        let tables = balanced(Threads::Own, wanted.len(), cost, |i| {
            Abbrevs::parse(s.abbrev, wanted[i], s.endian)
        });
        for (&at, table) in wanted.iter().zip(tables) {
            if let Some(table) = table {
                known.insert((file, at), table);
            }
        }
    }
}
