//! The DIEs asked for by name or address, and those around them.

use super::*;

impl<'d> Dumper<'d, '_> {
    pub(super) fn find_recursively(
        &self,
        node: &types::Node<'d>,
        attrs: &[u16],
        seen: &mut Vec<(usize, u64)>,
        depth: usize,
    ) -> Option<String> {
        let unit = &self.index.units[node.unit].unit;
        for &attr in attrs {
            if let Some(a) = node.die.attr(attr) {
                return unit.string(&a.value).map(|s| lossy(s.bytes));
            }
        }
        if depth > MAX_TYPE_DEPTH {
            return None;
        }
        for via in [DW_AT_ABSTRACT_ORIGIN, DW_AT_SPECIFICATION, DW_AT_SIGNATURE] {
            let Some(a) = node.die.attr(via) else {
                continue;
            };
            let Some(target) = self.index.resolve(node.unit, a) else {
                continue;
            };
            if seen.contains(&target) {
                continue;
            }
            seen.push(target);
            if let Some(next) = self.index.node(target.0, target.1)
                && let Some(n) = self.find_recursively(&next, attrs, seen, depth + 1)
            {
                return Some(n);
            }
        }
        None
    }

    pub(super) fn find(&mut self, name: &str) {
        let index = std::rc::Rc::clone(&self.index);
        let units = &index.units;
        let mut found = 0;
        for (ui, u) in units.iter().enumerate() {
            let mut r = u.unit.dies();
            let mut attrs = Vec::new();
            let mut hits = Vec::new();
            while let Some(a) = r.next(&u.abbrevs) {
                let offset = r.offset;
                if r.attrs(&u.unit, a, &mut attrs).is_none() {
                    break;
                }
                let named = attrs.iter().any(|at| {
                    matches!(
                        at.name,
                        DW_AT_NAME | DW_AT_LINKAGE_NAME | DW_AT_MIPS_LINKAGE_NAME
                    ) && u
                        .unit
                        .string(&at.value)
                        .is_some_and(|s| s.bytes == name.as_bytes())
                });
                if named {
                    hits.push(offset);
                }
            }
            if !hits.is_empty() {
                found += hits.len();
                self.dies(ui, Some(&hits));
            }
        }
        if found == 0 {
            let _ = writeln!(self.out, "no DIE named '{name}'");
        }
    }

    pub(super) fn lookup(&mut self, addr: u64) {
        let index = std::rc::Rc::clone(&self.index);
        let units = &index.units;
        for u in units {
            let mut r = u.unit.dies();
            let mut attrs = Vec::new();
            let mut stack: Vec<(i64, u64, u16, String)> = Vec::new();
            let mut best: Vec<(u64, u16, String)> = Vec::new();
            while let Some(a) = r.next(&u.abbrevs) {
                let offset = r.offset;
                let depth = r.depth - i64::from(a.children);
                if r.attrs(&u.unit, a, &mut attrs).is_none() {
                    break;
                }
                stack.retain(|e| e.0 < depth);
                let die = Die {
                    offset,
                    tag: a.tag,
                    children: a.children,
                    attrs: attrs.clone(),
                    next: r.position(),
                };
                if !matches!(
                    a.tag,
                    DW_TAG_COMPILE_UNIT
                        | DW_TAG_SUBPROGRAM
                        | DW_TAG_INLINED_SUBROUTINE
                        | DW_TAG_LEXICAL_BLOCK
                        | DW_TAG_PARTIAL_UNIT
                ) {
                    continue;
                }
                if !self.covers(u, &die, addr) {
                    continue;
                }
                let name = die
                    .attr(DW_AT_NAME)
                    .and_then(|v| u.unit.string(&v.value))
                    .map(|s| lossy(s.bytes))
                    .or_else(|| {
                        die.attr(DW_AT_ABSTRACT_ORIGIN)
                            .and_then(|o| u.unit.reference(o))
                            .and_then(|o| self.die_name(u, o))
                    })
                    .unwrap_or_default();
                stack.push((depth, offset, a.tag, name.clone()));
                best = stack.iter().map(|e| (e.1, e.2, e.3.clone())).collect();
            }
            if best.is_empty() {
                continue;
            }
            let _ = writeln!(self.out, "Lookup 0x{addr:x}:");
            for (offset, tag, name) in &best {
                let _ = writeln!(
                    self.out,
                    "  0x{offset:08x}: {} {name}",
                    spelling::tag(u64::from(*tag)).unwrap_or("?")
                );
            }
            if let Some(l) = &u.line {
                // The row that covers the address: the last before it in
                // its sequence.
                let mut hit = None;
                for w in l.rows.windows(2) {
                    if !w[0].end_sequence && w[0].address <= addr && addr < w[1].address {
                        hit = Some(w[0]);
                    }
                }
                if let Some(row) = hit {
                    let file = l.path(row.file, &u.comp_dir).unwrap_or_default();
                    let _ = writeln!(self.out, "  line: {file}:{}:{}", row.line, row.column);
                }
            }
            return;
        }
        let _ = writeln!(self.out, "no unit covers 0x{addr:x}");
    }

    pub(super) fn covers(&self, u: &Ready<'d>, die: &Die<'d>, addr: u64) -> bool {
        let lo = die.attr(DW_AT_LOW_PC).and_then(|a| self.address(u, a));
        if let (Some(lo), Some(hi)) = (lo, die.attr(DW_AT_HIGH_PC)) {
            let end = match hi.value {
                Value::Addr(_) | Value::AddrIndex(_) => self.address(u, hi),
                _ => u.unit.uint(&hi.value).map(|o| lo.wrapping_add(o)),
            };
            if let Some(end) = end {
                return lo <= addr && addr < end;
            }
        }
        if let Some(r) = die.attr(DW_AT_RANGES) {
            let list = match r.value {
                Value::ListIndex(i) => u.unit.rnglist_offset(i).and_then(|o| u.unit.rnglist(o)),
                _ => u.unit.uint(&r.value).and_then(|o| {
                    if u.unit.version >= 5 {
                        u.unit.rnglist(o)
                    } else {
                        u.unit.range_list(o, u.unit.low_pc)
                    }
                }),
            };
            return list.is_some_and(|(l, _)| l.iter().any(|&(s, n)| s <= addr && addr - s < n));
        }
        false
    }
}
