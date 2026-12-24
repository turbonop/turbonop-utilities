//! Location and range lists.

use super::*;

impl<'d> Dumper<'d, '_> {
    /// A location or range list attribute's list, entry by entry.
    pub(super) fn location_list(&self, u: &Ready<'d>, a: &Attr<'d>, indent: usize) -> String {
        let unit = &u.unit;
        let (offset, head) = match a.value {
            Value::ListIndex(i) => match unit.loclist_offset(i) {
                Some(o) => (o, format!("indexed (0x{i:x}) loclist = 0x{o:08x}: ")),
                None => return format!("indexed (0x{i:x}) loclist = <invalid>"),
            },
            _ => {
                let o = unit.uint(&a.value).unwrap_or(0);
                (o, format!("0x{o:08x}: "))
            }
        };
        let mut s = head;
        let w = usize::from(unit.address_size) * 2;
        match unit.location_list(offset) {
            Some(entries) => {
                for (lo, hi, expr) in entries {
                    let _ = write!(
                        s,
                        "\n{}[0x{lo:0w$x}, 0x{hi:0w$x}): {}",
                        " ".repeat(indent + 3),
                        self.expression(unit, expr)
                    );
                }
            }
            None => s.push_str("<invalid>"),
        }
        s
    }

    pub(super) fn range_list(&self, u: &Ready<'d>, a: &Attr<'d>, indent: usize) -> String {
        let unit = &u.unit;
        let (list, head) = match a.value {
            Value::ListIndex(i) => match unit.rnglist_offset(i) {
                Some(o) => (
                    unit.rnglist(o),
                    format!("indexed (0x{i:x}) rangelist = 0x{o:08x}"),
                ),
                None => return format!("indexed (0x{i:x}) rangelist = <invalid>"),
            },
            _ => {
                let o = unit.uint(&a.value).unwrap_or(0);
                let list = if unit.version >= 5 {
                    unit.rnglist(o)
                } else {
                    unit.range_list(o, unit.low_pc)
                };
                (list, format!("0x{o:08x}"))
            }
        };
        let mut s = head;
        let w = usize::from(unit.address_size) * 2;
        // (Tombstones, a dead function's range at the highest addresses as
        // linkers mark them, are left out, as LLVM does.)
        let tombstone = unit.max_address().saturating_sub(1);
        for (start, size) in list.map(|(l, _)| l).unwrap_or_default() {
            if start >= tombstone {
                continue;
            }
            let _ = write!(
                s,
                "\n{}[0x{start:0w$x}, 0x{:0w$x})",
                " ".repeat(indent + 3),
                start.wrapping_add(size)
            );
        }
        s
    }
}
