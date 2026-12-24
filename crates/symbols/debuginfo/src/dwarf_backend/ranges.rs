//! The addresses of code: units', functions', and scopes'.

use super::*;

impl<'data> DwarfInfo<'data> {
    /// A DIE's code: its `DW_AT_low_pc` and `DW_AT_high_pc`, or its
    /// `DW_AT_ranges`, as (address, size), discarded code left out.
    pub(super) fn ranges(&self, u: &Unit<'_>, d: &Die<'_>) -> Vec<(u64, u64)> {
        self.ranges_in_image(u, self.ranges_said(u, d))
    }

    /// `ranges`, as `u` says them, as the image has them.
    pub(super) fn ranges_in_image(&self, u: &Unit<'_>, ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
        let mut out = self.image_ranges(u.source, ranges);
        out.retain(|&(at, size)| size > 0 && (!self.linked || u.is_valid_address(at)));
        out
    }

    /// A DIE's code, its addresses as `u` says them.
    pub(super) fn ranges_said(&self, u: &Unit<'_>, d: &Die<'_>) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        if let Some(low) = d.attr(DW_AT_LOW_PC).and_then(|a| u.uint(&a.value))
            && let Some(high) = d.attr(DW_AT_HIGH_PC)
        {
            let size = match high.form {
                DW_FORM_ADDR
                | DW_FORM_ADDRX
                | DW_FORM_ADDRX1
                | DW_FORM_ADDRX2
                | DW_FORM_ADDRX3
                | DW_FORM_ADDRX4
                | DW_FORM_GNU_ADDR_INDEX => u.uint(&high.value).and_then(|h| h.checked_sub(low)),
                _ => u.uint(&high.value),
            };
            if let Some(size) = size {
                out.push((low, size));
            }
        }
        if let Some(a) = d.attr(DW_AT_RANGES) {
            // (No more of a list than there are ranges left to give: many
            // DIEs may name one long list.)
            let most = usize::try_from(self.ranges_left.load(Ordering::Relaxed))
                .unwrap_or(usize::MAX)
                .max(1);
            let list = match a.value {
                Value::ListIndex(i) => u.rnglist_offset(i).and_then(|o| u.rnglist_up_to(o, most)),
                _ => u.uint(&a.value).and_then(|o| {
                    if u.version >= 5 {
                        u.rnglist_up_to(o, most)
                    } else {
                        // (A split unit's are of its skeleton's
                        // `DW_AT_GNU_ranges_base`.)
                        let base = if u.split { u.rnglists_base } else { 0 };
                        u.range_list_up_to(o.checked_add(base)?, u.low_pc, most)
                    }
                }),
            };
            if let Some((list, _)) = list {
                let n = list.len() as u64;
                let left = self.take_ranges(n);
                let take = usize::try_from(n.min(left.max(1))).unwrap_or(usize::MAX);
                out.extend(list.into_iter().take(take));
            }
        }
        out
    }

    /// Takes `n` ranges of those left to give; how many were left before.
    /// (At once: units are read on several threads.)
    pub(super) fn take_ranges(&self, n: u64) -> u64 {
        let mut left = self.ranges_left.load(Ordering::Relaxed);
        while let Err(now) = self.ranges_left.compare_exchange_weak(
            left,
            left.saturating_sub(n),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            left = now;
        }
        left
    }

    /// The code of a unit's functions (subprograms).
    pub(super) fn function_ranges(&self, u: &Unit<'_>, abbrevs: &Abbrevs) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut attrs = Vec::new();
        let mut r = u.dies();
        while let Some(a) = r.next(abbrevs) {
            let offset = r.offset;
            if r.attrs(u, a, &mut attrs).is_none() {
                break;
            }
            if a.tag == DW_TAG_SUBPROGRAM {
                let die = Die {
                    offset,
                    tag: a.tag,
                    children: a.children,
                    attrs: std::mem::take(&mut attrs),
                    next: r.position(),
                };
                out.extend(self.ranges(u, &die));
                attrs = die.attrs;
            }
        }
        out
    }
}

/// `spans` (address, size), cut to the parts within the sorted `code`
/// ranges.
pub(super) fn clip(spans: &mut Vec<(u64, u64)>, code: &[(u64, u64)]) {
    let mut out = Vec::with_capacity(spans.len());
    for &(at, size) in spans.iter() {
        let end = at.saturating_add(size);
        let first = code.partition_point(|c| c.0.saturating_add(c.1) <= at);
        for &(c, n) in &code[first..] {
            if c >= end {
                break;
            }
            let lo = at.max(c);
            let hi = end.min(c.saturating_add(n));
            if hi > lo {
                out.push((lo, hi - lo));
            }
        }
    }
    *spans = out;
}
