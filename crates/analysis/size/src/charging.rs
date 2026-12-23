//! Data that nothing labels, charged to the code that refers to it.

use crate::rangemap::{DualMap, Label};
use turbonop_listing::disasm::Reference;

/// Charges what `refs` refer to, where `map` labels nothing yet, to whoever
/// `map` gives the referring instruction: each referenced address to the
/// first reference to it (in `refs`' order), up to the next referenced
/// address, the next labeled range, or the end of the `loaded` range
/// (`[start, end)`, a section) it is in, whichever is first. Addresses in
/// no loaded range are skipped.
///
/// `pieces` (sorted by start, `[start, end)`; may be empty) are what the
/// debug information says each object contributed: a reference never
/// charges past the end of the piece it is in, nor into the next piece
/// (another object's data is not its referrer's, nor its neighbor's).
pub fn charge(
    map: &mut DualMap,
    base: &DualMap,
    refs: &[Reference],
    loaded: &[(u64, u64)],
    pieces: &[(u64, u64)],
) {
    let mut wanted: Vec<(u64, Label)> = refs
        .iter()
        .filter(|r| map.vm.get(r.to).is_none())
        .filter_map(|r| Some((r.to, map.vm.get(r.from)?.label)))
        .collect();
    // Stable: the first reference to an address stays first.
    wanted.sort_by_key(|w| w.0);
    wanted.dedup_by_key(|w| w.0);
    for (i, &(to, label)) in wanted.iter().enumerate() {
        let Some(&(_, mut end)) = loaded.iter().find(|(s, e)| to >= *s && to < *e) else {
            continue;
        };
        if let Some(next) = wanted.get(i + 1) {
            end = end.min(next.0);
        }
        // The piece it is in ends it, or else the next piece's start.
        let p = pieces.partition_point(|&(s, _)| s <= to);
        if let Some(&(_, e)) = p.checked_sub(1).and_then(|p| pieces.get(p))
            && to < e
        {
            end = end.min(e);
        }
        if let Some(&(s, _)) = pieces.get(p) {
            end = end.min(s);
        }
        if let Some(e) = map.vm.overlapping(to, end).next() {
            end = end.min(e.start);
        }
        map.add_vm(to, end, label, base);
    }
}

/// Takes the references into `ranges` (`[start, end)`, in any order) out of
/// `refs`, and gives the ranges as [`charge`]'s `pieces`, so that nothing
/// referred to before one runs on into it.
pub fn leave_out(
    refs: &mut Vec<Reference>,
    ranges: impl Iterator<Item = (u64, u64)>,
) -> Vec<(u64, u64)> {
    let mut sorted: Vec<(u64, u64)> = ranges.filter(|(start, end)| start < end).collect();
    sorted.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in sorted {
        match merged.last_mut() {
            Some(last) if start < last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    refs.retain(|r| {
        let after = merged.partition_point(|&(start, _)| start <= r.to);
        after
            .checked_sub(1)
            .and_then(|i| merged.get(i))
            .is_none_or(|&(_, end)| r.to >= end)
    });
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_into_ranges_are_left_out() {
        let mut refs: Vec<Reference> = [0x0F, 0x10, 0x17, 0x18, 0x1F, 0x20, 0x30]
            .iter()
            .map(|&to| Reference { from: 0, to })
            .collect();
        // In any order, overlapping, touching, and empty.
        let ranges = [(0x18, 0x20), (0x30, 0x30), (0x10, 0x18), (0x12, 0x14)];
        let left_out = leave_out(&mut refs, ranges.into_iter());
        assert_eq!(left_out, [(0x10, 0x18), (0x18, 0x20)]);
        let to: Vec<u64> = refs.iter().map(|r| r.to).collect();
        assert_eq!(to, [0x0F, 0x20, 0x30]);
    }
}
