//! What is left of each object's part of an image, when what names bytes has
//! had its own: the object's (`[.rdata of shop.obj]`), not the section's.

use crate::builder::Piece;
use crate::rangemap::{DualMap, Entry, RangeMap};

/// `under`'s ranges, but for `pieces` (in order of their starts; the first to
/// cover a byte has it), which are called what they say: in memory and in
/// the file (each disjoint, in order), for [`DualMap::fill_from_entries`].
pub(crate) fn lay_out(under: &DualMap, pieces: &[Piece]) -> (Vec<Entry>, Vec<Entry>) {
    let mut own: Vec<Entry> = Vec::with_capacity(pieces.len());
    let mut done = 0u64;
    for p in pieces {
        let start = p.start.max(done);
        let Some(label) = p.rest.filter(|_| start < p.end) else {
            continue;
        };
        done = p.end;
        own.push(Entry {
            start,
            end: p.end,
            label,
            other: None,
        });
    }
    // In memory: the pieces where the image has them, translated to the file
    // where they are there.
    let (vm, placed) = overlay(&under.vm, &own, true);
    // In the file: the same pieces, where they are there.
    let mut in_file: Vec<Entry> = placed
        .iter()
        .filter_map(|e| {
            let o = e.other?;
            Some(Entry {
                start: o,
                end: o.wrapping_add(e.end - e.start),
                label: e.label,
                other: Some(e.start),
            })
        })
        .collect();
    in_file.sort_by_key(|e| e.start);
    let mut reach = 0;
    in_file.retain(|e| {
        let keep = e.start >= reach;
        reach = reach.max(e.end);
        keep
    });
    let (file, _) = overlay(&under.file, &in_file, false);
    (vm, file)
}

/// `base`'s ranges, with `pieces` (disjoint, in order) where they lie in
/// them: disjoint, in order.
/// `translate`: a piece's place in the other domain is the base's there.
/// Also the parts of the pieces placed (with their places there).
fn overlay(base: &RangeMap, pieces: &[Entry], translate: bool) -> (Vec<Entry>, Vec<Entry>) {
    let mut out = Vec::with_capacity(pieces.len() * 2 + base.len());
    let mut placed = Vec::with_capacity(pieces.len());
    let mut i = 0usize;
    for b in base.iter() {
        let other_at = |at: u64| b.other.map(|o| o.wrapping_add(at - b.start));
        let mut cur = b.start;
        let gap = |out: &mut Vec<Entry>, from: u64, to: u64| {
            if from < to {
                out.push(Entry {
                    start: from,
                    end: to,
                    label: b.label,
                    other: other_at(from),
                });
            }
        };
        while i < pieces.len() && pieces[i].end <= cur {
            i += 1;
        }
        while let Some(p) = pieces.get(i).filter(|p| p.start < b.end) {
            let start = p.start.max(cur);
            let end = p.end.min(b.end);
            gap(&mut out, cur, start);
            let other = if translate {
                other_at(start)
            } else {
                p.other.map(|o| o.wrapping_add(start - p.start))
            };
            let e = Entry {
                start,
                end,
                label: p.label,
                other,
            };
            out.push(e);
            placed.push(e);
            cur = end;
            if p.end > b.end {
                break;
            }
            i += 1;
        }
        gap(&mut out, cur, b.end);
    }
    (out, placed)
}
