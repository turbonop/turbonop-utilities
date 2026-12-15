//! x86's frame records rebuilt over a function's code map: the PDB's FPO
//! data (`FPO_DATA`) and frame data (`FRAMEDATA`, in the DBI's stream and
//! in `DEBUG_S_FRAMEDATA` subsections).
//!
//! A record describes a range of code (its start and size) and how big
//! its frame is there; a range can hold another, and ranges can overlap
//! (MSVC writes one record from the function's start, then one from after
//! each push of its prolog, and others for the code of an `__except`
//! block), and the record found for an address is the one that starts
//! last at or before it and still holds it (of two starting at one place,
//! the later written). With the code moved in pieces, that rule would find
//! other records in the new code: a part of an outer record can now start
//! after a part of an inner one. So the old code is first cut into runs
//! by the record found there, and each run's new code becomes a part of
//! its record (bytes inserted after a piece taking the run of the piece's
//! last byte, as for lines): the parts are apart, and each new address
//! finds the record its old code found. The part at a record's own start
//! keeps its prolog (and whether it starts a function); the others have
//! none, as their code was past the prolog.

use super::{CodeMap, Inserted};

/// A frame record's code, in its function: offsets from the function's
/// start. Code past the function's end is taken as moved with its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameRange {
    /// Its first byte.
    pub start: u32,
    /// Its size.
    pub size: u32,
}

/// A part of a rebuilt frame record: a range of the new code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FramePart {
    /// The record it is a part of, by its index in the records given.
    pub record: usize,
    /// Its first byte, from the function's new start.
    pub start: u32,
    /// Its size.
    pub size: u32,
    /// Whether it starts where the record started: it keeps the record's
    /// prolog size and its function-start flag.
    pub first: bool,
}

/// The records `records` of a function whose code moved as `map` says,
/// rebuilt: each record's parts, sorted by their start and apart. The
/// identity map gives each record back whole, in its order.
pub fn rebuild_frames(records: &[FrameRange], map: &CodeMap) -> Vec<FramePart> {
    let (old_len, new_len) = (map.old_len(), map.new_len());
    if map.is_identity() {
        return records
            .iter()
            .enumerate()
            .map(|(k, r)| FramePart {
                record: k,
                start: r.start,
                size: r.size,
                first: true,
            })
            .collect();
    }
    // (Where old code `at` starts now; past the end, moved with the end.)
    let point = |at: u32| -> u32 {
        if at >= old_len {
            new_len.saturating_add(at - old_len)
        } else {
            map.new_offset(at).unwrap_or(new_len)
        }
    };
    let end_of = |r: &FrameRange| r.start.saturating_add(r.size);
    // The records by their start, the later written last among equals.
    let mut order: Vec<usize> = (0..records.len()).collect();
    order.sort_by_key(|&k| records[k].start);
    // The record found at old code `at`.
    let found = |at: u32| -> Option<usize> {
        let i = order.partition_point(|&k| records[k].start <= at);
        order[..i]
            .iter()
            .rev()
            .copied()
            .find(|&k| at < end_of(&records[k]))
    };
    // The old code cut where any record starts or ends.
    let mut cuts: Vec<u32> = records
        .iter()
        .filter(|r| r.size != 0)
        .flat_map(|r| [r.start, end_of(r)])
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    let mut out: Vec<FramePart> = Vec::new();
    // (Records without code keep a part of none where their start went.)
    for (k, r) in records.iter().enumerate() {
        if r.size == 0 {
            out.push(FramePart {
                record: k,
                start: point(r.start),
                size: 0,
                first: true,
            });
        }
    }
    // Runs: (old start, old end, record), touching runs of one record one.
    let mut runs: Vec<(u32, u32, usize)> = Vec::new();
    for w in cuts.windows(2) {
        let (s, e) = (w[0], w[1]);
        let Some(k) = found(s) else { continue };
        match runs.last_mut() {
            Some(last) if last.1 == s && last.2 == k => last.1 = e,
            _ => runs.push((s, e, k)),
        }
    }
    for (s, e, k) in runs {
        let mut ranges = if s < old_len {
            map.new_ranges(&[(s, e.min(old_len))], Inserted::Preceding)
        } else {
            Vec::new()
        };
        if e > old_len {
            let tail = (point(s.max(old_len)), point(e));
            match ranges.last_mut() {
                Some(last) if last.1 == tail.0 => last.1 = tail.1,
                _ => ranges.push(tail),
            }
        }
        let record_start = records[k].start;
        let start = point(record_start);
        for (ns, ne) in ranges {
            // (Split where the record starts: its prolog is from there.)
            let cut = if s == record_start && ns < start && start < ne {
                [(ns, start), (start, ne)]
            } else {
                [(ns, ne), (ne, ne)]
            };
            for (ns, ne) in cut {
                if ns < ne {
                    out.push(FramePart {
                        record: k,
                        start: ns,
                        size: ne - ns,
                        first: s == record_start && ns == start,
                    });
                }
            }
        }
    }
    out.sort_by_key(|p| (p.start, p.size != 0, p.record));
    // (Parts of one record that now touch are one, unless the later
    // starts the record.)
    let mut joined: Vec<FramePart> = Vec::with_capacity(out.len());
    for p in out {
        match joined.last_mut() {
            Some(last)
                if last.record == p.record
                    && last.size != 0
                    && p.size != 0
                    && !p.first
                    && last.start + last.size == p.start =>
            {
                last.size += p.size;
            }
            _ => joined.push(p),
        }
    }
    joined
}

#[cfg(test)]
mod tests {
    use super::super::Piece;
    use super::*;

    fn piece(old_start: u32, new_start: u32, len: u32) -> Piece {
        Piece {
            old_start,
            new_start,
            len,
        }
    }

    #[test]
    fn identity_gives_the_records_back() {
        let records = [
            FrameRange {
                start: 0,
                size: 0x40,
            },
            FrameRange {
                start: 1,
                size: 0x3f,
            },
            FrameRange {
                start: 0x20,
                size: 8,
            },
        ];
        let parts = rebuild_frames(&records, &CodeMap::identity(0x40));
        assert_eq!(
            parts,
            vec![
                FramePart {
                    record: 0,
                    start: 0,
                    size: 0x40,
                    first: true
                },
                FramePart {
                    record: 1,
                    start: 1,
                    size: 0x3f,
                    first: true
                },
                FramePart {
                    record: 2,
                    start: 0x20,
                    size: 8,
                    first: true
                },
            ]
        );
    }

    /// Old code: entry `0..0x10`, then `0x10..0x20`, then `0x20..0x30`;
    /// new: entry, the last piece, 2 inserted bytes, the middle piece.
    fn swapped() -> CodeMap {
        CodeMap::new(
            0x30,
            0x32,
            vec![
                piece(0, 0, 0x10),
                piece(0x10, 0x22, 0x10),
                piece(0x20, 0x10, 0x10),
            ],
        )
        .unwrap()
    }

    #[test]
    fn a_record_becomes_a_part_for_each_range() {
        // The function's record, one from after a push, and one of a
        // block across the middle and last pieces.
        let records = [
            FrameRange {
                start: 0,
                size: 0x30,
            },
            FrameRange {
                start: 1,
                size: 0x2f,
            },
            FrameRange {
                start: 0x18,
                size: 0x10,
            },
        ];
        let parts = rebuild_frames(&records, &swapped());
        let part = |record, start, size, first| FramePart {
            record,
            start,
            size,
            first,
        };
        assert_eq!(
            parts,
            vec![
                // (The function's record is found at its first byte
                // only, the push's from there to the block.)
                part(0, 0, 1, true),
                part(1, 1, 0xf, true),
                // (The block's 0x20..0x28, now at 0x10.)
                part(2, 0x10, 0x8, false),
                // (The push's record after the block, 0x28..0x30, with the
                // inserted jump after it, then its 0x10..0x18.)
                part(1, 0x18, 0x12, false),
                // (The block's 0x18..0x20, now at 0x2a.)
                part(2, 0x2a, 0x8, true),
            ]
        );
    }

    #[test]
    fn code_past_the_end_moves_with_the_end() {
        let records = [FrameRange {
            start: 0x28,
            size: 0x10,
        }];
        let parts = rebuild_frames(&records, &swapped());
        // (0x28..0x30 is at 0x18..0x20, then the inserted bytes; the 8
        // bytes past the old end are past the new end.)
        assert_eq!(
            parts,
            vec![
                FramePart {
                    record: 0,
                    start: 0x18,
                    size: 0xa,
                    first: true
                },
                FramePart {
                    record: 0,
                    start: 0x32,
                    size: 8,
                    first: false
                },
            ]
        );
    }

    /// Records that overlap without nesting (the push's record ends inside
    /// the block's): each new byte finds the record its old byte found,
    /// though the block's record now runs on from before the push's part.
    #[test]
    fn each_new_byte_finds_the_record_its_old_byte_found() {
        let records = [
            FrameRange {
                start: 0,
                size: 0x20,
            },
            FrameRange {
                start: 2,
                size: 0x14,
            },
            FrameRange {
                start: 4,
                size: 0x1c,
            },
        ];
        // (Old pieces 0..8, 8..0x10, 0x10..0x18, 0x18..0x20; new: the
        // first, the last, the third, the second.)
        let map = CodeMap::new(
            0x20,
            0x20,
            vec![
                piece(0, 0, 8),
                piece(8, 0x18, 8),
                piece(0x10, 0x10, 8),
                piece(0x18, 8, 8),
            ],
        )
        .unwrap();
        let parts = rebuild_frames(&records, &map);
        // (Old: the record starting last at or before, still holding it.)
        let old_found = |at: u32| {
            (0..records.len())
                .rev()
                .find(|&k| records[k].start <= at && at - records[k].start < records[k].size)
        };
        let new_found = |at: u32| {
            parts
                .iter()
                .rev()
                .find(|p| p.start <= at && at - p.start < p.size)
                .map(|p| p.record)
        };
        for w in parts.windows(2) {
            assert!(w[0].start + w[0].size <= w[1].start, "{parts:x?}");
        }
        for at in 0..map.old_len() {
            let new = map.new_offset(at).unwrap();
            assert_eq!(new_found(new), old_found(at), "old {at:#x}, new {new:#x}");
        }
        // (Each record's own start keeps its prolog.)
        for (k, r) in records.iter().enumerate() {
            let start = map.new_offset(r.start).unwrap();
            assert!(
                parts
                    .iter()
                    .any(|p| p.record == k && p.first && p.start == start)
            );
        }
    }
}
