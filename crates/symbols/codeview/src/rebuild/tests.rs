use super::*;
use crate::annotations::{self, Entry, Style, op::BA_OP_CHANGE_COLUMN_START};
use crate::c13::{LineBlock, Lines};
use crate::symbol_refs::Field;
use crate::symbols::SymbolRecord;
use crate::symbols::kind::*;

fn piece(old_start: u32, new_start: u32, len: u32) -> Piece {
    Piece {
        old_start,
        new_start,
        len,
    }
}

/// Old `[0, 10)` as A `[0, 4)` at 0, C `[6, 10)` at 4, B `[4, 6)` at 8:
/// `[0, 4) [6, 10) [4, 6)`, nothing inserted.
fn swapped() -> CodeMap {
    CodeMap::new(10, 10, vec![piece(0, 0, 4), piece(4, 8, 2), piece(6, 4, 4)]).unwrap()
}

/// Old `[0, 10)` as A `[0, 4)` at 0, a byte inserted at 4, C `[8, 10)` at
/// 5, three bytes inserted at 7, B `[4, 8)` at 10.
fn with_inserted() -> CodeMap {
    CodeMap::new(
        10,
        14,
        vec![piece(0, 0, 4), piece(4, 10, 4), piece(8, 5, 2)],
    )
    .unwrap()
}

#[test]
fn code_map_errors() {
    assert_eq!(
        CodeMap::new(10, 10, vec![piece(0, 0, 4), piece(5, 4, 5)]),
        Err(CodeMapError::NotCovered { old: 4 })
    );
    assert_eq!(
        CodeMap::new(10, 10, vec![piece(0, 0, 4), piece(4, 4, 4)]),
        Err(CodeMapError::NotCovered { old: 8 })
    );
    assert_eq!(
        CodeMap::new(4, 4, vec![piece(0, 0, 4), piece(4, 4, 0)]),
        Err(CodeMapError::EmptyPiece { old: 4 })
    );
    assert_eq!(
        CodeMap::new(10, 10, vec![piece(0, 6, 4), piece(4, 0, 6)]),
        Err(CodeMapError::EntryMoved)
    );
    assert!(matches!(
        CodeMap::new(10, 10, vec![piece(0, 0, 4), piece(4, 2, 6)]),
        Err(CodeMapError::Overlap { .. })
    ));
    assert!(matches!(
        CodeMap::new(10, 9, vec![piece(0, 0, 4), piece(4, 4, 6)]),
        Err(CodeMapError::Overlap { .. })
    ));
    assert!(matches!(
        CodeMap::new(0, 3, vec![]),
        Err(CodeMapError::Overlap { .. })
    ));
    assert!(
        CodeMap::new(
            u32::MAX,
            u32::MAX,
            vec![piece(0, 0, u32::MAX), piece(u32::MAX, 0, 2)]
        )
        .is_err()
    );
    assert!(CodeMap::new(0, 0, vec![]).unwrap().is_identity());
    assert!(
        CodeMap::new(10, 10, vec![piece(0, 0, 4), piece(4, 4, 6)])
            .unwrap()
            .is_identity()
    );
    assert!(!swapped().is_identity());
    assert_eq!(CodeMap::identity(7).pieces(), &[piece(0, 0, 7)]);
}

#[test]
fn code_map_offsets() {
    let map = with_inserted();
    assert_eq!((map.old_len(), map.new_len()), (10, 14));
    assert_eq!(map.new_offset(3), Some(3));
    assert_eq!(map.new_offset(4), Some(10));
    assert_eq!(map.new_offset(9), Some(6));
    assert_eq!(map.new_offset(10), None);
    assert_eq!(map.new_point(10), Some(14));
    assert_eq!(map.new_point(11), None);
    // An inserted byte: the byte before it, or where its jump goes.
    assert_eq!(map.old_byte(4, Inserted::Preceding), Some(3));
    assert_eq!(map.old_byte(4, Inserted::Continuing), Some(4));
    assert_eq!(map.old_byte(8, Inserted::Preceding), Some(9));
    assert_eq!(map.old_byte(8, Inserted::Continuing), None);
    assert_eq!(map.old_byte(5, Inserted::Preceding), Some(8));
    assert_eq!(map.old_byte(13, Inserted::Continuing), Some(7));
    assert_eq!(map.old_byte(14, Inserted::Preceding), None);
    for new in 0..14 {
        for rule in [Inserted::Preceding, Inserted::Continuing] {
            if let Some(old) = map.old_byte(new, rule) {
                assert!(old < 10);
            }
        }
    }
}

#[test]
fn code_map_ranges() {
    let map = with_inserted();
    // [2, 6): A's [2, 4) and the byte after it, and B's [4, 6).
    assert_eq!(
        map.new_ranges(&[(2, 6)], Inserted::Preceding),
        vec![(2, 5), (10, 12)]
    );
    // The byte after A jumps to 4, in the range.
    assert_eq!(
        map.new_ranges(&[(2, 6)], Inserted::Continuing),
        vec![(2, 5), (10, 12)]
    );
    // [4, 8): the byte after A goes on to it, but isn't its code's.
    assert_eq!(
        map.new_ranges(&[(4, 8)], Inserted::Preceding),
        vec![(10, 14)]
    );
    assert_eq!(
        map.new_ranges(&[(4, 8)], Inserted::Continuing),
        vec![(4, 5), (10, 14)]
    );
    // C, the function's last code, then bytes that go nowhere.
    assert_eq!(
        map.new_ranges(&[(8, 10)], Inserted::Preceding),
        vec![(5, 10)]
    );
    assert_eq!(
        map.new_ranges(&[(8, 10)], Inserted::Continuing),
        vec![(5, 7)]
    );
    assert_eq!(
        map.new_ranges(&[(0, 10)], Inserted::Preceding),
        vec![(0, 14)]
    );
    assert_eq!(map.new_ranges(&[], Inserted::Preceding), vec![]);
    assert_eq!(map.new_ranges(&[(3, 3)], Inserted::Preceding), vec![]);
}

fn run_triples(runs: &[NewRun]) -> Vec<(u32, u32, u32)> {
    runs.iter()
        .map(|r| (r.new_start, r.new_end, r.id))
        .collect()
}

#[test]
fn code_map_runs() {
    let runs = swapped().new_runs(&[(0, 5, 1), (5, 10, 2)]);
    assert_eq!(
        run_triples(&runs),
        vec![(0, 4, 1), (4, 8, 2), (8, 9, 1), (9, 10, 2)]
    );
    // Identity: the runs as they were.
    let runs = CodeMap::identity(10).new_runs(&[(0, 5, 1), (5, 10, 2)]);
    assert_eq!(run_triples(&runs), vec![(0, 5, 1), (5, 10, 2)]);
}

#[test]
fn normalized_ranges() {
    assert_eq!(
        normalized(vec![(5, 8), (0, 2), (2, 3), (7, 9), (4, 4)]),
        vec![(0, 3), (5, 9)]
    );
}

fn lines(code_size: u32, entries: &[(u32, u32)]) -> Lines {
    Lines {
        offset: 0x100,
        segment: 1,
        flags: 0,
        code_size,
        blocks: vec![LineBlock {
            file: 0x18,
            lines: entries.to_vec(),
            columns: Vec::new(),
        }],
    }
}

const STATEMENT: u32 = 0x8000_0000;

#[test]
fn lines_identity() {
    let old = lines(
        10,
        &[(0, STATEMENT | 5), (0, STATEMENT | 6), (6, STATEMENT | 7)],
    );
    assert_eq!(rebuild_lines(&old, &CodeMap::identity(10)).unwrap(), old);
    assert_eq!(
        rebuild_lines(&old, &CodeMap::identity(11)),
        Err(Error::Length {
            function: 10,
            map: 11
        })
    );
}

#[test]
fn lines_moved() {
    let old = lines(
        10,
        &[(0, STATEMENT | 5), (0, STATEMENT | 6), (6, STATEMENT | 7)],
    );
    let new = rebuild_lines(&old, &swapped()).unwrap();
    // [0, 4) has the group 5, 6; [6, 10) (line 7) is at 4; [4, 6) (line
    // 6) at 8, the group's last entry again.
    assert_eq!(
        new,
        lines(
            10,
            &[
                (0, STATEMENT | 5),
                (0, STATEMENT | 6),
                (4, STATEMENT | 7),
                (8, STATEMENT | 6)
            ]
        )
    );
    // Inserted bytes start no entry.
    let new = rebuild_lines(&old, &with_inserted()).unwrap();
    assert_eq!(
        new,
        lines(
            14,
            &[
                (0, STATEMENT | 5),
                (0, STATEMENT | 6),
                (5, STATEMENT | 7),
                (10, STATEMENT | 6),
                (12, STATEMENT | 7)
            ]
        )
    );
}

#[test]
fn lines_hidden() {
    // Code before the first entry, moved after other code.
    let old = lines(10, &[(2, STATEMENT | 5)]);
    let map = CodeMap::new(10, 10, vec![piece(0, 0, 1), piece(1, 9, 1), piece(2, 1, 8)]).unwrap();
    let new = rebuild_lines(&old, &map).unwrap();
    assert_eq!(
        new,
        lines(10, &[(1, STATEMENT | 5), (9, STATEMENT | HIDDEN_LINE)])
    );
}

#[test]
fn lines_columns_and_files() {
    let mut old = lines(8, &[(0, STATEMENT | 5)]);
    old.flags = crate::lines::CV_LINES_HAVE_COLUMNS;
    old.blocks[0].columns = vec![(3, 9)];
    old.blocks.push(LineBlock {
        file: 0x30,
        lines: vec![(4, STATEMENT | 40)],
        columns: vec![(1, 2)],
    });
    let map = CodeMap::new(8, 8, vec![piece(0, 0, 2), piece(2, 6, 2), piece(4, 2, 4)]).unwrap();
    let new = rebuild_lines(&old, &map).unwrap();
    assert_eq!(new.blocks.len(), 3);
    assert_eq!(new.blocks[0].lines, vec![(0, STATEMENT | 5)]);
    assert_eq!(new.blocks[0].columns, vec![(3, 9)]);
    assert_eq!((new.blocks[1].file, new.blocks[1].lines[0].0), (0x30, 2));
    assert_eq!(new.blocks[1].columns, vec![(1, 2)]);
    assert_eq!((new.blocks[2].file, new.blocks[2].lines[0].0), (0x18, 6));
    // Columns that don't match the lines.
    old.blocks[1].columns.clear();
    assert!(matches!(
        rebuild_lines(&old, &map),
        Err(Error::Malformed { .. })
    ));
}

fn entry(start: u32, end: u32, line: i32, file: Option<u32>) -> Entry {
    Entry {
        start,
        end,
        line,
        file,
    }
}

/// Entries with code, the inlinee's own file (0x18) as no change.
fn comparable(entries: &[Entry]) -> Vec<Entry> {
    entries
        .iter()
        .filter(|e| e.start < e.end)
        .map(|e| Entry {
            file: e.file.filter(|&f| f != 0x18),
            ..*e
        })
        .collect()
}

#[test]
fn annotations_round_trip() {
    let cases = [
        vec![entry(0, 4, 1, None), entry(4, 9, 2, None)],
        vec![
            entry(3, 4, -1, None),
            entry(10, 0x40, 100, None),
            entry(0x40, 0x41, 0, None),
        ],
        vec![
            entry(0, 2, 0, None),
            entry(2, 6, 3, Some(0x30)),
            entry(8, 9, 4, None),
            entry(0x1000, 0x2000, -7, Some(0x48)),
        ],
        vec![
            entry(0, 0, 0, None),
            entry(5, 5, 1, None),
            entry(5, 9, 2, None),
        ],
    ];
    for style in [Style::Msvc, Style::Llvm] {
        for entries in &cases {
            let mut bytes = Vec::new();
            annotations::encode(entries, style, Some(0x18), &mut bytes).unwrap();
            let decoded = annotations::entries(&bytes).unwrap();
            assert_eq!(
                comparable(&decoded.entries),
                comparable(entries),
                "{style:?} {entries:?}"
            );
            let mut again = Vec::new();
            annotations::encode(&decoded.entries, style, Some(0x18), &mut again).unwrap();
            assert_eq!(again, bytes, "{style:?} {entries:?}");
        }
    }
}

#[test]
fn annotations_errors() {
    let mut out = Vec::new();
    assert_eq!(
        annotations::encode(&[entry(4, 2, 0, None)], Style::Msvc, None, &mut out),
        Err(annotations::EntriesError::Unordered)
    );
    assert_eq!(
        annotations::encode(
            &[entry(0, 4, 0, None), entry(2, 6, 0, None)],
            Style::Msvc,
            None,
            &mut out
        ),
        Err(annotations::EntriesError::Unordered)
    );
    assert_eq!(
        annotations::encode(
            &[entry(0, 4, 0, Some(0x30)), entry(4, 6, 0, None)],
            Style::Msvc,
            None,
            &mut out
        ),
        Err(annotations::EntriesError::InlineeFile)
    );
    // Columns aren't interpreted.
    assert_eq!(
        annotations::entries(&[BA_OP_CHANGE_COLUMN_START as u8, 1]),
        Err(annotations::EntriesError::Unsupported(
            BA_OP_CHANGE_COLUMN_START
        ))
    );
    assert_eq!(
        annotations::entries(&[0xFF]),
        Err(annotations::EntriesError::Malformed)
    );
}

/// A procedure record's body: length `len`, debug start and end, at
/// `base`.
fn procedure(len: u32, debug: (u32, u32), base: u32) -> Vec<u8> {
    let mut b = Vec::new();
    for v in [0u32, 0, 0, len, debug.0, debug.1, 0x1000, base] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&1u16.to_le_bytes());
    b.push(0);
    b.extend_from_slice(b"f\0");
    b
}

fn block(start: u32, len: u32) -> Vec<u8> {
    let mut b = Vec::new();
    for v in [0u32, 0, len, start] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&1u16.to_le_bytes());
    b.push(0);
    b
}

/// An `S_DEFRANGE_REGISTER` of `len` bytes at `start`, with `gaps`.
fn def_range(start: u32, len: u16, gaps: &[(u16, u16)]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&17u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&start.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&len.to_le_bytes());
    for &(at, n) in gaps {
        b.extend_from_slice(&at.to_le_bytes());
        b.extend_from_slice(&n.to_le_bytes());
    }
    b
}

/// A def-range record's code, from its body (`S_DEFRANGE_REGISTER`'s).
fn def_range_bytes(body: &[u8], base: u32) -> Vec<u32> {
    let u16_at = |at: usize| u32::from(u16::from_le_bytes([body[at], body[at + 1]]));
    let start = u32::from_le_bytes([body[4], body[5], body[6], body[7]]) - base;
    let len = u16_at(10);
    let mut code: Vec<u32> = (start..start + len).collect();
    for g in body[12..].chunks(4) {
        let at = start + u32::from(u16::from_le_bytes([g[0], g[1]]));
        let n = u32::from(u16::from_le_bytes([g[2], g[3]]));
        code.retain(|&o| o < at || o >= at + n);
    }
    code
}

fn def_range_len(body: &[u8]) -> u32 {
    u32::from(u16::from_le_bytes([body[10], body[11]]))
}

/// Every address field in the function's code.
struct InCode;

impl FunctionContext for InCode {
    fn in_code(&self, _: usize, _: Field) -> bool {
        true
    }

    fn inlinee_file(&self, _: u32) -> Option<u32> {
        Some(0x18)
    }
}

/// No address field in the function's code.
struct NotInCode;

impl FunctionContext for NotInCode {
    fn in_code(&self, _: usize, _: Field) -> bool {
        false
    }

    fn inlinee_file(&self, _: u32) -> Option<u32> {
        None
    }
}

fn record(kind: u16, data: &[u8]) -> SymbolRecord<'_> {
    SymbolRecord {
        offset: 0,
        kind,
        data,
    }
}

const BASE: u32 = 0x40;

fn u32_at(body: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]])
}

#[test]
fn function_identity_and_procedure() {
    let p = procedure(10, (1, 9), BASE);
    let b = block(BASE + 2, 4);
    let d = def_range(BASE + 1, 6, &[(2, 1)]);
    let records = [
        record(S_GPROC32_ID, &p),
        record(S_BLOCK32, &b),
        record(S_DEFRANGE_REGISTER, &d),
        record(S_END, &[]),
        record(S_PROC_ID_END, &[]),
    ];
    assert_eq!(function_end(&records, 0), Some(5));
    assert_eq!(function_end(&records[..4], 0), None);
    let same = rebuild_function(&records, &CodeMap::identity(10), &InCode).unwrap();
    assert!(same.widenings.is_empty());
    for (r, n) in records.iter().zip(&same.records) {
        assert_eq!((r.kind, r.data), (n.kind, &*n.body));
    }
    let moved = rebuild_function(&records, &swapped(), &InCode).unwrap();
    let body = &moved.records[0].body;
    // Length, debug start (1, in A), debug end (9, in C, at 4..8).
    assert_eq!(
        (u32_at(body, 12), u32_at(body, 16), u32_at(body, 20)),
        (10, 1, 7)
    );
    // Errors: not a procedure, a length that isn't the map's.
    assert_eq!(
        rebuild_function(&records[1..], &swapped(), &InCode),
        Err(Error::NotAFunction { record: 0 })
    );
    assert!(matches!(
        rebuild_function(&records, &CodeMap::identity(11), &InCode),
        Err(Error::Length { .. })
    ));
}

#[test]
fn block_widened() {
    let p = procedure(10, (0, 10), BASE);
    let b = block(BASE + 2, 4);
    let records = [
        record(S_GPROC32, &p),
        record(S_BLOCK32, &b),
        record(S_END, &[]),
        record(S_END, &[]),
    ];
    let moved = rebuild_function(&records, &swapped(), &InCode).unwrap();
    // [2, 6): [2, 4) at 2, [4, 6) at 8.
    assert_eq!(
        moved.widenings,
        vec![Widening {
            record: 1,
            old: (2, 6),
            pieces: vec![(2, 4), (8, 10)],
            new: (2, 10),
        }]
    );
    let body = &moved.records[1].body;
    assert_eq!((u32_at(body, 8), u32_at(body, 12)), (8, BASE + 2));
    // A block that reaches past the function.
    let b = block(BASE + 8, 4);
    let records = [
        record(S_GPROC32, &p),
        record(S_BLOCK32, &b),
        record(S_END, &[]),
        record(S_END, &[]),
    ];
    assert!(matches!(
        rebuild_function(&records, &swapped(), &InCode),
        Err(Error::Outside { record: 1, .. })
    ));
    // A block not in the function's code (by the context) is kept.
    let kept = rebuild_function(&records, &swapped(), &NotInCode).unwrap();
    assert_eq!(&*kept.records[1].body, &b[..]);
}

fn def_ranges<'r>(records: &'r [RebuiltRecord<'_>]) -> Vec<&'r RebuiltRecord<'r>> {
    records
        .iter()
        .filter(|r| r.kind == S_DEFRANGE_REGISTER)
        .collect()
}

fn def_ranges_code(ranges: &[&RebuiltRecord<'_>]) -> Vec<u32> {
    let mut code: Vec<u32> = ranges
        .iter()
        .flat_map(|r| def_range_bytes(&r.body, BASE))
        .collect();
    code.sort_unstable();
    code
}

#[test]
fn def_range_moved() {
    let p = procedure(10, (0, 10), BASE);
    // [1, 7) but its gap at [3, 4).
    let d = def_range(BASE + 1, 6, &[(2, 1)]);
    let records = [
        record(S_GPROC32, &p),
        record(S_DEFRANGE_REGISTER, &d),
        record(S_END, &[]),
    ];
    let moved = rebuild_function(&records, &swapped(), &InCode).unwrap();
    let ranges = def_ranges(&moved.records);
    // Old 1, 2 at 1, 2; 4, 5 at 8, 9; 6 at 4.
    assert_eq!(def_ranges_code(&ranges), vec![1, 2, 4, 8, 9]);
    assert!(ranges.iter().all(|r| r.source == 1));
}

#[test]
fn def_range_split_long() {
    // A function of 0x20000 bytes: [0, 0x80) stays, 0xF000 bytes are
    // inserted after it, and the rest follows. A def-range of [0, 0x100)
    // now covers [0, 0xF100): the inserted bytes go on to its code.
    let len = 0x20000;
    let map = CodeMap::new(
        len,
        len + 0xF000,
        vec![piece(0, 0, 0x80), piece(0x80, 0xF080, len - 0x80)],
    )
    .unwrap();
    let p = procedure(len, (0, len), BASE);
    let d = def_range(BASE, 0x100, &[]);
    let records = [
        record(S_GPROC32, &p),
        record(S_DEFRANGE_REGISTER, &d),
        record(S_END, &[]),
    ];
    let moved = rebuild_function(&records, &map, &InCode).unwrap();
    let ranges = def_ranges(&moved.records);
    assert_eq!(ranges.len(), 2);
    assert_eq!(def_ranges_code(&ranges), (0..0xF100).collect::<Vec<u32>>());
    for r in &ranges {
        assert!(def_range_len(&r.body) <= MAX_DEF_RANGE);
        assert_eq!(r.source, 1);
    }
}

#[test]
fn def_range_split_gaps() {
    // A function of 0x10000 bytes in one-byte pieces: old [0, 0x8000) at
    // the even offsets, the rest at the odd. A def-range of [0, 0x7FFF) is
    // then 0x7FFF one-byte ranges: more gaps than a record holds.
    let len = 0x10000u32;
    let half = len / 2;
    let pieces = (0..len)
        .map(|old| {
            let new = if old < half {
                2 * old
            } else {
                2 * (old - half) + 1
            };
            piece(old, new, 1)
        })
        .collect();
    let map = CodeMap::new(len, len, pieces).unwrap();
    let p = procedure(len, (0, len), BASE);
    let d = def_range(BASE, (half - 1) as u16, &[]);
    let records = [
        record(S_GPROC32, &p),
        record(S_DEFRANGE_REGISTER, &d),
        record(S_END, &[]),
    ];
    let moved = rebuild_function(&records, &map, &InCode).unwrap();
    let ranges = def_ranges(&moved.records);
    assert!(ranges.len() > 2, "{}", ranges.len());
    assert_eq!(
        def_ranges_code(&ranges),
        (0..half - 1).map(|o| 2 * o).collect::<Vec<u32>>()
    );
    for r in &ranges {
        assert!(2 + r.body.len() <= crate::write::MAX_RECORD_LEN);
        assert!(def_range_len(&r.body) <= MAX_DEF_RANGE);
    }
}

#[test]
fn inline_site_moved() {
    let p = procedure(10, (0, 10), BASE);
    let mut annotations = Vec::new();
    annotations::encode(
        &[entry(0, 5, 1, None), entry(5, 10, 2, None)],
        Style::Msvc,
        None,
        &mut annotations,
    )
    .unwrap();
    let mut site = Vec::new();
    for v in [0u32, 0, 0x2000] {
        site.extend_from_slice(&v.to_le_bytes());
    }
    site.extend_from_slice(&annotations);
    let records = [
        record(S_GPROC32_ID, &p),
        record(S_INLINESITE, &site),
        record(S_INLINESITE_END, &[]),
        record(S_PROC_ID_END, &[]),
    ];
    let same = rebuild_function(&records, &CodeMap::identity(10), &InCode).unwrap();
    assert_eq!(&*same.records[1].body, &site[..]);
    let moved = rebuild_function(&records, &swapped(), &InCode).unwrap();
    let got = annotations::entries(&moved.records[1].body[12..]).unwrap();
    assert_eq!(
        comparable(&got.entries),
        vec![
            entry(0, 4, 1, None),
            entry(4, 8, 2, None),
            entry(8, 9, 1, None),
            entry(9, 10, 2, None)
        ]
    );
}

#[test]
fn unsupported_kinds() {
    let p = procedure(10, (0, 10), BASE);
    // S_SEPCODE: parent, end, length, flags, offset, parent offset,
    // section, parent section.
    let mut sep = Vec::new();
    for v in [0u32, 0, 2, 0, BASE + 2, BASE] {
        sep.extend_from_slice(&v.to_le_bytes());
    }
    sep.extend_from_slice(&[1, 0, 1, 0]);
    let records = [
        record(S_GPROC32, &p),
        record(S_SEPCODE, &sep),
        record(S_END, &[]),
        record(S_END, &[]),
    ];
    assert!(matches!(
        rebuild_function(&records, &swapped(), &InCode),
        Err(Error::Unsupported { record: 1, .. })
    ));
    // The identity keeps it.
    let same = rebuild_function(&records, &CodeMap::identity(10), &InCode).unwrap();
    assert_eq!(&*same.records[1].body, &sep[..]);
}

/// A xorshift generator.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

/// A random map of code `len` bytes long.
fn random_map(random: &mut Random, len: u32) -> CodeMap {
    if len == 0 {
        return CodeMap::identity(0);
    }
    let mut cuts: Vec<u32> = (0..random.below(6))
        .map(|_| random.below(u64::from(len)) as u32)
        .filter(|&c| c > 0)
        .collect();
    cuts.push(0);
    cuts.push(len);
    cuts.sort_unstable();
    cuts.dedup();
    let mut order: Vec<(u32, u32)> = cuts.windows(2).map(|w| (w[0], w[1])).collect();
    let tail = &mut order[1..];
    for i in (1..tail.len()).rev() {
        let j = random.below(i as u64 + 1) as usize;
        tail.swap(i, j);
    }
    let mut at = 0;
    let mut pieces = Vec::new();
    for (s, e) in order {
        pieces.push(piece(s, at, e - s));
        at += e - s + random.below(3) as u32;
    }
    CodeMap::new(len, at, pieces).unwrap()
}

#[test]
fn hostile_records() {
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let kinds = [
        S_INLINESITE,
        S_INLINESITE2,
        S_BLOCK32,
        S_DEFRANGE_REGISTER,
        S_DEFRANGE_REGISTER_REL_INDIR,
        S_DEFRANGE_FRAMEPOINTER_REL,
        S_LABEL32,
        S_CALLSITEINFO,
        S_HEAPALLOCSITE,
        S_SEPCODE,
        S_FRAMEPROC,
        S_LOCAL,
        0x9999,
    ];
    for _ in 0..4000 {
        let len = random.below(64) as u32;
        let p = procedure(
            len,
            (random.below(80) as u32, random.below(80) as u32),
            BASE,
        );
        let mut bodies = Vec::new();
        for _ in 0..random.below(5) {
            let n = random.below(40) as usize;
            let mut body: Vec<u8> = (0..n).map(|_| random.next() as u8).collect();
            // Addresses near the function, often.
            if n >= 16 && random.below(2) == 0 {
                let at = 4 * random.below(n as u64 / 4 - 1) as usize;
                let v = BASE + random.below(70) as u32;
                body[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
            bodies.push((kinds[random.below(kinds.len() as u64) as usize], body));
        }
        let mut records = vec![record(S_GPROC32, &p)];
        records.extend(bodies.iter().map(|(k, b)| record(*k, b)));
        records.push(record(S_END, &[]));
        let map = random_map(&mut random, len);
        let _ = rebuild_function(&records, &map, &InCode);
        let _ = rebuild_function(&records, &CodeMap::identity(len), &InCode);
        // Annotations and line tables of random bytes.
        let bytes: Vec<u8> = (0..random.below(24)).map(|_| random.next() as u8).collect();
        if let Ok(e) = annotations::entries(&bytes) {
            let mut out = Vec::new();
            let _ = annotations::encode(&e.entries, e.style(), None, &mut out);
        }
        let n = random.below(5) as usize;
        let entries: Vec<(u32, u32)> = (0..n)
            .map(|_| (random.below(80) as u32, random.next() as u32))
            .collect();
        let _ = rebuild_lines(&lines(len, &entries), &map);
    }
}

#[test]
fn debug_s_not_found() {
    let section = crate::c13::CV_SIGNATURE_C13.to_le_bytes();
    let map = CodeMap::identity(4);
    let functions = [MovedFunction {
        procedure: 4,
        lines: None,
        map: &map,
    }];
    assert_eq!(
        rebuild_debug_s(&section, &functions, |_| true, |_| None),
        Err(Error::NotFound { at: 4 })
    );
    let rebuilt = rebuild_debug_s(&section, &[], |_| true, |_| None).unwrap();
    assert_eq!(rebuilt.bytes, section);
    assert!(rebuild_debug_s(&[1, 2, 3], &[], |_| true, |_| None).is_err());
    assert_eq!(
        rebuild_symbols(&[], 4, 4, &functions, |_| true, |_| None),
        Err(Error::NotFound { at: 4 })
    );
}

#[test]
fn frame_register_kept() {
    // MSVC's ARM64 funclets: S_FRAMEREG, a register (74), no address.
    let p = procedure(10, (0, 10), BASE);
    let frame_register = 74u32.to_le_bytes();
    let records = [
        record(S_GPROC32, &p),
        record(S_FRAMEREG, &frame_register),
        record(S_END, &[]),
    ];
    let moved = rebuild_function(&records, &swapped(), &InCode).unwrap();
    assert_eq!(&*moved.records[1].body, &frame_register[..]);
}

/// A def-range at the end of a function 4 GB long, whose gap's offset
/// reaches past 2^32: its code ends where the function's does, without
/// overflow.
#[test]
fn def_range_gap_past_the_address_space() {
    let len = u32::MAX;
    let p = procedure(len, (0, len), 0);
    let d = def_range(len - 0x100, 0x100, &[(0xFFFF, 0xFFFF)]);
    let records = [
        record(S_GPROC32, &p),
        record(S_DEFRANGE_REGISTER, &d),
        record(S_END, &[]),
    ];
    let same = rebuild_function(&records, &CodeMap::identity(len), &InCode).unwrap();
    assert_eq!(&*same.records[1].body, &d[..]);
}
