//! `moved::rewrite`: a PDB rewritten for its image's contents moved.
//!
//! - The address map: points, ends, and functions' code maps.
//! - testdata's x64 PDBs with every function's code moved in two pieces
//!   (the second after 16 inserted bytes), and each function twice as far
//!   from its section's start as it was (functions whose procedures or
//!   line tables overlap, as one): every line entry is at its
//!   moved address, with its line; each procedure is its code's new length
//!   long; and the publics' address map is sorted by the new addresses.
//!   (The raise crate's tests check whole pieces moved, against real
//!   lowered images.)

use std::path::PathBuf;

use turbonop_codeview::symbols::Symbol;
use turbonop_pdb::Pdb;
use turbonop_pdb_write::moved::{AddressMap, MovedImage, Stretch, rewrite};

fn read(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn points_ends_and_functions_map() {
    let map = AddressMap::new(vec![
        Stretch {
            old: 0x1000,
            new: 0x1000,
            old_len: 0x10,
            new_len: 0x10,
        },
        Stretch {
            old: 0x1010,
            new: 0x1020,
            old_len: 0x10,
            new_len: 0x10,
        },
        // (Joined with the one before: the same distance.)
        Stretch {
            old: 0x1020,
            new: 0x1030,
            old_len: 0x8,
            new_len: 0x8,
        },
        // A table made again, longer.
        Stretch {
            old: 0x2000,
            new: 0x3000,
            old_len: 0x20,
            new_len: 0x30,
        },
    ])
    .unwrap();
    assert_eq!(map.stretches().len(), 3);
    assert_eq!(map.point(0x400), 0x400); // the headers
    assert_eq!(map.point(0x1008), 0x1008);
    assert_eq!(map.point(0x1010), 0x1020);
    assert_eq!(map.point(0x1027), 0x1037);
    assert_eq!(map.point(0x1028), 0x1038); // an end
    assert_eq!(map.point(0x1ff0), 0x2ff0); // padding before the table
    assert_eq!(map.point(0x2010), 0x3010);
    assert_eq!(map.end(0x2020), 0x3030);
    assert_eq!(map.range(0x2000, 0x20), (0x3000, 0x30));
    assert_eq!(map.end(0x1010), 0x1010);
    assert_eq!(map.range(0x1008, 0x10), (0x1008, 0x20));
    // A function across the first two: in two pieces, 16 bytes inserted.
    let f = map.function(0x1000, 0x20).unwrap();
    assert_eq!(f.new, 0x1000);
    let m = f.map.unwrap();
    assert_eq!((m.old_len(), m.new_len()), (0x20, 0x30));
    assert_eq!(m.new_offset(0x10), Some(0x20));
    // One inside a stretch: moved whole.
    assert_eq!(map.function(0x1012, 4).unwrap().map, None);
    assert_eq!(map.function(0x1012, 4).unwrap().new, 0x1022);
    // Code partly in no stretch, or in one that changed length.
    assert!(map.function(0x1020, 0x10).is_err());
    assert!(map.function(0x2000, 4).is_err());
    assert!(
        AddressMap::new(vec![
            Stretch {
                old: 0,
                new: 0,
                old_len: 8,
                new_len: 8
            },
            Stretch {
                old: 4,
                new: 4,
                old_len: 8,
                new_len: 8
            },
        ])
        .is_err()
    );
}

/// The code `pdb` describes: its procedures' and its line tables' ranges
/// (old RVA, length), joined where they overlap, sorted.
fn code(pdb: &Pdb<'_>, sections: &[(u32, u32, [u8; 8])]) -> Vec<(u32, u32)> {
    let dbi = pdb.dbi().unwrap();
    let mut ranges = Vec::new();
    for m in dbi.modules() {
        let Ok(Some(s)) = pdb.module_stream(m) else {
            continue;
        };
        for r in s.symbols() {
            if let Ok(Symbol::Procedure {
                segment,
                offset,
                len,
                ..
            }) = r.parse()
                && segment != 0
                && let Some(rva) = pdb.rva(sections, segment, offset)
            {
                ranges.push((rva, rva + len));
            }
        }
        for b in s.line_blocks() {
            if let Some(rva) = pdb.rva(sections, b.segment, b.offset) {
                ranges.push((rva, rva + b.code_size));
            }
        }
    }
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (s, e) in ranges {
        match out.last_mut() {
            Some(last) if s < last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out.into_iter().map(|(s, e)| (s, e - s)).collect()
}

/// Each function in two pieces, 16 bytes between them, each twice as far
/// from its section's start (what no function holds moves as the
/// [`AddressMap`] says of addresses in no stretch).
fn split(sections: &[(u32, u32, [u8; 8])], code: &[(u32, u32)]) -> AddressMap {
    let mut stretches = Vec::new();
    let new_of = |rva: u32| -> u32 {
        let s = sections.iter().rfind(|s| s.0 <= rva).unwrap();
        s.0 + 2 * (rva - s.0)
    };
    for &(rva, len) in code {
        let half = len / 2;
        let new = new_of(rva);
        if half == 0 {
            stretches.push(Stretch {
                old: rva,
                new,
                old_len: len,
                new_len: len,
            });
        } else {
            stretches.push(Stretch {
                old: rva,
                new,
                old_len: half,
                new_len: half,
            });
            stretches.push(Stretch {
                old: rva + half,
                new: new + half + 16,
                old_len: len - half,
                new_len: len - half,
            });
        }
    }
    AddressMap::new(stretches).unwrap()
}

#[test]
fn functions_moved_in_pieces_keep_their_lines() {
    // (fixup-x64-ltcg.pdb has `S_DEFRANGE_GLOBALSYM_ON_ENTRY`, which
    // `rebuild` refuses to move in pieces: see the test after.)
    for name in ["fixup/fixup-x64.pdb", "raise-image/image.pdb"] {
        let old = read(name);
        let pdb = Pdb::parse(&old).unwrap();
        let sections = pdb.sections().unwrap();
        let map = split(&sections, &code(&pdb, &sections));
        // The section headers, as they were (the test reads offsets past
        // their ends, as the new code is longer).
        let dbi = pdb.dbi().unwrap();
        let headers = pdb
            .msf()
            .stream(
                dbi.debug_stream(turbonop_pdb::dbi::dbg_stream::SECTION_HEADERS)
                    .unwrap(),
            )
            .unwrap()
            .into_owned();
        let out = rewrite(
            &old,
            &MovedImage {
                map: &map,
                section_headers: &headers,
                guid: [7; 16],
                age: 1,
                fixups: None,
                functions: &[],
                contributions: &[],
                changed: &[],
                thunks: None,
            },
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(
            out.functions_rebuilt > 50,
            "{name}: {}",
            out.functions_rebuilt
        );
        let new = Pdb::parse(&out.pdb).unwrap();
        assert_eq!(new.info().guid(), [7; 16]);

        // Every line at its moved address, with its line.
        let (old_dbi, new_dbi) = (pdb.dbi().unwrap(), new.dbi().unwrap());
        let mut lines = 0;
        for (m, n) in old_dbi.modules().iter().zip(new_dbi.modules()) {
            let (Some(a), Some(b)) = (pdb.module_stream(m).unwrap(), new.module_stream(n).unwrap())
            else {
                continue;
            };
            for block in a.line_blocks() {
                for l in block.lines {
                    let at = block.offset + l.offset.get();
                    let rva = sections[usize::from(block.segment) - 1].0 + at;
                    let moved = map.point(rva) - sections[usize::from(block.segment) - 1].0;
                    // (What a debugger reads at the address: the last of
                    // the entries there.)
                    let expected = a.line_at(block.segment, at).map(|(_, e)| e.line());
                    let found = b.line_at(block.segment, moved).map(|(_, e)| e.line());
                    assert_eq!(found, expected, "{name}: the line at {rva:#x}");
                    lines += 1;
                }
            }
            // Each procedure its new length: 16 more if it was split (if
            // the split was in it).
            let lengths = |s: &turbonop_pdb::ModuleStream<'_>| -> Vec<u32> {
                s.symbols()
                    .filter_map(|r| match r.parse().ok()? {
                        Symbol::Procedure { len, .. } => Some(len),
                        _ => None,
                    })
                    .collect()
            };
            for (x, y) in lengths(&a).into_iter().zip(lengths(&b)) {
                assert!(y == x || y == x + 16, "{name}: {x} bytes, now {y}");
            }
        }
        assert!(lines > 200, "{name}: {lines} lines");

        // The publics' address map: sorted by the new addresses.
        let records = new.symbol_records();
        let keys: Vec<(u16, u32)> = new
            .publics()
            .unwrap()
            .address_map()
            .iter()
            .filter_map(
                |o| match turbonop_pdb::gsi::symbol_at(records, o.get())?.parse() {
                    Ok(Symbol::Public {
                        segment, offset, ..
                    }) => Some((segment, offset)),
                    _ => None,
                },
            )
            .collect();
        assert!(keys.is_sorted(), "{name}");
    }
}

/// A function `rebuild` can't move in pieces is refused, saying which.
#[test]
fn a_function_rebuild_refuses_is_refused() {
    let old = read("fixup/fixup-x64-ltcg.pdb");
    let pdb = Pdb::parse(&old).unwrap();
    let sections = pdb.sections().unwrap();
    let map = split(&sections, &code(&pdb, &sections));
    let dbi = pdb.dbi().unwrap();
    let headers = pdb
        .msf()
        .stream(
            dbi.debug_stream(turbonop_pdb::dbi::dbg_stream::SECTION_HEADERS)
                .unwrap(),
        )
        .unwrap()
        .into_owned();
    let error = rewrite(
        &old,
        &MovedImage {
            map: &map,
            section_headers: &headers,
            guid: [0; 16],
            age: 1,
            fixups: None,
            functions: &[],
            contributions: &[],
            changed: &[],
            thunks: None,
        },
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("S_DEFRANGE_GLOBALSYM_ON_ENTRY"),
        "{error}"
    );
}
