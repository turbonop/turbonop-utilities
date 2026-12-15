//! Layer 3: testdata's COFF objects raised to functions of blocks and
//! lowered, in their original order to the same bytes, and shuffled to
//! code that decodes to the same instructions and edges.

use std::path::{Path, PathBuf};

use turbonop_isa::{Label, SectionId};
use turbonop_raise::function;
use turbonop_raise::function::{
    Block, DebugRecords, Function, Placement, Terminator, movable_units, shuffle_placed,
};

use crate::check;
use turbonop_raise::{RaiseError, coff};

fn walk(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        for e in std::fs::read_dir(path).unwrap().flatten() {
            walk(&e.path(), out);
        }
    } else if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("obj") || e.eq_ignore_ascii_case("lib"))
    {
        out.push(path.to_path_buf());
    }
}

/// Every object and library member under testdata that raises.
pub(crate) fn objects() -> Vec<(String, Vec<u8>)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    let mut paths = Vec::new();
    walk(&root, &mut paths);
    paths.sort();
    let mut out = Vec::new();
    for path in &paths {
        let data = std::fs::read(path).unwrap();
        if turbonop_archive::Archive::is_archive(&data) {
            let Ok(a) = turbonop_archive::Archive::parse(&data) else {
                continue;
            };
            for m in a.files() {
                let name = format!("{} ({})", path.display(), String::from_utf8_lossy(&m.name));
                out.push((name, m.data.to_vec()));
            }
        } else {
            out.push((path.display().to_string(), data));
        }
    }
    out.retain(|(_, d)| {
        !matches!(
            coff::raise(d),
            Err(RaiseError::Opaque(_) | RaiseError::Read(_))
        )
    });
    out
}

/// Lowered in the original order, every object is the same bytes.
#[test]
fn identity_is_byte_identical() {
    let (mut count, mut functions, mut blocks, mut pinned) = (0, 0, 0, 0);
    for (name, data) in objects() {
        let fm =
            function::raise(coff::raise(&data).unwrap()).unwrap_or_else(|e| panic!("{name}: {e}"));
        count += 1;
        functions += fm.functions.len();
        blocks += fm.functions.iter().map(|f| f.blocks.len()).sum::<usize>();
        pinned += fm
            .functions
            .iter()
            .filter(|f| !f.regions.is_empty())
            .count();
        // (The module with its labels, as raised to functions.)
        let same = coff::lower(&fm.module).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(
            same == data,
            "{name}: the module with blocks' labels differs"
        );
        let lowered = fm
            .lower(&fm.identity())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        for (a, b) in lowered.module.sections.iter().zip(&fm.module.sections) {
            assert!(
                a.contents == b.contents,
                "{name}: {}: code differs",
                String::from_utf8_lossy(&a.name)
            );
        }
        let out = coff::lower(&lowered.module).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(out == data, "{name}: lowered in order, differs");
    }
    eprintln!("{count} objects, {functions} functions, {blocks} blocks, {pinned} pinned");
    assert!(count > 400);
    assert!(functions > 1000);
}

/// Every function in testdata shuffled with several seeds: the code
/// decodes to the same instructions and edges ([`check`]).
#[test]
fn shuffled_decode_the_same() {
    let objects = objects();
    let results = turbonop_par::map_balanced(&objects, 1, |(name, data)| {
        check::check(data, &[1, 2, 3]).map_err(|e| format!("{name}: {e}"))
    });
    let mut total = check::Stats::default();
    let mut failures = Vec::new();
    for r in results {
        match r {
            Ok(s) => total.add(&s),
            Err(e) => failures.push(e),
        }
    }
    eprintln!("{total:?}");
    for f in failures.iter().take(20) {
        eprintln!("{f}");
    }
    assert!(failures.is_empty(), "{} failed", failures.len());
    assert!(total.moved > 1000);
    assert!(total.jumps > 1000);
}

/// A short `je` whose target moves out of its reach widens to the long
/// form: an x64 function, `je T; ret; T: ret; nop × 126; ret`, its blocks
/// placed `je`, the nops, the first `ret`, `T`.
#[test]
fn a_branch_out_of_reach_widens() {
    use turbonop_coff::section_characteristics as scn;
    use turbonop_coff::{Machine, StorageClass, symbol_type};
    use turbonop_coff_object::{Format, Object, Section, SectionData, SectionNumber, Symbol};
    use turbonop_isa_code::{Arch, Flow, sweep};

    let mut text = vec![0x74, 0x01, 0xC3, 0xC3];
    text.extend([0x90; 126]);
    text.push(0xC3);
    let mut object = Object::new(Format::Regular, Machine::AMD64);
    let flags = scn::CNT_CODE | scn::MEM_EXECUTE | scn::MEM_READ | 0x0050_0000;
    object.sections.push(Section::new(
        &b".text"[..],
        flags,
        SectionData::Bytes(text.into()),
    ));
    object.symbols.push(Symbol::new(
        &b"f"[..],
        0,
        SectionNumber::Section(turbonop_coff_object::SectionId(0)),
        symbol_type::FUNCTION,
        StorageClass::EXTERNAL,
    ));
    let data = object.write().unwrap();
    let fm = function::raise(coff::raise(&data).unwrap()).unwrap();
    let f = &fm.functions[0];
    assert_eq!(f.blocks.len(), 4, "{:?}", f.blocks);
    let lowered = fm.lower(&[vec![0, 3, 1, 2]]).unwrap();
    let out = coff::lower(&lowered.module).unwrap();
    let text = &coff::raise(&out).unwrap();
    let turbonop_raise::SectionFormat::Coff(format) = &text.sections[0].format else {
        unreachable!()
    };
    let (flows, _) = sweep(Arch::X64, &format.bytes, 0);
    // je (long) to T; jmp (short) to the ret; the nops and their ret; the
    // ret; T.
    assert_eq!((flows[0].flow, flows[0].len), (Flow::Branch, 6));
    assert_eq!((flows[1].flow, flows[1].len), (Flow::Jump, 2));
    let t = format.bytes.len() as u64 - 1;
    assert_eq!(flows[0].target, Some(t));
    assert_eq!(flows[1].target, Some(t - 1));
    assert_eq!(format.bytes.len(), 131 + 4 + 2);
    assert!(check::check(&data, &[1, 2, 3, 4]).is_ok());
}

// Orders that move something (`function::shuffle_placed`,
// `function::movable_units`).

/// A function of `blocks` blocks, each its own unit.
fn of_blocks(blocks: u32) -> Function {
    Function {
        section: SectionId(0),
        symbols: Vec::new(),
        entry: Label(0),
        end: Label(blocks),
        items: 0..blocks as usize,
        blocks: (0..blocks)
            .map(|b| Block {
                label: Label(b),
                items: b as usize..b as usize + 1,
                terminator: Terminator::Branch,
                successors: Vec::new(),
                fall_through: None,
                region: None,
                data: Vec::new(),
            })
            .collect(),
        regions: Vec::new(),
        unwind: None,
        debug: DebugRecords::default(),
    }
}

/// A function with 2 or more units that may move never gets its
/// original order back, whatever the seed; with fewer, it always does.
#[test]
fn a_function_that_can_reorder_always_does() {
    for blocks in 1..7u32 {
        let f = of_blocks(blocks);
        let p = Placement::default();
        let movable = movable_units(&f, &p);
        assert_eq!(movable, blocks.saturating_sub(1) as usize);
        for seed in 0..500u64 {
            let order = shuffle_placed(&f, &p, seed);
            assert_eq!(order[0], 0);
            let mut sorted = order.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, f.identity());
            assert_eq!(
                order == f.identity(),
                movable < 2,
                "{blocks} blocks, seed {seed}"
            );
        }
    }
    // Glued blocks make one unit; the last block is out of the draw.
    let f = of_blocks(4);
    let p = Placement {
        glued: vec![false, true, false, false],
        last: Some(3),
    };
    assert_eq!(movable_units(&f, &p), 1);
    assert!((0..100).all(|s| shuffle_placed(&f, &p, s) == f.identity()));
}
