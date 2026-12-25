//! What each byte of the bitcode fixtures (testdata/llvm-bitcode) is for:
//! every byte once, and each block's share what llvm-bcanalyzer's dump of
//! it says.

use turbonop_global_alloc as _;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use turbonop_llvm_module::layout::{
    Part, RegionKind, Table, What, layout, objects, owners, regions,
};
use turbonop_llvm_module::{Bitcode, ConstantKind, ValueRef};

const FIXTURES: &[&str] = &[
    "kinds.bc",
    "shapes-linux.bc",
    "shapes-windows.bc",
    "kinds-thin.bc",
    "every.bc",
    "embed-darwin.bc",
    "multi.bc",
];

fn read(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/llvm-bitcode")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn sum(parts: &[Part], keep: impl Fn(&What) -> bool) -> u64 {
    let of = parts.iter().filter(|p| keep(&p.what));
    of.map(|p| p.end - p.start).sum()
}

#[test]
fn every_byte_is_one_parts() {
    for name in FIXTURES {
        let data = read(name);
        let bitcode = Bitcode::parse(&data).unwrap();
        let parts = layout(&bitcode);
        let mut at = 0;
        for p in &parts {
            assert_eq!(p.start, at, "{name}");
            assert!(p.end > p.start, "{name}");
            at = p.end;
        }
        assert_eq!(at, data.len() as u64, "{name}");
        assert_eq!(
            sum(&parts, |w| *w == What::Table(Table::Unknown)),
            0,
            "{name}"
        );
        // Every body, and every global object's record, is a part.
        for (i, m) in (0u32..).zip(&bitcode.modules) {
            let of = |keep: &dyn Fn(&What) -> Option<u32>| -> BTreeSet<u32> {
                let mine = parts.iter().filter(|p| p.module == i);
                mine.filter_map(|p| keep(&p.what)).collect()
            };
            let bodies = of(&|w| match w {
                What::Body(b) => Some(*b),
                _ => None,
            });
            assert_eq!(bodies.len(), m.bodies.len(), "{name}");
            for (b, body) in (0u32..).zip(&m.bodies) {
                let mine: Vec<Part> = parts.iter().filter(|p| p.module == i).copied().collect();
                let bytes = sum(&mine, |w| *w == What::Body(b));
                assert!(bytes.abs_diff(body.bits / 8) <= 1, "{name}: {bytes}");
            }
            let records = of(&|w| match w {
                What::Record(v) => Some(*v),
                _ => None,
            });
            let objects = m.globals.len() + m.functions.len() + m.aliases.len();
            assert_eq!(records.len(), objects, "{name}");
            let constants = of(&|w| match w {
                What::Constant(c) => Some(*c),
                _ => None,
            });
            assert_eq!(constants.len(), m.constants.len(), "{name}");
        }
    }
}

/// Each kind of block's bytes, as llvm-bcanalyzer counts them (`Block ID
/// #n (NAME): ... Total Size: <bits>`): within a byte for each block, as
/// a byte is what its first bit is for, and what starts a block, which
/// llvm-bcanalyzer counts to the block it is in (10 or 11 bits here).
#[test]
fn blocks_are_as_large_as_llvm_bcanalyzer_says() {
    let mut checked = 0;
    for name in FIXTURES {
        let data = read(name);
        let dump = String::from_utf8(read(&format!("{name}.dump.txt"))).unwrap();
        let parts = layout(&Bitcode::parse(&data).unwrap());
        // Name: how many, and their bytes.
        let mut blocks: BTreeMap<&str, (u64, f64)> = BTreeMap::new();
        let mut block = "";
        for line in dump.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("Block ID #") {
                block = rest.split(['(', ')']).nth(1).unwrap_or("");
            } else if let Some(n) = line.strip_prefix("Num Instances: ") {
                blocks.entry(block).or_default().0 = n.parse().unwrap();
            } else if let Some(rest) = line.strip_prefix("Total Size: ") {
                let bytes = rest.split('/').nth(1).unwrap().trim_end_matches('B');
                blocks.entry(block).or_default().1 = bytes.parse().unwrap();
            }
        }
        let mut check = |block: &str, mine: u64| {
            let (count, theirs) = blocks.get(block).copied().unwrap_or_default();
            #[allow(clippy::cast_precision_loss)]
            let (mine, count) = (mine as f64, count as f64);
            assert!(
                mine >= theirs - count && mine <= theirs + count * 2.5,
                "{name}: {block}: {mine} and {theirs}"
            );
            checked += u32::from(theirs > 0.0);
        };
        let table = |t: Table| sum(&parts, |w| *w == What::Table(t));
        check("TYPE_BLOCK_ID", table(Table::Types));
        check("SYMTAB_BLOCK", table(Table::SymbolTable));
        check("BLOCKINFO_BLOCK", table(Table::Abbreviations));
        check("GLOBALVAL_SUMMARY_BLOCK", table(Table::Summary));
    }
    assert!(checked > 10, "{checked}");
}

/// A constant is its global's if nothing else uses it, and the string of a
/// string literal is always its own.
#[test]
fn constants_are_what_alone_uses_theirs() {
    let mut own = 0;
    for name in FIXTURES {
        let data = read(name);
        for m in &Bitcode::parse(&data).unwrap().modules {
            let owners = owners(m);
            assert_eq!(owners.len(), m.constants.len());
            for g in &m.globals {
                let Some(ValueRef::Constant(c)) = g.initializer.and_then(|v| m.value(v)) else {
                    continue;
                };
                let is_string = matches!(m.constants[c].kind, ConstantKind::CString(_));
                assert!(!is_string || owners[c] == Some(g.value), "{name}");
                own += u32::from(is_string);
            }
        }
    }
    assert!(own > 3, "{own}");
}

/// Every block is a region, every byte is in one, and every global object
/// is one part's.
#[test]
fn regions_and_objects() {
    for name in FIXTURES {
        let data = read(name);
        let bitcode = Bitcode::parse(&data).unwrap();
        let mut at = 0;
        for r in regions(&bitcode) {
            assert_eq!(r.start, at, "{name}");
            assert!(r.end > r.start, "{name}");
            assert_ne!(r.kind.name(), "unknown block", "{name}: {:?}", r.kind);
            at = r.end;
        }
        assert_eq!(at, data.len() as u64, "{name}");
        let parts = layout(&bitcode);
        let functions: u64 = regions(&bitcode)
            .iter()
            .filter(|r| r.kind == RegionKind::Block(12))
            .map(|r| r.end - r.start)
            .sum();
        assert_eq!(
            functions,
            sum(&parts, |w| matches!(w, What::Body(_))),
            "{name}"
        );
        let objects = objects(&bitcode, &parts);
        let mut values: Vec<(u32, u32)> = objects.iter().map(|o| (o.module, o.value)).collect();
        let all: usize = bitcode
            .modules
            .iter()
            .map(|m| m.globals.len() + m.functions.len() + m.aliases.len())
            .sum();
        values.sort_unstable();
        values.dedup();
        assert_eq!((values.len(), objects.len()), (all, all), "{name}");
    }
}

/// A file cut short, or with something after its blocks, isn't said to end
/// in padding; zeros, and a few bytes of anything (LLVM's reader passes over
/// those), are that.
#[test]
fn a_damaged_end_is_not_padding() {
    let data = read("rare.bc");
    let whole = Bitcode::parse(&data).unwrap();
    assert_eq!(whole.files[0].rest, None);
    let module = whole.files[0].blocks.iter().find(|b| b.id == 8).unwrap();
    let last = |data: &[u8]| {
        let bitcode = Bitcode::parse(data).unwrap();
        let regions = regions(&bitcode);
        assert_eq!(regions.last().unwrap().end, data.len() as u64);
        let parts = layout(&bitcode);
        let table = parts.last().map(|p| p.what);
        (
            bitcode.files[0].rest.is_some(),
            regions.last().unwrap().kind.name(),
            table,
        )
    };
    let unknown = (true, "unknown", Some(What::Table(Table::Unknown)));
    let inside = usize::try_from((module.start + module.end) / 16).unwrap();
    assert_eq!(last(&data[..inside]), unknown);
    let followed = |by: &[u8]| last(&[&data[..], by].concat());
    assert_eq!(followed(b"something else"), unknown);
    let padding = (false, "padding", Some(What::Table(Table::Padding)));
    assert_eq!(followed(&[0; 16]), padding);
    assert_eq!(followed(b"\n"), padding);
}
