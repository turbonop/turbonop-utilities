//! Units are read on every core, and what they give is put together in
//! their order: the same as one thread reads, with units damaged among
//! them, and where the bound on ranges cuts some short.

use std::sync::{Mutex, MutexGuard, PoisonError};

use turbonop_debuginfo::{DebugInfo, TypeRef};
use turbonop_image::ImageView as _;

use crate::hostile_dwarf::elf;

/// A program's DWARF (testdata/elf), its units many times over: a unit's
/// references are within it, or of sections the copies share.
fn copies(name: &str, copies: usize, damage: bool) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/elf")
        .join(name);
    let program = std::fs::read(path).unwrap();
    let image = turbonop_image::AnyImage::parse(&program).unwrap();
    let mut sections: Vec<(String, Vec<u8>)> = image
        .sections()
        .iter()
        .filter(|s| s.name.starts_with(b".debug_"))
        .map(|s| {
            let name = String::from_utf8_lossy(s.name).into_owned();
            (name, image.section_data(s).unwrap().to_vec())
        })
        .collect();
    let (_, info) = sections
        .iter_mut()
        .find(|(name, _)| name == ".debug_info")
        .unwrap();
    let one = std::mem::take(info);
    for copy in 0..copies {
        let start = info.len();
        info.extend_from_slice(&one);
        // (Every third copy: a few bytes, anywhere past its first unit's
        // length, which leads to the next.)
        if damage && copy % 3 == 1 {
            for i in 0..4 {
                let at = 4 + (copy * 7919 + i * 104_729) % (one.len() - 4);
                info[start + at] ^= 1 << ((copy + i) % 8);
            }
        }
    }
    let sections: Vec<(&str, &[u8])> = sections
        .iter()
        .map(|(name, d)| (name.as_str(), d.as_slice()))
        .collect();
    elf(&sections)
}

/// Everything read of the units, in the order given.
fn account(file: &[u8]) -> Vec<String> {
    let d = DebugInfo::parse(file).unwrap();
    let mut out = Vec::new();
    let inlines = d.inline_sites().unwrap();
    out.extend(inlines.inlinees.iter().cloned());
    out.push(format!("{:?}", inlines.params));
    out.extend(inlines.sites.iter().map(|s| format!("{s:?}")));
    out.extend(d.compilands().unwrap().iter().map(|c| format!("{c:?}")));
    out.extend(d.contributions().unwrap().iter().map(|c| format!("{c:?}")));
    let lines = d.source_lines().unwrap();
    out.extend(lines.files);
    out.extend(lines.spans.iter().map(|l| format!("{l:?}")));
    let symbols = d.symbols().unwrap();
    for s in &symbols {
        out.push(format!("{s:?} {}", d.type_name(TypeRef(s.type_index))));
    }
    out.extend(d.data_symbols().unwrap().iter().map(|s| format!("{s:?}")));
    out.extend(d.classes().unwrap().iter().map(|c| format!("{c:?}")));
    out.extend(d.layouts().unwrap().iter().map(|l| format!("{l:?}")));
    for s in symbols.iter().take(100) {
        out.push(format!("{:?}", d.variables(s.compiland, s.addr).unwrap()));
    }
    out
}

/// Held while a test sets the limit on threads, which is the process's.
fn one_at_a_time() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `file` read on one thread, and on several.
fn same_on_one_thread_and_many(file: &[u8]) -> Vec<String> {
    let _one = one_at_a_time();
    turbonop_par::set_limit(1);
    let alone = account(file);
    turbonop_par::set_limit(0);
    for _ in 0..3 {
        let at_once = account(file);
        for (i, (a, b)) in alone.iter().zip(&at_once).enumerate() {
            assert_eq!(a, b, "line {i}");
        }
        assert_eq!(alone.len(), at_once.len());
    }
    alone
}

#[test]
fn units_read_at_once_are_in_order() {
    for name in ["dwarf4-x86_64-linux-gnu", "dwarf5-x86_64-linux-gnu"] {
        let one = account(&copies(name, 1, false));
        let many = same_on_one_thread_and_many(&copies(name, 600, false));
        assert!(many.len() > one.len() * 20, "{} {}", many.len(), one.len());
    }
}

#[test]
fn damaged_units_leave_the_others_in_order() {
    for name in ["dwarf4-x86_64-linux-gnu", "dwarf5-x86_64-linux-gnu"] {
        let damaged = same_on_one_thread_and_many(&copies(name, 600, true));
        assert_ne!(damaged, account(&copies(name, 600, false)));
    }
}

#[test]
fn ranges_cut_short_are_the_same_ones() {
    // 64 units of 300 functions, all naming one list of 1,000 ranges: past
    // the bound on ranges, a function has only its first, and which do is
    // by the units' order, not by which was read first.
    let mut list = Vec::new();
    for i in 0..1_000u64 {
        list.extend_from_slice(&(0x1000 + i * 16).to_le_bytes());
        list.extend_from_slice(&(0x1008 + i * 16).to_le_bytes());
    }
    list.extend_from_slice(&[0; 16]);
    let abbrevs = [
        1, 0x11, 1, 0, 0, // compile unit, children
        2, 0x2E, 1, 0x03, 0x08, 0x55, 0x17, 0, 0, // subprogram: name, ranges
        3, 0x1D, 0, 0x31, 0x13, 0x55, 0x17, 0, 0, // inlined: origin, ranges
        0,
    ];
    let mut info = Vec::new();
    for _ in 0..64 {
        let mut dies = Vec::new();
        for _ in 0..300 {
            dies.extend_from_slice(&[2, b'f', 0, 0, 0, 0, 0]);
            dies.extend_from_slice(&[3, 12, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        info.extend(crate::hostile_dwarf::unit(&dies));
    }
    let file = elf(&[
        (".debug_info", &info),
        (".debug_abbrev", &abbrevs),
        (".debug_ranges", &list),
    ]);
    let _one = one_at_a_time();
    let read = |limit| {
        turbonop_par::set_limit(limit);
        let d = DebugInfo::parse(&file).unwrap();
        let sites = d.inline_sites().unwrap().sites;
        turbonop_par::set_limit(0);
        let counts: Vec<usize> = sites.iter().map(|s| s.ranges.len()).collect();
        counts
    };
    let alone = read(1);
    assert!(alone.first() > Some(&1) && alone.last() == Some(&1));
    for _ in 0..3 {
        assert_eq!(read(0), alone);
    }
}

/// One function's inline sites, read alone, are those that reading them all
/// gives it: whichever compiland is said to have it, or none.
#[test]
fn one_functions_inline_sites() {
    let root = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/four-formats"
    );
    for name in ["shop.pdb", "shop.elf", "shop.macho.dwarf", "shop.wasm"] {
        let data = std::fs::read(format!("{root}/{name}")).unwrap();
        let d = DebugInfo::parse(&data).unwrap();
        // (The inlinees are numbered as they are met: compared by name.)
        let shown = |found: &turbonop_debuginfo::InlineSites, function: u64| -> Vec<String> {
            let of = found.sites.iter().filter(|s| s.function == function);
            of.map(|s| {
                let inlinee = &found.inlinees[s.inlinee as usize];
                format!("{inlinee} {:x?} {} {}", s.ranges, s.compiland, s.depth)
            })
            .collect()
        };
        let all = d.inline_sites().unwrap();
        let mut some = 0;
        for s in &all.sites {
            let expected = shown(&all, s.function);
            for compiland in [Some(s.compiland), None] {
                let one = d.inline_sites_of(compiland, s.function).unwrap();
                assert_eq!(shown(&one, s.function), expected, "{name} {compiland:?}");
                assert_eq!(one.sites.len(), expected.len(), "{name}: only its own");
            }
            some += 1;
        }
        assert!(some > 0, "{name}");
        assert!(d.inline_sites_of(None, u64::MAX).unwrap().sites.is_empty());
    }
}
