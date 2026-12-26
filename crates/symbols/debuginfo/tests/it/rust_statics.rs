//! Whose a Rust static is, of units built with line tables only
//! (testdata/rust/statics-*, built by tools/rust/build_statics.py). What is
//! expected is what the linker's map says; the crate `stock` has an object
//! of statics alone, which has no unit.

use turbonop_debuginfo::DebugInfo;
use turbonop_elf::{Elf, SymbolType};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../../testdata/rust/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(path).unwrap()
}

#[test]
fn statics_are_their_units() {
    for name in ["statics-x86_64-linux", "statics-legacy-x86_64-linux"] {
        let data = fixture(name);
        let debug = DebugInfo::parse(&data).unwrap();
        let units = debug.compilands().unwrap();
        let contributions = debug.contributions().unwrap();
        let elf = Elf::parse(&data).unwrap();
        let mut found: Vec<(String, Option<&str>)> = Vec::new();
        for s in elf.symbols() {
            if s.kind != SymbolType::OBJECT {
                continue;
            }
            let of = contributions.iter().find(|c| c.addr == s.value);
            assert!(of.is_none_or(|c| c.size == s.size), "{name}");
            let mangled = std::str::from_utf8(s.name).unwrap();
            let shown = [
                "MAIN", "OWN", "HIDDEN", "RATES", "COUNTS", "SHELVES", "PRICES",
            ];
            let shown = shown.iter().find(|n| mangled.contains(**n)).unwrap();
            let unit = of.map(|c| units[c.compiland as usize].name.as_str());
            // (`.\prices.rs\@\prices.da5eeec16959bb02-cgu.0`)
            let source = unit.and_then(|u| u.split(['\\', '/']).nth(1));
            found.push(((*shown).to_string(), source));
        }
        found.sort();
        let want = [
            // (Global, of a crate of several objects.)
            ("COUNTS", None),
            ("HIDDEN", Some("prices.rs")),
            ("MAIN", Some("statics.rs")),
            ("OWN", Some("stock.rs")),
            ("PRICES", Some("prices.rs")),
            ("RATES", Some("prices.rs")),
            ("SHELVES", None),
        ];
        let found: Vec<(&str, Option<&str>)> =
            found.iter().map(|(n, u)| (n.as_str(), *u)).collect();
        assert_eq!(found, want, "{name}");
    }
}

/// Debug information that names the statics says the same of one that the
/// symbol table says is a unit's: each is there once.
#[test]
fn what_units_say_stands() {
    let data = fixture("shop-x86_64-linux");
    let contributions = DebugInfo::parse(&data).unwrap().contributions().unwrap();
    assert!(!contributions.is_empty());
    let mut end = 0;
    for c in contributions {
        assert!(c.addr >= end, "{:#x}", c.addr);
        end = c.addr + c.size;
    }
}
