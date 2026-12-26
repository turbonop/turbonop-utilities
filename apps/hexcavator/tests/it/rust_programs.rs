//! The questions about Rust programs end to end, in each format
//! (testdata/rust/shop-*, tools/rust/build-shop.cmd; the last without debug
//! information).

use std::path::Path;
use std::process::Command;

const SHOPS: [&str; 4] = [
    "shop-x86_64-windows.exe",
    "shop-x86_64-linux",
    "shop-wasm.wasm",
    "shop-arm64-macos",
];

fn hexcavator(shop: &str, args: &[&str]) -> String {
    let image = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/rust")
        .join(shop);
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(args)
        .arg(image)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{shop} {args:?}: {err}");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn crates_by_origin() {
    for shop in SHOPS {
        let out = hexcavator(shop, &["size", "--by", "crateorigins,crates", "-n", "0"]);
        for label in ["std", "core", "dependencies", "sorting 1.4.2", "pricing"] {
            let has = |l: &str| l.trim_end().ends_with(&format!("  {label}"));
            assert!(out.lines().any(has), "{shop}: {label}: {out}");
        }
    }
}

#[test]
fn generics() {
    for shop in SHOPS {
        let out = hexcavator(shop, &["generics", "--copies"]);
        assert!(
            out.contains("sorting::sort<_>  (sorting 1.4.2)")
                && out.contains("by pricing (1 copy, "),
            "{shop}: {out}"
        );
        let out = hexcavator(shop, &["generics", "-n", "1"]);
        assert!(
            out.contains("(3 more; --limit 0 lists all)"),
            "{shop}: {out}"
        );
        let out = hexcavator(shop, &["generics", "--json"]);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["functions"].as_array().unwrap().len(), 4, "{shop}");
        assert!(v["crates"][0]["crate"] == "shop", "{shop}: {v}");
    }
}

#[test]
fn panics() {
    for shop in SHOPS {
        let out = hexcavator(shop, &["panics"]);
        for has in [
            "bytes are there only for panics:",
            "2  core::panicking::panic_const::panic_const_div_by_zero",
            "sorting::sort::<u32>",
        ] {
            assert!(out.contains(has), "{shop}: {has}: {out}");
        }
        let out = hexcavator(shop, &["panics", "-n", "2"]);
        assert!(
            out.contains("(3 more; --limit 0 lists all)"),
            "{shop}: {out}"
        );
        let out = hexcavator(shop, &["panics", "--json"]);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["kinds"].as_array().unwrap().len(), 5, "{shop}: {v}");
    }
}

/// The same program for other instruction sets
/// (tools/rust/build_shop_targets.py), without debug information: what
/// panics is found in each, and where it says it was (what a compiler does
/// with two calls of one function in one differs).
#[test]
fn panics_of_every_instruction_set() {
    let shops = [
        ("shop-loongarch64", 9),
        ("shop-mipsel", 9),
        // (These two keep more of `core`: the linker finds it used.)
        ("shop-ppc", 18),
        ("shop-ppc64le", 11),
        ("shop-riscv64", 10),
        ("shop-t32", 10),
        ("shop-x86", 8),
    ];
    for (shop, locations) in shops {
        let out = hexcavator(shop, &["generics", "--copies"]);
        assert!(
            out.contains("2          2  sorting::sort<_>  (sorting 1.4.2)"),
            "{shop}: {out}"
        );
        let out = hexcavator(shop, &["panics", "-n", "0"]);
        for has in [
            "2  core::panicking::panic_const::panic_const_div_by_zero",
            "  core::panicking::panic_const::panic_const_async_fn_resumed",
            "  core::option::expect_failed",
            "sorting::sort::<u32>",
            "pricing::total",
            "money::largest::<u32>",
            "shop::run::<shop::checkout::{closure#0}>",
        ] {
            assert!(out.contains(has), "{shop}: {has}: {out}");
        }
        let given = format!("They are given {locations} source locations");
        assert!(out.contains(&given), "{shop}: {out}");
        // The data that nothing names is its functions'.
        let out = hexcavator(shop, &["size", "--by", "sections,symbols", "-n", "0"]);
        let table = out.split("    .data.rel.ro\n").nth(1).unwrap();
        let row = table.lines().find(|l| l.contains("shop::run::<"));
        assert!(
            // (Where it has names, `.Lanon...`, they are its own.)
            table.contains(".Lanon.") || row.is_some(),
            "{shop}: {out}"
        );
    }
}

#[test]
fn futures() {
    // (The last has no debug information, which alone has types.)
    for shop in &SHOPS[..3] {
        let out = hexcavator(shop, &["futures"]);
        for has in [
            "264      2  shop::fetch::{async_fn_env#0}  (shop)",
            "at its start: 1 byte: seed 1 (u8)",
            "wait 0: 258 bytes: page 256 ([u8; 256]), ",
        ] {
            assert!(out.contains(has), "{shop}: {has}: {out}");
        }
        let out = hexcavator(shop, &["futures", "--json"]);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["futures"][0]["states"][3]["wait"], 0, "{shop}: {v}");
    }
}

/// Advice in Cargo's terms, and the profile as each image shows it: what it
/// doesn't show is said to be so.
#[test]
fn recommendations() {
    for shop in SHOPS {
        let out = hexcavator(shop, &["recommend"]);
        assert!(
            out.starts_with("A Rust program. Its Cargo profile, as far as the image shows it:\n")
                && out.contains("(not shown: opt-level, "),
            "{shop}: {out}"
        );
        for foreign in [
            "/OPT:",
            "/Gy",
            "-ffunction-sections",
            "link with",
            "wasm-strip",
        ] {
            assert!(!out.contains(foreign), "{shop}: {foreign}: {out}");
        }
        let out = hexcavator(shop, &["recommend", "--json"]);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let settings = v["cargoProfile"]["settings"].as_array().unwrap();
        let value = |name: &str| {
            let mut all = settings.iter();
            all.find(|s| s["setting"] == name)
                .and_then(|s| s["value"].as_str())
        };
        let windows = shop.ends_with(".exe");
        assert_eq!(
            value("lto"),
            windows.then_some("false, or \"off\""),
            "{shop}: {v}"
        );
        let elf_or_wasm = !windows && !shop.ends_with("macos");
        assert_eq!(
            value("strip"),
            elf_or_wasm.then_some("not \"symbols\""),
            "{shop}: {v}"
        );
    }
}

#[test]
fn findings_in_rusts_terms() {
    for shop in &SHOPS[..3] {
        let out = hexcavator(shop, &["findings"]);
        assert!(
            out.contains("Generic families: ") && !out.contains("emplate"),
            "{shop}: {out}"
        );
    }
}

/// With line tables only, the debug information has the last part of each
/// function's name: the rest is its symbol's.
#[test]
fn whole_names_with_line_tables_only() {
    let image = "paths-x86_64-linux";
    let out = hexcavator(image, &["symbols", "--limit", "0"]);
    let names: Vec<&str> = out.lines().filter_map(|l| l.split("  ").next()).collect();
    for name in [
        "shelf::prices::total",
        "<shelf::lists::List<u32>>::last",
        "<paths::goods::Lamp as shelf::prices::Price>::twice",
        "start()",
    ] {
        assert!(names.contains(&name), "{name}: {out}");
    }
    assert!(
        !names
            .iter()
            .any(|n| n.starts_with("last") || n.starts_with("twice"))
    );
    // What is inlined has no symbol: it is told by its file.
    let out = hexcavator(image, &["inlines", "--limit", "0"]);
    for name in [
        "  unwrap_or<u32> (core/src/option.rs)",
        "  price (/build/paths/src/lib.rs)",
        "  eq<&dyn shelf::prices::Price> (core/src/ptr/non_null.rs)",
    ] {
        assert!(out.lines().any(|l| l.ends_with(name)), "{name}: {out}");
    }
    // (A table ends where its section does: a pointer in the next isn't a
    // method.)
    let out = hexcavator(image, &["vtables"]);
    assert!(
        out.contains("<paths::goods::Lamp as _>::{vtable}")
            && out.contains("<paths::goods::Lamp as shelf::prices::Price>::twice")
            && !out.contains("shelf::prices::total"),
        "{out}"
    );
}
