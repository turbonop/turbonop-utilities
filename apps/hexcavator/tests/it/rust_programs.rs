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
