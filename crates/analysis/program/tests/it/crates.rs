//! A Rust program's crates (testdata/rust/shop-*, tools/rust/build-shop.cmd):
//! two versions of one dependency, one of generic functions alone, and the
//! program's own, in each format.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use turbonop_macho::SliceChoice;
use turbonop_program::{Opened, maps};
use turbonop_size::crates::{Crates, Origin, has_rust};

fn shop(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/rust")
        .join(format!("shop-{name}"))
}

fn crates(path: &Path) -> Crates {
    maps::crates(path, None, SliceChoice::Host)
}

/// Each crate's label and origin.
fn labels(crates: &Crates) -> BTreeMap<String, Origin> {
    let of = |c| (crates.crate_label(c), c.origin);
    crates.all().iter().map(of).collect()
}

#[test]
fn versions_and_origins() {
    for name in ["x86_64-windows.exe", "x86_64-linux", "wasm.wasm"] {
        let crates = crates(&shop(name));
        assert!(crates.is_rust());
        let found = labels(&crates);
        for (label, origin) in [
            ("core", Origin::Std),
            ("money 0.1.4", Origin::Dependency),
            ("money 0.2.0", Origin::Dependency),
            ("sorting 1.4.2", Origin::Dependency),
            ("pricing", Origin::Own),
            ("shop", Origin::Own),
        ] {
            assert_eq!(
                found.get(label),
                Some(&origin),
                "{name}: {label}: {found:?}"
            );
        }
        assert!(!found.contains_key("money"), "{name}: {found:?}");
    }
}

/// Without debug information: the versions apart by their IDs, the origin
/// only of what a panic's path names.
#[test]
fn without_debug_information() {
    let crates = crates(&shop("arm64-macos"));
    let found = labels(&crates);
    let money: Vec<_> = found.keys().filter(|k| k.starts_with("money")).collect();
    assert_eq!(money.len(), 2, "{found:?}");
    assert!(money.iter().all(|m| m.ends_with(']')), "{found:?}");
    assert_eq!(found["sorting 1.4.2"], Origin::Dependency);
    assert_eq!(found["shop"], Origin::Unknown);
    assert_eq!(found["pricing"], Origin::Unknown);
}

/// The code of a generic function is its author's, compiled by its user.
#[test]
fn who_compiled_a_generic_function() {
    for name in ["x86_64-windows.exe", "x86_64-linux"] {
        let path = shop(name);
        let opened = Opened::open(&path, None).unwrap();
        let program = opened.program().unwrap();
        let crates = Crates::read(&program.image, Some(&program.debug));
        let mut users: Vec<&str> = program
            .symbols()
            .unwrap()
            .iter()
            .filter(|s| s.name.contains("sorting::sort"))
            .filter_map(|s| Some(crates.compiled_by(s.addr)?.name.as_str()))
            .collect();
        users.sort_unstable();
        users.dedup();
        assert_eq!(users, ["pricing", "shop"], "{name}");
    }
}

/// Told at once (as `hexcavator info` tells it), as [`Crates`] tells it: of
/// programs with debug information, and by their symbols alone.
#[test]
fn rust_told_at_once() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    for name in [
        "rust/shop-x86_64-windows.exe",
        "rust/shop-x86_64-linux",
        "rust/shop-arm64-macos",
        "rust/shop-wasm.wasm",
        "rust/enums-x86_64-windows.dll",
        "xref/xref-x64.exe",
        "types/types-x86_64-linux-gnu",
        "wasm/module.wasm",
    ] {
        let path = testdata.join(name);
        let data = std::fs::read(&path).unwrap();
        let image = turbonop_image::AnyImage::parse(&data).unwrap();
        let opened = Opened::open_with(&path, None, SliceChoice::Host).ok();
        let program = opened.as_ref().map(|o| o.program().unwrap());
        let told = has_rust(&image, program.as_ref().map(|p| &p.debug));
        assert_eq!(told, crates(&path).is_rust(), "{name}");
        assert_eq!(told, name.starts_with("rust/"), "{name}");
    }
}

/// C++ has none.
#[test]
fn none_in_cpp() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/xref/xref-x64.exe");
    let crates = crates(&path);
    assert!(!crates.is_rust() && crates.all().is_empty());
}
