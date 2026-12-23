use std::path::{Path, PathBuf};

use super::*;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(name)
}

#[test]
fn an_answer_has_its_version_and_the_response() {
    let session = Session::default();
    let image = testdata("lines/lines.exe");
    let request = at::Request {
        image: &image,
        debug: None,
        address: 0x1062,
        in_file: false,
    };
    let answer = Answer::new(at::compute(&session, &request).unwrap());
    let v = serde_json::to_value(answer).unwrap();
    assert_eq!(v["schemaVersion"], SCHEMA_VERSION);
    assert_eq!(v["address"], "0x1062");
    assert_eq!(v["sources"]["sections"]["label"], ".text");
    assert!(
        v["sources"]["symbols"]["start"]
            .as_str()
            .unwrap()
            .starts_with("0x")
    );
}

/// Every question, cancelled before it is asked, says so.
#[test]
fn cancelled() {
    let session = Session::default();
    session.canceller().cancel();
    let image = testdata("lines/lines.exe");
    let cancelled = |e: Error| matches!(e, Error::Cancelled);
    assert!(symbols::compute(&session, &symbols::Request::of(&image)).is_err_and(cancelled));
    let request = vtables::Request {
        image: &image,
        debug: None,
        text: None,
    };
    assert!(vtables::compute(&session, &request).is_err_and(cancelled));
    let request = generics::Request {
        image: &image,
        debug: None,
        text: None,
    };
    assert!(generics::compute(&session, &request).is_err_and(cancelled));
}

#[test]
fn errors_say_whose_they_are() {
    let session = Session::default();
    let image = testdata("lines/lines.exe");
    let request = symbols::Request {
        query: Some("nonesuch=1"),
        ..symbols::Request::of(&image)
    };
    let e = symbols::compute(&session, &request).unwrap_err();
    assert!(matches!(e, Error::Request(_)), "{e:?}");
    let request = symbols::Request::of("nonesuch.exe".as_ref());
    let e = symbols::compute(&session, &request).unwrap_err();
    assert!(matches!(e, Error::Program(_)), "{e:?}");
}

/// The Rust program of tools/rust/build-shop.cmd, in each format (the last
/// without debug information).
const SHOPS: [&str; 4] = [
    "rust/shop-x86_64-windows.exe",
    "rust/shop-x86_64-linux",
    "rust/shop-wasm.wasm",
    "rust/shop-arm64-macos",
];

fn generics_of(name: &str, text: Option<&str>) -> generics::Response {
    let image = testdata(name);
    let request = generics::Request {
        image: &image,
        debug: None,
        text,
    };
    generics::compute(&Session::default(), &request).unwrap()
}

/// Each generic function once, its versions apart, with who instantiated
/// it.
#[test]
fn generic_functions_and_who_used_them() {
    for shop in SHOPS {
        let found = generics_of(shop, None);
        assert!(found.rust);
        let of = |name: &str| -> Vec<&generics::Function> {
            found.functions.iter().filter(|f| f.name == name).collect()
        };
        let sorts = of("sorting::sort<_>");
        let [sort] = sorts[..] else {
            panic!("{shop}: {found:?}");
        };
        assert_eq!((sort.instantiations, sort.copies), (2, 2), "{shop}");
        assert_eq!(sort.of_crate, "sorting 1.4.2", "{shop}");
        assert!(sort.certain && sort.size > sort.largest, "{shop}");
        let by: Vec<_> = sort
            .by
            .iter()
            .map(|b| (b.name.as_str(), b.copies))
            .collect();
        assert_eq!(by, [("pricing", 1), ("shop", 1)], "{shop}");
        // (Two of the newer version's, one of the older's.)
        let mut money: Vec<usize> = of("money::largest<_>").iter().map(|f| f.copies).collect();
        money.sort_unstable();
        assert_eq!(money, [1, 2], "{shop}");
        assert_eq!(of("shop::run<_>").len(), 1, "{shop}");
        // Not generic.
        assert!(of("money::round").is_empty() && of("pricing::total").is_empty());
        let size: u64 = found.functions.iter().map(|f| f.size).sum();
        assert_eq!(size, found.size);
        assert_eq!(found.crates.iter().map(|c| c.size).sum::<u64>(), size);
        assert!(size < found.code_size, "{shop}");
    }
    let found = generics_of(SHOPS[1], Some("sort"));
    assert_eq!(found.functions.len(), 1);
    // C++.
    let found = generics_of("xref/xref-x64.exe", None);
    assert!(!found.rust && found.functions.is_empty());
}
