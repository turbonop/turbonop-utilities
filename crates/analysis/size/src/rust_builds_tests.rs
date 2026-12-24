use super::*;
use crate::rollup::{Options, Report};

fn rollup(all: &[(&[&str], i64)]) -> Rollup {
    let mut out = Rollup::default();
    for (path, size) in all {
        let mut one = Rollup {
            vm: *size,
            file: *size,
            ..Rollup::default()
        };
        for name in path.iter().rev() {
            one = Rollup {
                vm: *size,
                file: *size,
                children: std::iter::once(((*name).into(), one)).collect(),
                ..Rollup::default()
            };
        }
        out.merge(one);
    }
    out
}

const OLD_0: &str = "shop-a4e97fb23164d66b.shop.36c822adaf339e28-cgu.0.rcgu.o";
const OLD_1: &str = "shop-a4e97fb23164d66b.shop.36c822adaf339e28-cgu.1.rcgu.o";
const NEW: &str = "shop-b432f2583442b491.20wcsc6tfn85jvzdfanlh6ybu.1hp8xkl.rcgu.o";
const STD: &str = "std-389636fd4dca543a.std.7ac5527a03ca1e7b-cgu.0.rcgu.o";

#[test]
fn names_in_any_build() {
    for (name, any) in [
        (OLD_0, Some("shop-*.rcgu.o")),
        (NEW, Some("shop-*.rcgu.o")),
        (
            r"C:\out\shop.shop.d3c9621ec74b94-cgu.0.rcgu.o",
            Some("shop-*.rcgu.o"),
        ),
        (
            "/x/shop.eigni9qic5b73yfr5l708hdtm.0luj5de.rcgu.o",
            Some("shop-*.rcgu.o"),
        ),
        // (Thin LTO's object of the standard library's unit, in the program's.)
        (
            "shop.std-389636fd4dca543a.std.7ac5527a03ca1e7b-cgu.0.rcgu.o.rcgu.o",
            Some("std-*.rcgu.o"),
        ),
        ("/lib/libstd-389636fd4dca543a.so", Some("libstd-*.so")),
        (
            "libfoo-bar-389636fd4dca543a.rlib",
            Some("libfoo-bar-*.rlib"),
        ),
        // Another's, or without a hash.
        ("libfoo-bar.rlib", None),
        ("x.obj", None),
        (".rcgu.o", None),
        ("-cgu.0.rcgu.o", None),
        ("-389636fd4dca543a.rlib", None),
        ("core::fmt::write", None),
        ("", None),
        (")", None),
    ] {
        assert_eq!(in_any_build(name).as_deref(), any, "{name}");
    }
}

#[test]
fn a_crates_objects_are_compared_together() {
    let mut old = rollup(&[
        (&[".text", OLD_0, "f"], 10),
        (&[".text", OLD_1, "f"], 5),
        (&[".text", OLD_1, "g"], 7),
        (&[".text", STD, "h"], 3),
        (
            &[
                ".text",
                "gone-a4e97fb23164d66b.gone.36c822adaf339e28-cgu.0.rcgu.o",
                "i",
            ],
            2,
        ),
    ]);
    let mut new = rollup(&[(&[".text", NEW, "f"], 16), (&[".text", STD, "h"], 4)]);
    new.pair_rust_builds(&mut old);
    assert_eq!((old.file, new.file), (27, 20));
    let sources = ["sections", "compileunits", "symbols"];
    let report = Report::new(&sources, &new, Some(&old), &Options::default());
    let text = &report.total.children[0];
    let rows: Vec<(&str, i64, i64)> = (text.children.iter())
        .map(|r| (r.name.as_str(), r.file, r.old_file))
        .collect();
    assert_eq!(
        rows,
        [
            // (Of one name in both.)
            (STD, 1, 3),
            // (Of one build alone, and so with its own name.)
            (
                "gone-a4e97fb23164d66b.gone.36c822adaf339e28-cgu.0.rcgu.o",
                -2,
                2
            ),
            ("shop-*.rcgu.o", -6, 22),
        ]
    );
    let symbols: Vec<(&str, i64)> = (text.children[2].children.iter())
        .map(|r| (r.name.as_str(), r.file))
        .collect();
    assert_eq!(symbols, [("f", 1), ("g", -7)]);
}

#[test]
fn one_builds_names_stay() {
    let all = rollup(&[(&[OLD_0], 1), (&[OLD_1], 2)]);
    let (mut old, mut new) = (all.clone(), all.clone());
    new.pair_rust_builds(&mut old);
    assert_eq!((&old, &new), (&all, &all));
    new.pair_rust_builds(&mut Rollup::default());
    assert_eq!(new, all);
}
