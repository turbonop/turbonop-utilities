use super::*;

fn packaged(path: &str) -> (Option<Origin>, Option<String>, Option<String>) {
    let p = package(path);
    (p.origin, p.name, p.version)
}

#[test]
fn versions_in_directories() {
    for (directory, parts) in [
        ("semver-1.0.27", Some(("semver", "1.0.27"))),
        ("md-5-0.10.6", Some(("md-5", "0.10.6"))),
        (
            "toml_datetime-1.1.3+spec-1.1.0",
            Some(("toml_datetime", "1.1.3+spec-1.1.0")),
        ),
        ("a-1.0.0-beta.2", Some(("a", "1.0.0-beta.2"))),
        ("turbonop-size", None),
        ("half-1.2", None),
        ("-1.2.3", None),
        ("", None),
    ] {
        assert_eq!(name_and_version(directory), parts, "{directory}");
    }
}

#[test]
fn packages_of_paths() {
    let some = |s: &str| Some(s.to_string());
    let registry =
        "home/user/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/semver-1.0.27/src/a.rs";
    for path in [
        format!("/{registry}"),
        format!("C:\\{}", registry.replace('/', "\\")),
    ] {
        assert_eq!(
            packaged(&path),
            (Some(Origin::Dependency), some("semver"), some("1.0.27")),
            "{path}"
        );
    }
    // The standard library, and what it is built with.
    let std = (Some(Origin::Std), None, None);
    assert_eq!(packaged("/rustc/0123abcd/library/core/src/a.rs"), std);
    assert_eq!(
        packaged("C:\\x\\lib\\rustlib\\src\\rust\\library\\alloc\\src\\vec\\mod.rs"),
        std
    );
    let gimli = (Some(Origin::Std), some("gimli"), some("0.32.3"));
    assert_eq!(packaged("/rust/deps/gimli-0.32.3/src/lib.rs"), gimli);
    assert_eq!(
        packaged("/rustc/0123abcd/library/vendor/gimli-0.32.3/src/lib.rs"),
        gimli
    );
    // A registry's, of whom isn't said.
    assert_eq!(
        packaged("/cargo/registry/1949cf8c6b5b557f/gimli-0.32.3/src/lib.rs"),
        (None, some("gimli"), some("0.32.3"))
    );
    assert_eq!(
        packaged("/home/user/.cargo/git/checkouts/repo-0a1b2c/1a2b3c4/crates/x/src/lib.rs"),
        (Some(Origin::Dependency), None, some("git 1a2b3c4"))
    );
    assert_eq!(
        packaged("/home/user/shop/src/main.rs"),
        (Some(Origin::Own), None, None)
    );
    for path in [
        "",
        "/",
        "/registry/",
        "/rust/deps/",
        "/rustc/",
        "é-1.2.3/registry/é/é",
    ] {
        let _ = package(path);
    }
}

#[test]
fn units_and_objects() {
    let unit = "/home/user/semver/src/lib.rs/@/semver.d8e88031eb797ede-cgu.0";
    let (path, unit) = split_unit(unit).unwrap();
    assert_eq!(path, "/home/user/semver/src/lib.rs");
    let semver = Some(("semver", 0xd8e8_8031_eb79_7ede));
    assert_eq!(unit_crate(unit), semver);
    // An incremental build's.
    assert_eq!(unit_crate("0luj5debx1l3cyoz4gnxmyeuw"), None);
    for object in [
        "semver-53cc5f8c232e6c3d.semver.d8e88031eb797ede-cgu.0",
        "shop.semver-53cc5f8c232e6c3d.semver.d8e88031eb797ede-cgu.12",
    ] {
        assert_eq!(object_crate(object), semver, "{object}");
    }
    assert_eq!(object_crate("shop.eigni9qic5b73yfr5l708hdtm.0luj5de"), None);
    assert_eq!(joined("/a/", "src/x.rs"), "/a/src/x.rs");
    assert_eq!(joined("/a", "C:\\x.rs"), "C:\\x.rs");
    assert_eq!(joined("", "x.rs"), "x.rs");
}

#[test]
fn ids_in_mangled_names() {
    // An absent disambiguator is 0, `s_` 1, `s0_` 2.
    assert_eq!(crates_named("_RNvC3foo3bar"), [("foo", 0)]);
    assert_eq!(crates_named("_RNvCs_3foo3bar"), [("foo", 1)]);
    assert_eq!(crates_named("_RNvCs0_3foo3bar"), [("foo", 2)]);
    // The type's crate, the trait's, and the instantiating one's; an
    // identifier that looks like a crate isn't one.
    assert_eq!(
        crates_named("_RINvCs1_3foo5C3bazNtCs2_3bar1TECs3_4user"),
        [("foo", 3), ("bar", 4), ("user", 5)]
    );
    for name in [
        "",
        "_R",
        "_RC",
        "_RCs",
        "_RCs_",
        "_RC99999999999999999999999a",
        "_RC9a",
        "_RCszzzzzzzzzzzzzzzzzzzzzzzzzzzzzz_1a",
        "_RK",
        "_RKh",
        "_RKp",
        "_RCé",
        "_RC1é",
    ] {
        let _ = crates_named(name);
        let _ = owner_of_mangled(name);
    }
}

#[test]
fn owners_of_mangled_names() {
    let owner = |raw: &str| owner_of_mangled(raw);
    let foo = |id| Some(("foo".to_string(), id));
    assert_eq!(owner("_RNvCs_3foo3bar"), foo(Some(1)));
    assert_eq!(owner("__RNvCs_3foo3bar"), foo(Some(1)), "Mach-O's");
    // A trait's own method on another crate's type: the trait's crate's.
    assert_eq!(owner("_RNvYNtCs0_3bar1TNtCs_3foo2Tr6method"), foo(Some(1)));
    // Legacy names have no crate's ID.
    assert_eq!(owner("_ZN3foo3bar17h0123456789abcdefE"), foo(None));
    assert_eq!(owner("_ZN3foo3barEv"), None, "C++");
    assert_eq!(owner("main"), None);
}

#[test]
fn owners_with_and_without_versions() {
    let of = |version: Option<&str>, origin| Crate {
        name: "money".into(),
        version: version.map(str::to_string),
        origin,
        id: None,
    };
    let (old, new, unknown) = (
        of(Some("0.1.4"), Origin::Dependency),
        of(Some("0.2.0"), Origin::Dependency),
        of(None, Origin::Unknown),
    );
    let either = Owner::OneOf(vec![&new, &old]);
    assert_eq!(either.label(), "money (0.1.4 or 0.2.0)");
    assert_eq!(either.origin(), Some(Origin::Dependency));
    let any = Owner::OneOf(vec![&new, &unknown]);
    assert_eq!(any.label(), "money (0.2.0 or version unknown)");
    assert_eq!(any.origin(), Some(Origin::Unknown));
    assert_eq!(Owner::Named("core".into()).origin(), Some(Origin::Std));
    assert_eq!(Owner::Named("x".into()).origin(), Some(Origin::Unknown));
    assert_eq!(Owner::Namespace("ns".into()).label(), "ns (C++)");
    assert_eq!(Owner::Namespace("[global]".into()).label(), "[global]");
}

#[test]
fn packages_in_strings() {
    let data = b"\0/home/user/.cargo/registry/src/index-1/semver-1.0.27/src/a.rs\xff\
        /home/user/.cargo/registry/src/index-1/semver-1.0.27/src/b.rs/rust/deps/gimli-0.32.3/x\0";
    let found: Vec<_> = packages_mentioned(data)
        .into_iter()
        .map(|p| (p.name.unwrap(), p.origin))
        .collect();
    assert_eq!(
        found,
        [
            ("semver".to_string(), Some(Origin::Dependency)),
            ("gimli".to_string(), Some(Origin::Std))
        ]
    );
}

/// A generic function is its crate's that wrote it, not its type's; a
/// trait's method on the standard library's type, the trait's.
#[test]
fn orphans_are_the_traits() {
    for (name, of) in [
        ("<u32 as shop::Price>::of", "shop"),
        ("<alloc::vec::Vec<u8> as shop::Price>::of", "shop"),
        ("<shop::Item as core::fmt::Debug>::fmt", "shop"),
        ("sorting::sort::<shop::Item>", "sorting"),
    ] {
        assert_eq!(crate_of(name).as_deref(), Some(of), "{name}");
    }
}

/// A unit's crate: named by it, its root's by another there, a package's by
/// its sources' directory alone, or not known.
#[test]
fn crates_of_units() {
    let unit = |language: &str, directory: &str, source: &str| CompileOptions {
        language: language.into(),
        directory: directory.into(),
        source: source.into(),
        ..CompileOptions::default()
    };
    let registry = "/home/user/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f";
    let options = [
        unit(
            "Rust",
            &format!("{registry}/semver-1.0.27"),
            "src/lib.rs/@/semver.d8e88031eb797ede-cgu.0",
        ),
        unit(
            "Rust",
            "/home/user/shop",
            "src/main.rs/@/shop.1d18cbfac55dc99-cgu.0",
        ),
        unit("Rust", "/home/user/shop", "src/main.rs/@/7x2k"),
        unit(
            "C11",
            &format!("{registry}/zstd-sys-2.0.16"),
            "zstd/lib/common.c",
        ),
        unit("C11", "/home/user/libfoo/build", "../foo.c"),
        unit("C11", "", ""),
    ];
    let found: Vec<Option<(String, Option<String>, bool)>> = units(&options)
        .into_iter()
        .map(|u| u.map(|u| (u.name, u.version, u.named)))
        .collect();
    let some = |name: &str, version: Option<&str>, named| {
        Some((name.to_string(), version.map(str::to_string), named))
    };
    assert_eq!(
        found,
        [
            some("semver", Some("1.0.27"), true),
            some("shop", None, true),
            some("shop", None, true),
            some("zstd_sys", Some("2.0.16"), false),
            None,
            None,
        ]
    );
}

#[test]
fn a_crate_by_where_most_of_it_is() {
    let shop = ("shop", Some(1));
    let shelf = ("shelf", Some(2));
    let list = ("list", Some(3));
    let (of_shop, of_shelf, of_list) = (10, 20, 30);
    let mut votes = Votes::default();
    votes.insert(shop, vec![(of_shop, 5)]);
    let of = |found: &[(u32, usize)], votes: &_| but_for_others(&shelf, found, votes);
    assert_eq!(of(&[(of_shop, 2), (of_shelf, 9)], &votes), Some(of_shelf));
    // Fewer of its functions there; or another's place that isn't known to
    // be one.
    assert_eq!(of(&[(of_shop, 9), (of_shelf, 2)], &votes), None);
    assert_eq!(of(&[(of_shelf, 9), (of_list, 1)], &votes), None);
    votes.insert(list, vec![(of_list, 1), (of_shop, 1)]);
    assert_eq!(of(&[(of_shelf, 9), (of_list, 1)], &votes), None);
    // (Every one another's.)
    assert_eq!(of(&[(of_shop, 9)], &votes), None);
}
