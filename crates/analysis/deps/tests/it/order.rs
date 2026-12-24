//! A search order given in place of a loader's: directories put before its
//! steps, steps moved and left out, for each format.

use std::path::Path;

use turbonop_deps::order::{Order, Step, text_of};
use turbonop_deps::{Error, Found, Options, Status};

use crate::tree::{Tree, loads};

const LOADER: &str = "sys/lib64/ld-linux-x86-64.so.2";
const MUSL: &str = "sys/lib/ld-musl-x86_64.so.1";

/// Where the library `name` is found by the program `app/main`, by each of
/// `places` it is in at first, each taken away once found there.
fn found(t: &Tree, name: &str, places: &[&str], order: &str, options: &Options) -> Vec<String> {
    let image = ["app/main.exe", "app/main"]
        .into_iter()
        .find(|p| t.path(p).is_file())
        .unwrap();
    let options = Options {
        order: Some(Order::parse(order, &t.root).unwrap()),
        ..options.clone()
    };
    let mut out = Vec::new();
    for _ in 0..=places.len() {
        let g = t.analyze(image, &options);
        assert!(g.notes.iter().any(|n| n.contains("the order given")));
        let m = loads(&g, 0, name);
        let place = t.place(m);
        out.push(place.clone());
        if !matches!(m.status, Status::Found { .. }) {
            break;
        }
        std::fs::remove_file(t.path(&place)).unwrap();
    }
    out
}

fn windows() -> Tree {
    let t = Tree::new("search/pe");
    t.put(
        "../../pe/windows/System32/apisetschema.dll",
        &["win/System32/apisetschema.dll"],
    );
    t
}

fn windows_options(t: &Tree) -> Options {
    Options {
        sysroot: Some(t.path("win")),
        dirs: vec![t.path("path")],
        ..Options::default()
    }
}

#[test]
fn pe() {
    let places = [
        "app/who.dll",
        "win/System32/who.dll",
        "win/who.dll",
        "path/who.dll",
        "first/who.dll",
        "app/plugins/who.dll",
    ];
    let search = |order: &str| {
        let t = windows();
        t.put("plain.exe", &["app/main.exe"])
            .put("who.dll", &places);
        found(&t, "who.dll", &places, order, &windows_options(&t))
    };
    // What if this directory came first?
    assert_eq!(
        search("directory first\ndirectory {program}\\plugins\ndefault"),
        [
            "first/who.dll",
            "app/plugins/who.dll",
            "app/who.dll",
            "win/System32/who.dll",
            "win/who.dll",
            "path/who.dll",
            "Missing"
        ]
    );
    // Steps moved, and left out.
    assert_eq!(
        search("windows\ndefault\nwithout given\nprogram"),
        [
            "win/who.dll",
            "win/System32/who.dll",
            "app/who.dll",
            "Missing"
        ]
    );
    // Only what is named.
    assert_eq!(
        search("directory {system-root}/System32"),
        ["win/System32/who.dll", "Missing"]
    );
}

/// A known DLL is the system's, unless a directory comes before that step,
/// or the step is left out.
#[test]
fn known_dlls() {
    let t = windows();
    let mut program = t.fixture("plain.exe");
    let at = program.windows(8).position(|w| w == b"who.dll\0").unwrap();
    program[at..at + 8].copy_from_slice(b"nsi.dll\0");
    t.write("app/main.exe", &program);
    let of = |order: &str| {
        t.put(
            "who.dll",
            &["app/nsi.dll", "win/System32/nsi.dll", "x/nsi.dll"],
        );
        found(&t, "nsi.dll", &[], order, &windows_options(&t))
    };
    assert_eq!(of("default"), ["win/System32/nsi.dll"]);
    assert_eq!(of("without known-dlls\ndefault"), ["app/nsi.dll"]);
    assert_eq!(of("directory x\ndefault"), ["x/nsi.dll"]);
    assert_eq!(
        of("known-dlls\ndirectory x\ndefault"),
        ["win/System32/nsi.dll"]
    );
    // (Without a system root, whether it is the system's isn't known.)
    let options = Options {
        sysroot: Some(t.path("none")),
        ..Options::default()
    };
    assert_eq!(found(&t, "nsi.dll", &[], "default", &options), ["Missing"]);
}

/// A module whose flags name its directories has no others by a step's name,
/// but it has the order's own.
#[test]
fn dependent_load_flags() {
    let places = ["app/who.dll", "x/who.dll", "win/System32/who.dll"];
    let t = windows();
    t.put("flags-800.exe", &["app/main.exe"])
        .put("who.dll", &places);
    assert_eq!(
        found(
            &t,
            "who.dll",
            &places,
            "program\ndefault\ndirectory x",
            &windows_options(&t)
        ),
        ["win/System32/who.dll", "x/who.dll", "Missing"]
    );
}

#[test]
fn elf() {
    let places = [
        "app/one/libx.so",
        "sys/opt/two/libx.so",
        "given/libx.so",
        "sys/lib/libx.so",
        "first/libx.so",
        "sys/private/libx.so",
    ];
    let search = |fixture: &str, order: &str| {
        let t = Tree::new("search/elf");
        t.put("ld-linux-x86-64.so.2", &[LOADER])
            .put("ld-musl-x86_64.so.1", &[MUSL])
            .put(fixture, &["app/main"])
            .put("libx.so", &places);
        let options = Options {
            sysroot: Some(t.path("sys")),
            dirs: vec![t.path("given")],
            ..Options::default()
        };
        found(&t, "libx.so", &places, order, &options)
    };
    assert_eq!(
        search(
            "rpath",
            "directory first\ndefault\ndirectory {system-root}/private"
        ),
        [
            "first/libx.so",
            "app/one/libx.so",
            "sys/opt/two/libx.so",
            "given/libx.so",
            "sys/lib/libx.so",
            "sys/private/libx.so",
            "Missing"
        ]
    );
    assert_eq!(
        search("rpath", "built-in\ngiven\nwithout rpath\ndefault"),
        ["sys/lib/libx.so", "given/libx.so", "Missing"]
    );
    assert_eq!(
        search("musl", "directory first\nbuilt-in\ndefault")[..2],
        ["first/libx.so", "sys/lib/libx.so"]
    );
}

/// macOS's: a directory of the order's is asked for the file's name, before
/// or after where the install name says.
#[test]
fn macho() {
    let t = Tree::new("macho");
    std::fs::create_dir_all(t.path("root")).unwrap();
    let options = Options {
        sysroot: Some(t.path("root")),
        ..Options::default()
    };
    t.put("app/main", &["app/main"]);
    let places = ["app/lib/liba.dylib", "first/liba.dylib"];
    for (order, expected) in [
        ("directory first\ndefault", [places[1], places[0]]),
        ("default\ndirectory first", places),
    ] {
        t.put("app/lib/liba.dylib", &places);
        let name = "@rpath/liba.dylib";
        assert_eq!(found(&t, name, &places, order, &options)[..2], expected);
    }
}

/// A step that another format's loaders take is refused, not passed over.
#[test]
fn another_formats_steps() {
    let t = windows();
    t.put("plain.exe", &["app/main.exe"]);
    for step in ["rpath", "without built-in", "beside"] {
        let options = Options {
            order: Some(Order::parse(step, Path::new("")).unwrap()),
            ..windows_options(&t)
        };
        let e = turbonop_deps::analyze(&t.path("app/main.exe"), &options).unwrap_err();
        assert!(matches!(e, Error::Order(_)), "{e}");
        assert!(e.to_string().contains("known-dlls"), "{e}");
    }
}

/// The order a search was made in, written and read again, finds the same.
#[test]
fn the_order_in_effect_is_saved() {
    let t = windows();
    t.put("plain.exe", &["app/main.exe"])
        .put("who.dll", &["path/who.dll"]);
    let options = windows_options(&t);
    let g = t.analyze("app/main.exe", &options);
    let steps: Vec<_> = g.searched.iter().filter_map(|s| s.step).collect();
    assert_eq!(
        steps[..4],
        [
            Step::Assemblies,
            Step::Loaded,
            Step::KnownDlls,
            Step::Program
        ]
    );
    assert_eq!(g.searched[3].directories, [t.path("app")]);
    let order = Order::parse(&text_of(&g.searched), Path::new("")).unwrap();
    // (Without the directory given: the order has it.)
    let again = Options {
        dirs: Vec::new(),
        order: Some(order),
        ..options
    };
    let g = t.analyze("app/main.exe", &again);
    let Status::Found { how, .. } = loads(&g, 0, "who.dll").status else {
        panic!("{:?}", g.modules);
    };
    assert_eq!(how, Found::OrderDir);
}
