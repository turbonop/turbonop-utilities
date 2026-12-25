//! The native libraries of packages, as their bytecode names them. (The
//! names are given here; what finds them has its own tests.)

use turbonop_deps::run_time::{Call, Does, Known, RunTime, Subject};
use turbonop_deps::{Graph, Options, Status};

use crate::archive::stored;
use crate::tree::Tree;

/// What the package `files` is loads, where its bytecode names `libraries`.
fn analyze(t: &Tree, files: &[(&str, &[u8])], options: &Options, libraries: &[&str]) -> Graph {
    t.write("app.apk", &stored(files));
    let call = |name: &&str| Call {
        does: Does::Loads,
        routine: Some("System.loadLibrary".into()),
        address: 1,
        function: None,
        through: None,
        name: Some((*name).into()),
        ordinal: None,
        known: Known::Certain,
        flags: None,
        unknown_flags: false,
        of: None,
        dep: None,
    };
    let mut names = |s: &Subject<'_>| {
        assert!(s.path.ends_with("app.apk"), "only the bytecode is asked of");
        RunTime {
            calls: libraries.iter().map(call).collect(),
            ..RunTime::default()
        }
    };
    turbonop_deps::analyze_running(&t.path("app.apk"), options, &mut names).unwrap()
}

/// Each library by the name it is loaded by, and where it is.
fn found(t: &Tree, g: &Graph, from: usize) -> Vec<(String, String)> {
    let deps = g.modules[from].deps.iter();
    let one = |d: &turbonop_deps::Dep| (d.name.clone(), t.place(&g.modules[d.module]));
    deps.map(one).collect()
}

#[test]
fn libraries_of_a_package() {
    let t = Tree::new("elf");
    // (It needs liba.so, libwrong.so, and libc.so.6.)
    let outer = t.fixture("app/app");
    let a = t.fixture("app/lib/liba.so");
    let dex = &std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/dex/Program-035.dex"
    ));
    let dex = dex.as_ref().unwrap();
    let files: [(&str, &[u8]); 6] = [
        ("AndroidManifest.xml", b"\x03\0\x08\0"),
        ("classes.dex", dex),
        ("lib/x86_64/libouter.so", &outer),
        ("lib/x86_64/liba.so", &a),
        ("lib/arm64-v8a/libouter.so", &outer),
        ("lib/arm64-v8a/notes.so", b"not a library"),
    ];
    let names = ["outer", "log", "elsewhere", "../a", "/data/libx.so", "x:y"];
    let g = analyze(&t, &files, &Options::default(), &names);
    let place = |name: &str| {
        let all = found(&t, &g, 0);
        all.into_iter().find(|f| f.0 == name).unwrap().1
    };
    assert_eq!(place("outer"), "app.apk!/lib/arm64-v8a/libouter.so");
    let status = |from: usize, name: &str| {
        let dep = g.modules[from].deps.iter().find(|d| d.name == name);
        &g.modules[dep.unwrap().module].status
    };
    // Android's own, and what may be anywhere; no path is a library's name.
    assert_eq!(*status(0, "log"), Status::Unsearched);
    assert!(
        matches!(status(0, "elsewhere"), Status::Unknown { why } if why.contains("not in the package"))
    );
    assert!(
        matches!(status(0, "/data/libx.so"), Status::Unknown { why } if why.contains("a path"))
    );
    assert_eq!(*status(0, "x:y"), Status::Missing { tried: Vec::new() });
    // The other ABI's, and what each needs: of its own ABI only.
    let outer = g.modules[0].deps[0].module;
    let others = &g.modules[outer].by_processor;
    assert_eq!(others.len(), 1);
    assert_eq!(others[0].0, "x86_64");
    assert!(matches!(status(outer, "liba.so"), Status::Unknown { .. }));
    let notes = g.notes.join("\n");
    assert!(!notes.contains("no libouter.so"), "{notes}");

    // Beside another library that is for one of the two.
    let g = analyze(&t, &files, &Options::default(), &["a"]);
    assert_eq!(found(&t, &g, 0)[0].1, "app.apk!/lib/x86_64/liba.so");
    let notes = g.notes.join("\n");
    assert!(
        notes.contains("the package has no liba.so for arm64-v8a, though it has other"),
        "{notes}"
    );
    // And one whose own needs are there.
    let g = analyze(&t, &files[..4], &Options::default(), &["outer"]);
    let outer = g.modules[0].deps[0].module;
    let needs = found(&t, &g, outer);
    assert_eq!(
        needs[0],
        ("liba.so".into(), "app.apk!/lib/x86_64/liba.so".into())
    );
}

/// A JAR's are looked for in the directories given alone.
#[test]
fn libraries_of_a_jar() {
    let t = Tree::new("elf");
    t.put("app/lib/liba.so", &["native/liba.so"]);
    let files: [(&str, &[u8]); 2] = [
        ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n"),
        ("lib/x86_64/liba.so", b""),
    ];
    let g = analyze(&t, &files, &Options::default(), &["a"]);
    let of = |g: &Graph| g.modules[g.modules[0].deps[0].module].status.clone();
    assert!(matches!(of(&g), Status::Unknown { why } if why.contains("java.library.path")));
    let given = Options {
        dirs: vec![t.path("native")],
        ..Options::default()
    };
    let g = analyze(&t, &files, &given, &["a", "b"]);
    assert_eq!(found(&t, &g, 0)[0].1, "native/liba.so");
    let b = &g.modules[g.modules[0].deps[1].module].status;
    assert!(
        matches!(b, Status::Missing { tried } if tried.len() == 3),
        "{b:?}"
    );
}
