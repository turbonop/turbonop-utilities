//! Android's linker, as docs/loader-questions.md (16) has it: nothing here
//! was seen on a device. (The programs are another loader's, changed to name
//! Android's.)

use turbonop_deps::run_time::{Call, Does, Known, RunTime, Subject};
use turbonop_deps::{Graph, Options, Severity, Status};

use crate::archive::stored;
use crate::tree::{Tree, loads};

const LIBRARY: &str = "libx.so";

/// A tree with a device's system, `sys`.
fn tree() -> Tree {
    let t = Tree::new("search/elf");
    t.put("ld-musl-x86_64.so.1", &["sys/system/bin/linker64"])
        .put("libc.so.6", &["sys/system/lib64/libc.so.6"])
        .write("sys/apex/com.android.art/manifest", b"");
    t
}

/// The program `fixture` at `at`, for Android's linker.
fn program(t: &Tree, fixture: &str, at: &str) {
    let mut data = t.fixture(fixture);
    let of = |name: &[u8]| data.windows(name.len()).position(|w| w == name);
    let from = of(b"/lib/ld-musl-")
        .or_else(|| of(b"/lib64/ld-linux-"))
        .unwrap();
    let length = data[from..].iter().position(|&b| b == 0).unwrap();
    let linker = b"/system/bin/linker64";
    data[from..from + length].fill(0);
    data[from..from + linker.len()].copy_from_slice(linker);
    t.write(at, &data);
}

fn analyze(t: &Tree, at: &str) -> Graph {
    let options = Options {
        sysroot: Some(t.path("sys")),
        ..Options::default()
    };
    t.analyze(at, &options)
}

/// Where the program at `at` finds the library, by each of `places` it is in
/// at first, each taken away once it is found there.
fn order(t: &Tree, at: &str, places: &[&str]) -> Vec<String> {
    t.put(LIBRARY, places);
    let mut out = Vec::new();
    for _ in 0..=places.len() {
        let g = analyze(t, at);
        let place = t.place(loads(&g, 0, LIBRARY));
        out.push(place.clone());
        if std::fs::remove_file(t.path(&place)).is_err() {
            break;
        }
    }
    out
}

/// Without a configuration: as Android 17 makes it, by where the program is.
#[test]
fn directories_by_the_program() {
    let system = "sys/system/lib64/libx.so";
    let vendor = "sys/vendor/lib64/libx.so";
    let hw = "sys/vendor/lib64/hw/libx.so";
    let module = "sys/apex/com.android.art/lib64/libx.so";
    let all = [system, vendor, hw, module];
    for (at, expected) in [
        ("sys/system/bin/app", &[system, module, "Missing"][..]),
        (
            "sys/vendor/bin/app",
            &[vendor, hw, module, system, "Missing"],
        ),
        (
            "sys/data/local/tmp/app",
            &[system, vendor, module, "Missing"],
        ),
    ] {
        let t = tree();
        program(&t, "musl-plain", at);
        assert_eq!(order(&t, at, &all), expected, "{at}");
    }
    // One that isn't among the system's files is taken as pushed there.
    let t = tree();
    program(&t, "musl-plain", "app/main");
    assert_eq!(
        order(&t, "app/main", &all),
        [system, vendor, module, "Missing"]
    );
    let g = analyze(&t, "app/main");
    assert!(
        g.notes.iter().any(|n| n.contains("/data/local/tmp")),
        "{:?}",
        g.notes
    );
    // Before Android 11: one namespace.
    let t = tree();
    t.write("sys/system/build.prop", b"ro.build.version.sdk=28\n");
    program(&t, "musl-plain", "sys/vendor/bin/app");
    assert_eq!(
        order(&t, "sys/vendor/bin/app", &all),
        [system, vendor, "Missing"]
    );
}

/// `DT_RUNPATH` counts, before the namespace's own, and `DT_RPATH` doesn't.
#[test]
fn run_paths() {
    let system = "sys/system/lib64/libx.so";
    let beside = "app/one/libx.so";
    for (fixture, expected) in [
        ("runpath", &[beside, system, "Missing"][..]),
        ("rpath", &[system, "Missing"]),
    ] {
        let t = tree();
        program(&t, fixture, "app/main");
        assert_eq!(order(&t, "app/main", &[beside, system]), expected);
    }
}

const CONFIGURATION: &str = "\
dir.vendor = /vendor/bin
dir.system = /system/bin
[system]
additional.namespaces = other
namespace.default.isolated = true
namespace.default.search.paths = /system/${LIB}
namespace.default.links = other
namespace.default.link.other.shared_libs = SHARED
namespace.other.search.paths = /other/${LIB}
[vendor]
namespace.default.search.paths = /vendor/${LIB}
";

/// A device's configuration: a linked namespace has only what it shares.
#[test]
fn configuration() {
    let (at, other) = ("sys/system/bin/app", "sys/other/lib64/libx.so");
    for (shared, expected) in [
        ("liby.so:libx.so", &[other, "Missing"][..]),
        ("liby.so", &["Missing"]),
    ] {
        let t = tree();
        let text = CONFIGURATION.replace("SHARED", shared);
        t.write("sys/linkerconfig/ld.config.txt", text.as_bytes());
        program(&t, "musl-plain", at);
        assert_eq!(order(&t, at, &[other]), expected);
    }
}

/// The first file by the name is the one, though it is no library.
#[test]
fn the_first_file() {
    let t = tree();
    program(&t, "musl-plain", "sys/data/local/tmp/app");
    t.write("sys/system/lib64/libx.so", b"text")
        .put(LIBRARY, &["sys/vendor/lib64/libx.so"]);
    let g = analyze(&t, "sys/data/local/tmp/app");
    assert_eq!(t.place(loads(&g, 0, LIBRARY)), "Unreadable");
}

/// A copy of a system without its modules doesn't say what is missing.
#[test]
fn without_modules() {
    let t = tree();
    std::fs::remove_dir_all(t.path("sys/apex")).unwrap();
    program(&t, "musl-plain", "sys/system/bin/app");
    let g = analyze(&t, "sys/system/bin/app");
    assert!(
        matches!(&loads(&g, 0, LIBRARY).status, Status::Unknown { why } if why.contains("/apex")),
        "{:?}",
        loads(&g, 0, LIBRARY).status
    );
}

/// What the linker refuses, by the API level that the application is made
/// for.
#[test]
fn refused() {
    let t = tree();
    let library = t.fixture(LIBRARY);
    let word =
        |at: usize| usize::try_from(u64::from_le_bytes(library[at..at + 8].try_into().unwrap()));
    let headers = word(0x20).unwrap();
    let load = (0..)
        .map(|i| headers + i * 56)
        .find(|&at| library[at] == 1)
        .unwrap();
    let mut written = library.clone();
    written[load + 4] = 7;
    // (No sections.)
    let mut bare = library.clone();
    bare[0x28..0x30].fill(0);
    bare[0x3C..0x40].fill(0);
    // (Another tag of the dynamic section's made DT_TEXTREL: DT_GNU_HASH.)
    let hash = 0x6FFF_FEF5u64.to_le_bytes();
    let mut relocated = library.clone();
    let at = library.windows(8).position(|w| w == hash).unwrap();
    relocated[at..at + 8].copy_from_slice(&22u64.to_le_bytes());
    let cases = [
        (&library, "36", None),
        (&written, "36", Some("both written and run")),
        (&written, "25", None),
        (&bare, "25", Some("no section header")),
        (&relocated, "22", Some("DT_TEXTREL")),
    ];
    for (i, (data, target, why)) in cases.into_iter().enumerate() {
        let manifest = format!(
            "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" \
             package=\"a.b\"><uses-sdk android:targetSdkVersion=\"{target}\"/></manifest>"
        );
        let dex = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../testdata/dex/Program-035.dex"
        );
        let files: [(&str, &[u8]); 3] = [
            ("AndroidManifest.xml", manifest.as_bytes()),
            ("classes.dex", &std::fs::read(dex).unwrap()),
            ("lib/x86_64/libx.so", data),
        ];
        // (Each by its own name: what is read of an archive is kept.)
        let package = format!("app{i}.apk");
        t.write(&package, &stored(&files));
        let mut names = |_: &Subject<'_>| RunTime {
            calls: vec![Call {
                does: Does::Loads,
                routine: Some("System.loadLibrary".into()),
                address: 1,
                function: None,
                through: None,
                name: Some("x".into()),
                ordinal: None,
                known: Known::Certain,
                flags: None,
                unknown_flags: false,
                of: None,
                dep: None,
            }],
            ..RunTime::default()
        };
        let options = Options::default();
        let g = turbonop_deps::analyze_running(&t.path(&package), &options, &mut names).unwrap();
        let errors: Vec<&str> = g
            .problems
            .iter()
            .filter(|p| p.severity == Severity::Error)
            .map(|p| p.message.as_str())
            .collect();
        match why {
            None => assert!(errors.is_empty(), "{target}: {errors:?}"),
            Some(why) => assert!(
                errors.iter().any(|e| e.contains(why)),
                "{target}: {errors:?} {:?}",
                g.modules[1].status
            ),
        }
    }
}
