//! The Linux loaders' rules. Each was seen by running glibc 2.43 or musl
//! 1.2.5 over a program and libraries laid out as here.

use turbonop_deps::{Found, Graph, Options, Severity, Status};

use crate::tree::{Tree, loads};

const LOADER: &str = "sys/lib64/ld-linux-x86-64.so.2";
const MUSL: &str = "sys/lib/ld-musl-x86_64.so.1";

/// A tree with a system root, `sys`, that has the loaders.
fn tree() -> Tree {
    let t = Tree::new("search/elf");
    t.put("ld-linux-x86-64.so.2", &[LOADER])
        .put("ld-musl-x86_64.so.1", &[MUSL]);
    t
}

fn options(t: &Tree) -> Options {
    Options {
        sysroot: Some(t.path("sys")),
        ..Options::default()
    }
}

/// Where the program `app/<fixture>` finds `libx.so`, by each of `places`
/// it is in at first, each taken away once it is found there: the order of
/// the search.
fn order(t: &Tree, fixture: &str, places: &[&str], options: &Options) -> Vec<String> {
    t.put(fixture, &["app/main"]).put("libx.so", places);
    let mut found = Vec::new();
    for _ in 0..=places.len() {
        let g = t.analyze("app/main", options);
        let m = loads(&g, 0, "libx.so");
        let place = t.place(m);
        let gone = matches!(m.status, Status::Found { .. });
        found.push(place.clone());
        if !gone {
            break;
        }
        std::fs::remove_file(t.path(&place)).unwrap();
    }
    found
}

/// The directories built into the loader are its own strings', not a table
/// of ours; and only they are searched without a cache or configuration.
#[test]
fn built_in_directories() {
    let t = tree();
    let everywhere = [
        "sys/lib/x86_64-linux-gnu/libx.so",
        "sys/usr/lib/libx.so",
        "sys/lib/libx.so",
        "sys/usr/lib/built-in/libx.so",
        "sys/lib/built-in/libx.so",
        "sys/lib64/libx.so",
        "app/libx.so",
    ];
    assert_eq!(
        order(&t, "plain", &everywhere, &options(&t)),
        [
            "sys/lib/built-in/libx.so",
            "sys/usr/lib/built-in/libx.so",
            "sys/lib/libx.so",
            "sys/usr/lib/libx.so",
            "Missing"
        ]
    );
}

/// `DT_RPATH` comes before `LD_LIBRARY_PATH`, `DT_RUNPATH` after.
#[test]
fn run_paths_and_library_path() {
    let places = [
        "app/one/libx.so",
        "sys/opt/two/libx.so",
        "given/libx.so",
        "sys/lib/libx.so",
    ];
    let t = tree();
    let given = Options {
        dirs: vec![t.path("given")],
        ..options(&t)
    };
    assert_eq!(
        order(&t, "rpath", &places, &given),
        [
            "app/one/libx.so",
            "sys/opt/two/libx.so",
            "given/libx.so",
            "sys/lib/libx.so",
            "Missing"
        ]
    );
    let t = tree();
    let given = Options {
        dirs: vec![t.path("given")],
        ..options(&t)
    };
    assert_eq!(
        order(&t, "runpath", &places, &given),
        [
            "given/libx.so",
            "app/one/libx.so",
            "sys/opt/two/libx.so",
            "sys/lib/libx.so",
            "Missing"
        ]
    );
}

/// An empty entry of a run path is the current directory (here, the
/// program's).
#[test]
fn empty_entry() {
    let t = tree();
    assert_eq!(
        order(
            &t,
            "empty-entry",
            &["sys/opt/two/libx.so", "app/libx.so"],
            &options(&t)
        ),
        ["app/libx.so", "sys/opt/two/libx.so", "Missing"]
    );
}

/// `$LIB` is the loader's first built-in directory; what only starts like a
/// token, and one it doesn't know, stay as they are.
#[test]
fn tokens() {
    let t = tree();
    assert_eq!(
        order(
            &t,
            "token",
            &[
                "sys/opt/${NONE}/libx.so",
                "sys/opt/$ORIGINAL/libx.so",
                "sys/opt/lib/built-in/libx.so",
                "sys/opt/lib64/libx.so",
            ],
            &options(&t)
        ),
        [
            "sys/opt/lib/built-in/libx.so",
            "sys/opt/$ORIGINAL/libx.so",
            "sys/opt/${NONE}/libx.so",
            "Missing"
        ]
    );
}

/// `$PLATFORM` is the processor's name, and a path with it is none where
/// Linux has no name for one.
#[test]
fn platform() {
    use turbonop_elf::Machine;
    for (machine, name) in [
        (Machine::X86_64, Some("x86_64")),
        (Machine::AARCH64, Some("aarch64")),
        (Machine::RISCV, None),
    ] {
        let t = tree();
        let of_machine = |fixture: &str| {
            let mut data = t.fixture(fixture);
            data[0x12..0x14].copy_from_slice(&machine.0.to_le_bytes());
            data
        };
        let mut program = of_machine("token");
        let at = program
            .windows(9)
            .position(|w| w == b"$ORIGINAL")
            .expect("the token");
        program[at..at + 9].copy_from_slice(b"$PLATFORM");
        t.write("app/main", &program)
            .write(LOADER, &of_machine("ld-linux-x86-64.so.2"));
        let place = format!("sys/opt/{}/libx.so", name.unwrap_or("$PLATFORM"));
        t.write(&place, &of_machine("libx.so"));
        let g = t.analyze("app/main", &options(&t));
        let expected = if name.is_some() { &place } else { "Missing" };
        assert_eq!(t.place(loads(&g, 0, "libx.so")), expected, "{machine:?}");
        let noted = g.notes.iter().any(|n| n.contains("$PLATFORM"));
        assert_eq!(noted, machine != Machine::AARCH64, "{:?}", g.notes);
    }
}

/// A library a loader has already, by its `DT_SONAME`, is that one again,
/// though another would be found.
#[test]
fn already_loaded() {
    let t = tree();
    t.put("both-rpath", &["app/main"])
        .put("liby-runpath.so", &["app/one/liby.so"])
        .put("libx.so", &["app/one/libx.so", "app/one/of-y/libx.so"]);
    let g = t.analyze("app/main", &options(&t));
    assert_eq!(t.place(loads(&g, 0, "libx.so")), "app/one/libx.so");
    let y = index(&g, "liby.so");
    assert_eq!(t.place(loads(&g, y, "libx.so")), "app/one/libx.so");
    assert_eq!(g.modules.len(), 4);
}

fn index(g: &Graph, name: &str) -> usize {
    g.modules.iter().position(|m| m.name == name).unwrap()
}

/// A library's `DT_RUNPATH` is for its own libraries, and stops its
/// loaders' `DT_RPATH`; its `DT_RPATH` comes before theirs.
#[test]
fn inherited_run_paths() {
    for (fixture, first) in [
        ("liby-rpath.so", "app/one/of-y/libx.so"),
        ("liby-runpath.so", "app/one/of-y/libx.so"),
        ("liby.so", "app/one/libx.so"),
    ] {
        let t = tree();
        // (The library alone needs libx: the program needs it after.)
        t.put("both-rpath", &["app/main"])
            .put(fixture, &["app/one/liby.so"])
            .put("libx.so", &[first]);
        let g = t.analyze("app/main", &options(&t));
        let y = index(&g, "liby.so");
        assert_eq!(t.place(loads(&g, y, "libx.so")), first, "{fixture}");
    }
}

/// A file for another machine is passed over; one that isn't ELF, an empty
/// one, and a directory end the search.
#[test]
fn files_that_are_no_library() {
    let t = tree();
    t.put("runpath", &["app/main"])
        .put("libx.so", &["sys/opt/two/libx.so"]);
    let mut arm = t.fixture("libx.so");
    // (`e_machine`: AArch64.)
    arm[18] = 183;
    t.write("app/one/libx.so", &arm);
    let find = || {
        let g = t.analyze("app/main", &options(&t));
        (t.place(loads(&g, 0, "libx.so")), g)
    };
    assert_eq!(find().0, "sys/opt/two/libx.so");
    for bad in [&b"not a library"[..], b""] {
        t.write("app/one/libx.so", bad);
        let (place, g) = find();
        assert_eq!(place, "Unreadable");
        assert!(
            g.problems
                .iter()
                .any(|p| p.severity == Severity::Error
                    && p.message.contains("the loader stops there"))
        );
    }
    std::fs::remove_file(t.path("app/one/libx.so")).unwrap();
    std::fs::create_dir(t.path("app/one/libx.so")).unwrap();
    assert_eq!(find().0, "Unreadable");
}

/// An `ld.so.cache` (as `ldconfig` 2.43 writes one) of (name, path,
/// `glibc-hwcaps` level's index).
fn cache(entries: &[(&str, &str, Option<u32>)]) -> Vec<u8> {
    let base = u32::try_from(48 + 24 * entries.len()).unwrap();
    let mut strings: Vec<u8> = Vec::new();
    let mut add = |s: &str| {
        let at = base + u32::try_from(strings.len()).unwrap();
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        at
    };
    let mut table = Vec::new();
    for (name, path, level) in entries {
        let high = if level.is_some() { 0x4000_0000 } else { 0 };
        for w in [0x303, add(name), add(path), 0, level.unwrap_or(0), high] {
            table.extend_from_slice(&u32::to_le_bytes(w));
        }
    }
    let levels = [add("x86-64-v2"), add("x86-64-v3")];
    while !strings.len().is_multiple_of(4) {
        strings.push(0);
    }
    let at = base + u32::try_from(strings.len()).unwrap();
    let mut out = b"glibc-ld.so.cache1.1".to_vec();
    let count = u32::try_from(entries.len()).unwrap();
    for w in [count, at - base, 2, at, 0, 0, 0] {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.extend(table);
    out.extend(strings);
    for w in [0xEAA4_2174, 1, 1, 0, at + 24, 8, levels[0], levels[1]] {
        out.extend_from_slice(&u32::to_le_bytes(w));
    }
    out
}

/// The cache, not `ld.so.conf`, says where a library is; its first entry
/// gone, the loader goes on to its own directories, not the cache's next.
#[test]
fn the_cache() {
    let t = tree();
    t.write("sys/etc/ld.so.conf", b"/opt/conf\n")
        .write(
            "sys/etc/ld.so.cache",
            &cache(&[
                ("libx.so", "/opt/first/libx.so", None),
                ("libx.so", "/opt/second/libx.so", None),
                ("libc.so.6", "/lib/libc.so.6", None),
            ]),
        )
        .put("libc.so.6", &["sys/lib/libc.so.6"]);
    let options = options(&t);
    assert_eq!(
        order(
            &t,
            "plain",
            &[
                "sys/opt/conf/libx.so",
                "sys/opt/second/libx.so",
                "sys/opt/first/libx.so",
                "sys/lib/libx.so",
            ],
            &options
        ),
        ["sys/opt/first/libx.so", "sys/lib/libx.so", "Missing"]
    );
    t.put("libx.so", &["sys/opt/first/libx.so"]);
    let g = t.analyze("app/main", &options);
    let m = loads(&g, 0, "libx.so");
    assert!(matches!(
        m.status,
        Status::Found {
            how: Found::Cache,
            ..
        }
    ));
}

/// Without a cache: found by `ld.so.conf`, and said to need one.
#[test]
fn no_cache() {
    let t = tree();
    t.put("plain", &["app/main"])
        .put("libx.so", &["sys/opt/conf/libx.so"])
        .write("sys/etc/ld.so.conf", b"# libraries\ninclude ld.d/*.conf\n")
        .write("sys/etc/ld.d/a.conf", b"/opt/conf # ours\n");
    let g = t.analyze("app/main", &options(&t));
    assert_eq!(t.place(loads(&g, 0, "libx.so")), "sys/opt/conf/libx.so");
    assert!(
        g.notes.iter().any(|n| n.contains("no /etc/ld.so.cache")),
        "{:?}",
        g.notes
    );
}

/// `glibc-hwcaps`: the processor's highest level first, in each directory;
/// the baseline has none, and what another would load is said.
#[test]
fn processor_levels() {
    let v2 = "sys/lib/glibc-hwcaps/x86-64-v2/libx.so";
    let v3 = "sys/lib/glibc-hwcaps/x86-64-v3/libx.so";
    let t = tree();
    t.put("plain", &["app/main"])
        .put("libx.so", &["sys/lib/libx.so", v2, v3]);
    let find = |cpu: Option<&str>| {
        let g = t.analyze(
            "app/main",
            &Options {
                cpu: cpu.map(str::to_string),
                ..options(&t)
            },
        );
        let m = loads(&g, 0, "libx.so");
        let others: Vec<&str> = m.by_processor.iter().map(|(l, _)| l.as_str()).collect();
        (t.place(m), others.join(" "))
    };
    assert_eq!(
        find(None),
        ("sys/lib/libx.so".into(), "x86-64-v2 x86-64-v3".into())
    );
    assert_eq!(find(Some("x86-64-v2")).0, v2);
    assert_eq!(find(Some("x86-64-v3")).0, v3);
    assert_eq!(find(Some("x86-64-v4")).0, v3);
    // By the cache, whose entries have the levels.
    t.write(
        "sys/etc/ld.so.cache",
        &cache(&[
            ("libx.so", "/opt/glibc-hwcaps/x86-64-v2/libx.so", Some(0)),
            ("libx.so", "/opt/libx.so", None),
        ]),
    )
    .put(
        "libx.so",
        &["sys/opt/libx.so", "sys/opt/glibc-hwcaps/x86-64-v2/libx.so"],
    );
    assert_eq!(find(None).0, "sys/opt/libx.so");
    assert_eq!(
        find(Some("x86-64-v3")).0,
        "sys/opt/glibc-hwcaps/x86-64-v2/libx.so"
    );
}

/// `DF_1_NODEFLIB`: neither the default directories nor what the cache has
/// in them.
#[test]
fn no_default_directories() {
    let t = tree();
    t.put("nodefaultlib", &["app/main"])
        .put("libx.so", &["sys/lib/libx.so"]);
    let g = t.analyze("app/main", &options(&t));
    assert_eq!(t.place(loads(&g, 0, "libx.so")), "Missing");
    t.write(
        "sys/etc/ld.so.cache",
        &cache(&[("libx.so", "/lib/libx.so", None)]),
    );
    let g = t.analyze("app/main", &options(&t));
    assert_eq!(t.place(loads(&g, 0, "libx.so")), "Missing");
}

/// `/etc/ld.so.preload`: before what the program needs; one missing is only
/// said.
#[test]
fn preloaded() {
    let t = tree();
    t.put("plain", &["app/main"])
        .put("libx.so", &["sys/lib/libx.so"])
        .put("liby.so", &["sys/opt/liby.so"])
        .write("sys/etc/ld.so.preload", b"/opt/liby.so libgone.so\n");
    let g = t.analyze("app/main", &options(&t));
    let names: Vec<&str> = g.modules[0].deps.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "/lib64/ld-linux-x86-64.so.2",
            "/opt/liby.so",
            "libgone.so",
            "libx.so"
        ]
    );
    let problems: Vec<Severity> = g.problems.iter().map(|p| p.severity).collect();
    assert_eq!(problems, [Severity::Warning], "{:?}", g.problems);
}

/// Filters: the library stood for must be there; an auxiliary one needn't;
/// an audit library neither, and it isn't the program's.
#[test]
fn filters() {
    for (kind, severity) in [
        ("filter", Some(Severity::Error)),
        ("auxiliary", Some(Severity::Warning)),
    ] {
        let t = tree();
        t.put(kind, &["app/main"]).put(
            &format!("lib{kind}.so"),
            &[&format!("sys/lib/lib{kind}.so")],
        );
        let g = t.analyze("app/main", &options(&t));
        let worst = g.problems.iter().map(|p| p.severity).min();
        assert_eq!(worst, severity, "{:?}", g.problems);
        t.put("libx.so", &["sys/lib/libx.so"]);
        let g = t.analyze("app/main", &options(&t));
        assert!(g.problems.is_empty(), "{:?}", g.problems);
        let filter = index(&g, &format!("lib{kind}.so"));
        assert_eq!(t.place(loads(&g, filter, "libx.so")), "sys/lib/libx.so");
    }
    let t = tree();
    t.put("audit", &["app/main"])
        .put("libx.so", &["sys/lib/libx.so"]);
    let g = t.analyze("app/main", &options(&t));
    assert_eq!(g.problems[0].severity, Severity::Warning);
    t.put("libaudit.so", &["sys/lib/libaudit.so"]);
    let g = t.analyze("app/main", &options(&t));
    assert!(g.problems.is_empty(), "{:?}", g.problems);
    let audit = index(&g, "libaudit.so");
    assert!(!g.process.startup.contains(&audit));
}

/// A version the library doesn't define: an error, used or not; a library
/// without any versions: only a warning.
#[test]
fn versions() {
    let t = tree();
    t.put("versions", &["app/main"])
        .put("libv.so", &["sys/lib/libv.so"]);
    let g = t.analyze("app/main", &options(&t));
    let shown: Vec<(Severity, &str)> = g
        .problems
        .iter()
        .map(|p| (p.severity, p.message.as_str()))
        .collect();
    assert_eq!(
        shown,
        [(
            Severity::Error,
            "main needs version V2 of libv.so, which libv.so doesn't define"
        )]
    );
    t.put("libv-none.so", &["sys/lib/libv.so"]);
    let g = t.analyze("app/main", &options(&t));
    assert_eq!(g.problems.len(), 1, "{:?}", g.problems);
    assert_eq!(g.problems[0].severity, Severity::Warning);
}

/// Packed relocations must be said in what is needed of the C library.
#[test]
fn packed_relocations() {
    let t = tree();
    t.put("relr", &["app/main"])
        .put("libc.so.6", &["sys/lib/libc.so.6"]);
    let g = t.analyze("app/main", &options(&t));
    assert_eq!(g.problems.len(), 1, "{:?}", g.problems);
    assert!(g.problems[0].message.contains("GLIBC_ABI_DT_RELR"));
    assert_eq!(g.problems[0].severity, Severity::Error);
    // Said, but of a C library that doesn't know them.
    t.put("relr-said", &["app/main"]);
    let g = t.analyze("app/main", &options(&t));
    assert_eq!(g.problems.len(), 1, "{:?}", g.problems);
    assert!(
        g.problems[0]
            .message
            .contains("needs version GLIBC_ABI_DT_RELR")
    );
}

/// musl: `LD_LIBRARY_PATH`, the run paths (a `DT_RUNPATH` for its
/// libraries' own too; none with an unknown token), then its path file or
/// its built-in directories; its own names are itself.
#[test]
fn musl() {
    let t = tree();
    t.put("musl-plain", &["app/main"])
        .put("libx.so", &["sys/usr/local/lib/libx.so"]);
    let g = t.analyze("app/main", &options(&t));
    assert_eq!(
        t.place(loads(&g, 0, "libx.so")),
        "sys/usr/local/lib/libx.so"
    );
    // (`libc.so.6`: musl's loader takes any `libc.` for itself.)
    assert_eq!(t.place(loads(&g, 0, "libc.so.6")), MUSL);
    assert!(g.problems.is_empty(), "{:?}", g.problems);
    t.put("libx.so", &["sys/opt/libx.so"])
        .write("sys/etc/ld-musl-x86_64.path", b"/opt\n/none");
    let g = t.analyze("app/main", &options(&t));
    assert_eq!(t.place(loads(&g, 0, "libx.so")), "sys/opt/libx.so");
    // A file that isn't one, first: it is taken, and fails.
    t.write("given/libx.so", b"text");
    let given = Options {
        dirs: vec![t.path("given")],
        ..options(&t)
    };
    let g = t.analyze("app/main", &given);
    assert_eq!(t.place(loads(&g, 0, "libx.so")), "Unreadable");
    // A run path with a token it doesn't know isn't one at all.
    let t = tree();
    t.put("musl", &["app/main"])
        .put("libx.so", &["app/one/libx.so"]);
    let g = t.analyze("app/main", &options(&t));
    assert_eq!(t.place(loads(&g, 0, "libx.so")), "Missing");
}

/// Links in a system's files are from its root, not this machine's.
#[cfg(unix)]
#[test]
fn links() {
    let t = tree();
    t.put("plain", &["app/main"])
        .put("libx.so", &["sys/opt/libx.so.1"]);
    std::os::unix::fs::symlink("/opt/libx.so.1", t.path("sys/lib/libx.so")).unwrap();
    let g = t.analyze("app/main", &options(&t));
    assert_eq!(t.place(loads(&g, 0, "libx.so")), "sys/lib/libx.so");
}

/// Hostile names: no panic, nothing opened out of the tree.
#[test]
fn damaged() {
    let t = tree();
    t.put("libx.so", &["sys/lib/libx.so"]);
    let good = t.fixture("rpath");
    for at in (0..good.len()).step_by(3) {
        let mut bad = good.clone();
        bad[at] ^= 0xFF;
        t.write("app/main", &bad);
        let _ = turbonop_deps::analyze(&t.path("app/main"), &options(&t));
    }
}
