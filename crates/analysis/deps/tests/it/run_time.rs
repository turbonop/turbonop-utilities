//! What modules load by name as they run: by each loader's rules, apart from
//! what they start with. (The names are given here; what finds them in code
//! has its own tests.)

use turbonop_deps::run_time::{Call, Does, Known, Of, RunTime, Subject};
use turbonop_deps::{Dep, DepKind, Found, Graph, ImportStatus, Need, Options, Status};

use crate::tree::Tree;

/// A call that does `does` with `name`.
fn call(does: Does, name: &str) -> Call {
    Call {
        does,
        routine: Some("a routine".into()),
        address: 1,
        function: None,
        through: None,
        name: Some(name.into()),
        ordinal: None,
        known: Known::Certain,
        flags: None,
        unknown_flags: false,
        of: None,
        dep: None,
    }
}

fn loads(name: &str) -> Call {
    call(Does::Loads, name)
}

fn with_flags(name: &str, flags: u32) -> Call {
    Call {
        flags: Some(flags),
        ..loads(name)
    }
}

/// What `image` loads, where the module of each file name makes these calls.
fn analyze(t: &Tree, image: &str, options: &Options, calls: &[(&str, Vec<Call>)]) -> Graph {
    let mut names = |s: &Subject<'_>| {
        let file = s.path.file_name().unwrap().to_str().unwrap();
        let of = calls.iter().find(|c| c.0 == file);
        RunTime {
            calls: of.map(|c| c.1.clone()).unwrap_or_default(),
            ..RunTime::default()
        }
    };
    turbonop_deps::analyze_running(&t.path(image), options, &mut names).unwrap()
}

fn by_name(g: &Graph) -> Vec<&Dep> {
    let deps = g.modules[0].deps.iter();
    deps.filter(|d| d.kind == DepKind::RunTime).collect()
}

/// The one library `image` loads by name.
fn status(t: &Tree, image: &str, options: &Options, one: Call) -> Status {
    let file = image.rsplit('/').next().unwrap();
    let g = analyze(t, image, options, &[(file, vec![one])]);
    let [d] = by_name(&g)[..] else {
        panic!("{:#?}", g.modules[0].deps);
    };
    g.modules[d.module].status.clone()
}

fn place(t: &Tree, status: &Status) -> String {
    match status {
        Status::Found { path, how } => {
            let path = path.strip_prefix(&t.root).unwrap_or(path);
            format!("{} ({how:?})", path.to_string_lossy().replace('\\', "/"))
        }
        Status::Missing { tried } => format!("missing, {} tried", tried.len()),
        Status::Unknown { .. } => "unknown".into(),
        other => format!("{other:?}"),
    }
}

fn windows() -> (Tree, Options) {
    let t = Tree::new("search/pe");
    t.put("plain.exe", &["app/main.exe"]).put(
        "who.dll",
        &["app/who.dll", "win/System32/who.dll", "path/who.dll"],
    );
    std::fs::create_dir_all(t.path("win/System32")).unwrap();
    let options = Options {
        sysroot: Some(t.path("win")),
        dirs: vec![t.path("path")],
        ..Options::default()
    };
    (t, options)
}

/// LoadLibraryEx's flags say where; a name without an extension is a DLL's;
/// a path is taken as it is.
#[test]
fn windows_search() {
    let (t, options) = windows();
    t.put("who.dll", &["app/other.dll", "win/System32/system.dll"])
        .put("who.dll", &["app/plugins/one.dll", "path/given.dll"]);
    let of = |c: Call| place(&t, &status(&t, "app/main.exe", &options, c));
    assert_eq!(of(loads("other")), "app/other.dll (AppDir)");
    assert_eq!(of(loads("other.")), "missing, 5 tried");
    assert_eq!(
        of(loads("system.dll")),
        "win/System32/system.dll (SystemDir)"
    );
    // LOAD_LIBRARY_SEARCH_SYSTEM32, _APPLICATION_DIR, _DEFAULT_DIRS.
    assert_eq!(of(with_flags("other.dll", 0x800)), "missing, 1 tried");
    assert_eq!(of(with_flags("system.dll", 0x200)), "missing, 1 tried");
    assert_eq!(
        of(with_flags("system.dll", 0x1000)),
        "win/System32/system.dll (SystemDir)"
    );
    assert_eq!(
        of(with_flags("given.dll", 0x400)),
        "path/given.dll (SearchDir)"
    );
    // (LOAD_WITH_ALTERED_SEARCH_PATH and the like aren't of directories.)
    assert_eq!(of(with_flags("other.dll", 0x8)), "app/other.dll (AppDir)");
    assert_eq!(
        of(loads("plugins\\one.dll")),
        "app/plugins/one.dll (AppDir)"
    );
    assert_eq!(
        of(loads("C:\\Windows\\System32\\system.dll")),
        "win/System32/system.dll (Path)"
    );
    // What isn't here to be told; no other computer is asked.
    for name in [
        "\\\\server\\share\\x.dll",
        "\\\\?\\C:\\x.dll",
        "..\\other.dll",
        "\\other.dll",
        "C:\\elsewhere\\other.dll",
        "C:\\a:b",
        "",
    ] {
        assert_eq!(of(loads(name)), "unknown", "{name}");
    }
}

/// It is no dependency: what is missing is no problem, and the process is as
/// it was. The same file under a name linked already is the same module.
#[test]
fn apart_from_the_dependencies() {
    let (t, options) = windows();
    let before = t.analyze("app/main.exe", &options);
    let calls = vec![
        loads("gone.dll"),
        loads("WHO.dll"),
        call(Does::Finds, "gone2.dll"),
    ];
    let g = analyze(&t, "app/main.exe", &options, &[("main.exe", calls)]);
    assert_eq!(before.problems, g.problems);
    assert_eq!(before.process, g.process);
    let deps = by_name(&g);
    assert_eq!(deps.len(), 2, "{deps:?}");
    assert!(matches!(
        g.modules[deps[0].module].status,
        Status::Missing { .. }
    ));
    assert_eq!(g.needs()[deps[0].module], Need::Later);
    assert_eq!(deps[1].module, g.modules[0].deps[0].module);
    let found = g.modules[0].run_time.as_ref().unwrap();
    // (What isn't loaded isn't found: GetModuleHandle loads nothing.)
    assert_eq!(found.calls[2].dep, None);
    assert!(!g.modules.iter().any(|m| m.name == "gone2.dll"));
    assert!(before.modules.iter().all(|m| m.run_time.is_none()));
}

/// What a library loaded by name loads is read only if asked for; and then
/// what that lacks is a warning.
#[test]
fn followed_when_asked() {
    let (t, options) = windows();
    t.put("plain.exe", &["app/plugin.dll"]);
    std::fs::remove_file(t.path("win/System32/who.dll")).unwrap();
    let calls = [
        ("main.exe", vec![loads("plugin.dll")]),
        ("plugin.dll", vec![loads("deeper.dll")]),
    ];
    let g = analyze(&t, "app/main.exe", &options, &calls);
    let plugin = &g.modules[by_name(&g)[0].module];
    assert!(!plugin.followed && plugin.deps.is_empty() && plugin.run_time.is_none());
    let options = Options {
        follow_run_time: true,
        ..options
    };
    let g = analyze(&t, "app/main.exe", &options, &calls);
    let plugin = &g.modules[by_name(&g)[0].module];
    assert!(plugin.followed);
    let names: Vec<&str> = plugin.deps.iter().map(|d| d.name.as_str()).collect();
    assert!(
        names.contains(&"who.dll") && names.contains(&"deeper.dll"),
        "{names:?}"
    );
}

/// A symbol looked up is checked, and is weak: missing, it is no failure.
#[test]
fn symbols_looked_up() {
    let t = Tree::new("dynamic");
    t.put("x64.exe", &["app/main.exe"])
        .put("plugin.dll", &["app/plugin.dll"]);
    std::fs::create_dir_all(t.path("win/System32")).unwrap();
    let options = Options {
        sysroot: Some(t.path("win")),
        ..Options::default()
    };
    let look = |name: Option<&str>, ordinal, address| Call {
        does: Does::LooksUp,
        name: name.map(Into::into),
        ordinal,
        address,
        of: Some(Of::Call(1)),
        ..loads("")
    };
    let calls = vec![
        loads("plugin.dll"),
        look(Some("plugin_start"), None, 2),
        look(Some("plugin_stop"), None, 3),
        look(None, Some(1), 4),
        look(None, Some(77), 5),
        // (Of a call that isn't there.)
        Call {
            of: Some(Of::Call(99)),
            ..look(Some("nothing"), None, 6)
        },
    ];
    let g = analyze(&t, "app/main.exe", &options, &[("main.exe", calls)]);
    let d = by_name(&g)[0];
    let found: Vec<(String, &ImportStatus)> =
        d.imports.iter().map(|i| (i.symbol(), &i.status)).collect();
    use ImportStatus::{Found as Is, Missing};
    assert_eq!(
        found,
        [
            ("plugin_start".into(), &Is),
            ("plugin_stop".into(), &Missing),
            ("#1".into(), &Is),
            ("#77".into(), &Missing)
        ]
    );
    assert!(d.imports.iter().all(|i| i.weak));
    assert!(g.modules[d.module].exports > 0);
}

/// dlopen: a name by the search, a path as it is; RTLD_NOLOAD loads nothing.
#[test]
fn linux() {
    let t = Tree::new("search/elf");
    t.put("ld-linux-x86-64.so.2", &["sys/lib64/ld-linux-x86-64.so.2"])
        .put("plain", &["app/main"])
        .put(
            "libx.so",
            &["sys/lib/libx.so", "sys/opt/liby.so", "sys/lib/libz.so"],
        )
        .put("libx.so", &["app/libw.so"]);
    let options = Options {
        sysroot: Some(t.path("sys")),
        ..Options::default()
    };
    let of = |c: Call| place(&t, &status(&t, "app/main", &options, c));
    assert_eq!(of(loads("libz.so")), "sys/lib/libz.so (DefaultDir)");
    assert_eq!(of(loads("/opt/liby.so")), "sys/opt/liby.so (Path)");
    assert_eq!(of(loads("$ORIGIN/libw.so")), "app/libw.so (Path)");
    assert_eq!(of(loads("./libw.so")), "unknown");
    assert!(of(loads("libw.so")).starts_with("missing"));
    let calls = vec![with_flags("libz.so", 0x5), with_flags("libx.so", 0x5)];
    let g = analyze(&t, "app/main", &options, &[("main", calls)]);
    let calls = &g.modules[0].run_time.as_ref().unwrap().calls;
    assert_eq!((calls[0].dep, calls[1].dep.is_some()), (None, true));
}

/// dlopen's names with no path are looked for in the run paths; a path
/// that isn't from the root is from a directory that isn't known.
#[test]
fn macos() {
    let t = Tree::new("dynamic");
    t.put("arm64.macho", &["app/main"])
        .put("libplugin.dylib", &["app/libplugin.dylib"]);
    std::fs::create_dir_all(t.path("root")).unwrap();
    let options = Options {
        sysroot: Some(t.path("root")),
        ..Options::default()
    };
    let of = |c: Call| status(&t, "app/main", &options, c);
    for name in ["libplugin.dylib", "@rpath/libplugin.dylib"] {
        assert!(
            matches!(
                of(loads(name)),
                Status::Found {
                    how: Found::Rpath,
                    ..
                }
            ),
            "{name}"
        );
    }
    assert_eq!(place(&t, &of(loads("sub/libplugin.dylib"))), "unknown");
    assert_eq!(of(loads("/usr/lib/libz.dylib")), Status::SharedCache);
}
