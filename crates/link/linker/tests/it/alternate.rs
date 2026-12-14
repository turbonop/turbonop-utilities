//! `/ALTERNATENAME` targets are searched for in the order of the names
//! they stand for, as link.exe searches for them, not in the order the
//! directives give them.

use turbonop_linker::resolve;
use turbonop_linker::{args, config};

use crate::absolute::{Sym, object};
use crate::common::archive;

/// a.obj refers to `my_tick`, then b.obj to `my_sleep`; the alternate
/// names are given `my_sleep` first. link.exe 14.52 loads `real_tick`'s
/// member first (C++/WinRT names its imports `WINRT_IMPL_X=X` in every
/// object, all in one order: the order of a program's imports follows its
/// objects' references, not the directives).
#[test]
fn alternate_targets_load_in_the_order_of_the_names_they_stand_for() {
    let dir = std::env::temp_dir().join(format!("turbonop-link-alternate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // main calls my_tick and b; b calls my_sleep.
    let a = object(
        &[0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1), (6, 2)],
        &[
            Sym("main", 1, 0, 2),
            Sym("my_tick", 0, 0, 2),
            Sym("b", 0, 0, 2),
        ],
    );
    let b = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1)],
        &[Sym("b", 1, 0, 2), Sym("my_sleep", 0, 0, 2)],
    );
    let sleep = object(&[0xC3], &[], &[Sym("real_sleep", 1, 0, 2)]);
    let tick = object(&[0xC3], &[], &[Sym("real_tick", 1, 0, 2)]);
    let lib = archive(&[
        ("sleep.obj", &sleep, &["real_sleep"]),
        ("tick.obj", &tick, &["real_tick"]),
    ]);
    std::fs::write(dir.join("a.obj"), a).unwrap();
    std::fs::write(dir.join("b.obj"), b).unwrap();
    std::fs::write(dir.join("real.lib"), &lib).unwrap();
    let p = |f: &str| dir.join(f).display().to_string();
    for directives in [
        [
            "/ALTERNATENAME:my_sleep=real_sleep",
            "/ALTERNATENAME:my_tick=real_tick",
        ],
        [
            "/ALTERNATENAME:my_tick=real_tick",
            "/ALTERNATENAME:my_sleep=real_sleep",
        ],
    ] {
        let argv = [
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/NODEFAULTLIB",
            directives[0],
            directives[1],
        ]
        .map(str::to_owned);
        let words = args::command_line(argv, None, None, &|f| std::fs::read(f)).unwrap();
        let mut diags = Vec::new();
        let mut config = config::parse(&words, &mut diags);
        config.inputs = ["a.obj", "b.obj", "real.lib"].map(p).to_vec();
        let mut errors = Vec::new();
        let resolved =
            resolve::resolve(config, &mut errors).unwrap_or_else(|| panic!("{errors:?}"));
        assert!(errors.iter().all(|e| !e.is_error()), "{errors:?}");
        let loaded: Vec<&str> = resolved
            .files
            .iter()
            .map(|f| f.name.as_str())
            .filter(|n| n.contains("real.lib"))
            .collect();
        assert_eq!(loaded.len(), 2, "{loaded:?}");
        assert!(
            loaded[0].ends_with("(tick.obj)") && loaded[1].ends_with("(sleep.obj)"),
            "{directives:?}: {loaded:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A name that a hundred alternate names lead to is found for the code, the
/// map, and `/ORDER` alike: there is no most. (link.exe finds it where each
/// name between is referred to, as here by `/INCLUDE`.)
#[test]
fn alternate_names_lead_as_far_as_they_go() {
    let dir = std::env::temp_dir().join(format!("turbonop-link-names-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let a = object(
        &[0xE8, 0, 0, 0, 0, 0xC3, 0xCC, 0xCC, 0xC3],
        &[(1, 1)],
        &[
            Sym("main", 1, 0, 2),
            Sym("n0", 0, 0, 2),
            Sym("n100", 1, 8, 2),
        ],
    );
    std::fs::write(dir.join("a.obj"), a).unwrap();
    let p = |f: &str| dir.join(f).display().to_string();
    let mut argv = vec![
        "/ENTRY:main".to_owned(),
        "/SUBSYSTEM:CONSOLE".to_owned(),
        "/NODEFAULTLIB".to_owned(),
        format!("/MAP:{}", p("a.map")),
        format!("/OUT:{}", p("a.exe")),
    ];
    for n in 0..100 {
        argv.push(format!("/ALTERNATENAME:n{n}=n{}", n + 1));
        argv.push(format!("/INCLUDE:n{n}"));
    }
    let words = args::command_line(argv, None, None, &|f| std::fs::read(f)).unwrap();
    let mut config = config::parse(&words, &mut Vec::new());
    // (Not a word of the command line: elsewhere than on Windows, a path
    // from the root starts as an option does.)
    config.inputs = vec![p("a.obj")];
    let outcome = turbonop_linker::link::link(config);
    assert!(outcome.diagnostics.is_empty(), "{:?}", outcome.diagnostics);
    let map = std::fs::read_to_string(dir.join("a.map")).unwrap();
    let address = |name: &str| {
        let line = map
            .lines()
            .find(|l| l.split_whitespace().nth(1) == Some(name));
        line.map(|l| l.split_whitespace().next().unwrap().to_owned())
    };
    assert!(address("n0").is_some());
    assert_eq!(address("n0"), address("n100"));
    let _ = std::fs::remove_dir_all(&dir);
}
