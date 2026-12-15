//! C++/WinRT through the `lib` personality: testdata/turbonop-lib/winrt's
//! `winrt.lib` (from tools/turbonop-lib/winrt: lib.exe's library of two of
//! windows-rs's interop clients, `strings` and `class`, and the harness's
//! `main`, cl 14.52 `/Od /Z7 /std:c++20 /EHsc`), whose members each hold
//! their own copies of C++/WinRT's inline functions and types. Its members
//! archived again without options are lib.exe's library byte for byte;
//! compacted, the library passes the self-check under `strict` and
//! `verify`, and links resolve against it with turbonop-link's resolver as
//! against lib.exe's (the precompiled-types member's PCH symbol, #151's
//! case, too).

use super::*;
use turbonop_linker::resolve::{self, Def, Referrer};
use turbonop_linker::{args, config};

/// Each client's `test`, renamed for its fixture (run.py's wrapper).
const TESTS: [&str; 2] = ["?interop_test_strings@@YAXXZ", "?interop_test_class@@YAXXZ"];

/// A directory with lib.exe's library (`lib.lib`) and its members, as the
/// files lib.exe archived (named as they were: `client_strings.obj`, ...).
/// Returns the directory and the members' names in the order lib.exe was
/// given them (the reverse of the library's: lib.exe reverses its command
/// line).
fn winrt_dir(name: &str) -> (PathBuf, Vec<String>) {
    let dir = scratch(name);
    let library = std::fs::read(testdata("turbonop-lib/winrt/winrt.lib")).unwrap();
    let archive = turbonop_archive::Archive::parse(&library).unwrap();
    let mut names = Vec::new();
    for m in archive.files() {
        let n = String::from_utf8(m.name.to_vec()).unwrap();
        std::fs::write(dir.join(&n), m.data).unwrap();
        names.push(n);
    }
    std::fs::write(dir.join("lib.lib"), &library).unwrap();
    names.reverse();
    (dir, names)
}

/// Resolves a program of `library` alone: main and both clients' tests
/// included, the default libraries left out (and what they would define
/// left undefined). Returns the members loaded, in order, and the names
/// left undefined, sorted.
fn resolve_with(dir: &Path, library: &str) -> (Vec<String>, Vec<String>) {
    let mut argv = vec![
        "/NODEFAULTLIB".to_owned(),
        "/FORCE:UNRESOLVED".to_owned(),
        "/SUBSYSTEM:CONSOLE".to_owned(),
        "/ENTRY:main".to_owned(),
        "/INCLUDE:main".to_owned(),
        format!("/ALTERNATENAME:?test@@YAXXZ={}", TESTS[0]),
    ];
    argv.extend(TESTS.iter().map(|t| format!("/INCLUDE:{t}")));
    let words = args::command_line(argv, None, None, &|f| std::fs::read(f)).unwrap();
    let mut diags = Vec::new();
    let mut config = config::parse(&words, &mut diags);
    config.inputs = vec![dir.join(library).display().to_string()];
    let mut errors = Vec::new();
    let resolved =
        resolve::resolve(config, &mut errors).unwrap_or_else(|| panic!("{library}: {errors:?}"));
    assert!(
        errors.iter().all(|e| !e.is_error()),
        "{library}: {errors:?}"
    );
    let loaded = resolved
        .files
        .iter()
        .filter_map(|f| {
            f.name
                .rsplit_once('(')
                .map(|(_, m)| m.trim_end_matches(')'))
        })
        .map(str::to_owned)
        .collect();
    let mut undefined: Vec<String> = resolved
        .globals
        .iter()
        .filter(|g| g.def == Def::Undefined && g.referenced_by != Referrer::NONE)
        .map(|g| String::from_utf8_lossy(g.name).into_owned())
        .collect();
    undefined.sort();
    undefined.dedup();
    (loaded, undefined)
}

#[test]
fn winrt_members_archive_as_lib_exe_archived_them() {
    let (dir, names) = winrt_dir("winrt-plain");
    assert_eq!(
        names,
        ["client_strings.obj", "client_class.obj", "main.obj"]
    );
    // No options at all (not even the tests' usual `--min-saving=0`).
    let mut args = w(&["/nologo", "/Brepro", "/OUT:plain.lib"]);
    args.extend(names.iter().cloned());
    let o = super::super::run(Flavor::Lib, &args, &env_in(&dir));
    assert_eq!(o.exit, 0, "{o:?}");
    assert!(
        std::fs::read(dir.join("plain.lib")).unwrap()
            == std::fs::read(dir.join("lib.lib")).unwrap(),
        "not lib.exe's bytes"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn winrt_compacts_verifies_and_resolves_as_lib_exe_s_library() {
    let (dir, names) = winrt_dir("winrt-compact");
    // As a build would: `compact` alone (its own budget and thresholds),
    // `strict` so that a fold the self-check rejects fails.
    let mut args = w(&[
        "/nologo",
        "/Brepro",
        "/TURBONOP:compact",
        "/TURBONOP:strict",
        "/TURBONOP:stats",
        "/OUT:compact.lib",
    ]);
    args.extend(names.iter().cloned());
    let o = super::super::run(Flavor::Lib, &args, &env_in(&dir));
    assert_eq!(o.exit, 0, "{o:?}");
    for line in [
        "turbonop-lib: self-check ",
        "turbonop-lib: types: ",
        " 3 of 3 members share them",
    ] {
        assert!(o.stdout.contains(line), "{line}\n{}", o.stdout);
    }
    assert!(!o.stdout.contains(" 0 groups folded"), "{}", o.stdout);
    let original = std::fs::read(dir.join("lib.lib")).unwrap();
    let compact = std::fs::read(dir.join("compact.lib")).unwrap();
    assert!(
        compact.len() < original.len() * 3 / 4,
        "{} of {} bytes",
        compact.len(),
        original.len()
    );
    // From outside: verify finds the compact library equivalent.
    let report = turbonop_verify::coff::library::verify(
        &original,
        &compact,
        &turbonop_verify::Options::default(),
    )
    .unwrap();
    assert!(report.passed(), "{}", report.text());
    // Links resolve against it as against lib.exe's: the same original
    // members load, in the same order, and the same names are left to the
    // default libraries; every name turbonop-lib made (the precompiled-types
    // member's PCH symbol, the synthesized members' anchors) resolves.
    let (loaded_lib, undefined_lib) = resolve_with(&dir, "lib.lib");
    let (loaded, undefined) = resolve_with(&dir, "compact.lib");
    assert_eq!(loaded_lib.len(), names.len(), "{loaded_lib:?}");
    let originals: Vec<&String> = loaded
        .iter()
        .filter(|m| !m.starts_with("turbonop-lib"))
        .collect();
    assert_eq!(originals, loaded_lib.iter().collect::<Vec<_>>());
    assert!(
        loaded.iter().any(|m| m.starts_with("turbonop-lib-types-")),
        "{loaded:?}"
    );
    assert_eq!(undefined, undefined_lib);
    assert!(
        !undefined
            .iter()
            .any(|n| n.starts_with("__@@_PchSym_") || n.starts_with("__turbonop")),
        "{undefined:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
