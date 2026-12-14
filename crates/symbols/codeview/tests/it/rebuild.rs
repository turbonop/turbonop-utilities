//! The rebuild example's checks on the committed fixtures: the COFF
//! objects under `testdata/codeview` and `testdata/coff` (MSVC's and
//! clang's, x64, x86, and ARM64: optimized code's live ranges, inline
//! sites, lexical blocks), and the PDBs under `testdata`: the identity
//! gives every function's records, line table, and section back byte for
//! byte, and random moves of each function's pieces answer at each byte's
//! new offset what the original answered at its old one.

use crate::rebuild_check::{Stats, check_object, check_pdb};

fn testdata() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata")
}

/// A file's name for the checks, which seeds their random moves: its path
/// under `testdata`, with `/` between components, the same on every
/// platform and checkout.
fn name(path: &std::path::Path) -> String {
    let relative = path.strip_prefix(testdata()).unwrap_or(path);
    let parts: Vec<String> = relative
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.join("/")
}

fn files(dir: &std::path::Path, extension: &str, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            files(&p, extension, out);
        } else if p.extension().is_some_and(|e| e == extension) {
            out.push(p);
        }
    }
}

fn assert_clean(st: &Stats) {
    let failures: Vec<_> = st
        .failures
        .iter()
        .map(|(k, (n, ex))| format!("{n} {k}: {ex:?}"))
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn objects() {
    let mut paths = Vec::new();
    for dir in ["codeview", "coff"] {
        files(&testdata().join(dir), "obj", &mut paths);
    }
    let mut st = Stats::default();
    for p in &paths {
        let data = std::fs::read(p).unwrap();
        check_object(&data, &name(p), 3, 1, &mut st);
    }
    crate::rebuild_check::report(&st);
    assert_clean(&st);
    assert_eq!(st.identity_exact, st.functions);
    assert_eq!(st.pieces_exact, st.functions);
    assert_eq!(st.sections_identical, st.sections);
    assert!(st.functions >= 100, "{}", st.functions);
    assert!(st.moved_functions >= 100, "{}", st.moved_functions);
    assert!(st.widenings > 0);
}

#[test]
fn pdbs() {
    let mut paths = Vec::new();
    files(&testdata(), "pdb", &mut paths);
    let mut st = Stats::default();
    for p in &paths {
        let data = std::fs::read(p).unwrap();
        check_pdb(&data, &name(p), 1, 1, &mut st);
    }
    crate::rebuild_check::report(&st);
    assert_clean(&st);
    assert_eq!(st.identity_exact, st.functions);
    assert_eq!(st.sections_identical, st.sections);
    assert!(st.functions >= 1000, "{}", st.functions);
}
