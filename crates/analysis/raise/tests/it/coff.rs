//! COFF objects raised and lowered back: testdata's, every one that
//! raises, byte for byte.

use std::path::{Path, PathBuf};

use turbonop_raise::{Contents, RaiseError, SectionKind, coff};

fn walk(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        for e in std::fs::read_dir(path).unwrap().flatten() {
            walk(&e.path(), out);
        }
    } else if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("obj") || e.eq_ignore_ascii_case("lib"))
    {
        out.push(path.to_path_buf());
    }
}

/// Every object and library member under testdata (COFF's, and the
/// linker's tests'), raised and lowered: those that raise come back the
/// same, and their code is raised as code.
#[test]
fn testdata_round_trips() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    let mut paths = Vec::new();
    walk(&root, &mut paths);
    let (mut raised, mut code, mut opaque) = (0, 0, 0);
    for path in &paths {
        let data = std::fs::read(path).unwrap();
        let members: Vec<&[u8]> = if turbonop_archive::Archive::is_archive(&data) {
            match turbonop_archive::Archive::parse(&data) {
                Ok(a) => a.files().map(|m| m.data).collect(),
                Err(_) => continue,
            }
        } else {
            vec![&data[..]]
        };
        for member in members {
            let module = match coff::raise(member) {
                Ok(m) => m,
                Err(RaiseError::Opaque(_)) => {
                    opaque += 1;
                    continue;
                }
                Err(RaiseError::Read(_)) => continue,
                Err(e) => panic!("{}: {e}", path.display()),
            };
            raised += 1;
            for s in &module.sections {
                match (&s.contents, s.kind) {
                    (Contents::Code(_), _) => code += 1,
                    (_, SectionKind::Code) if module.isa.is_some() => {
                        panic!("{}: a code section kept as data", path.display())
                    }
                    _ => {}
                }
            }
            let out = coff::lower(&module).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            assert!(out == member, "{}: differs", path.display());
        }
    }
    assert!(raised > 400, "{raised} raised");
    assert!(code > 3000, "{code} code sections");
    assert!(opaque > 0);
}

/// Damaged objects: testdata's x64, x86, and ARM64 objects with bytes
/// changed, a few at a time, all over: raising never panics, and what
/// raises lowers back to the damaged bytes, exactly.
#[test]
fn damaged_objects_raise_exactly_or_not_at_all() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    let mut paths = Vec::new();
    walk(&root, &mut paths);
    paths.retain(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("obj")));
    paths.sort();
    let (mut tried, mut raised) = (0u32, 0u32);
    // (A small, fixed generator: the same damage every run.)
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for path in paths.iter().take(40) {
        let data = std::fs::read(path).unwrap();
        if coff::raise(&data).is_err() {
            continue;
        }
        for _ in 0..50 {
            let mut damaged = data.clone();
            let changes = 1 + next() % 4;
            for _ in 0..changes {
                let at = usize::try_from(next() % damaged.len() as u64).unwrap();
                damaged[at] = u8::try_from(next() & 0xFF).unwrap();
            }
            tried += 1;
            let Ok(module) = coff::raise(&damaged) else {
                continue;
            };
            raised += 1;
            let out = coff::lower(&module)
                .unwrap_or_else(|e| panic!("{}: raised, didn't lower: {e}", path.display()));
            assert!(out == damaged, "{}: damaged, differs", path.display());
        }
    }
    assert!(tried > 1000, "{tried} tried");
    assert!(raised > 0);
}
