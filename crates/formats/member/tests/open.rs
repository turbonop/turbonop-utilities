//! Files in the archives of `testdata/android`, opened by path.

use std::path::{Path, PathBuf};

use turbonop_global_alloc as _;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/android")
        .join(name)
}

#[test]
fn a_file_and_files_in_it() {
    let whole = std::fs::read(testdata("debug.apk")).unwrap();
    assert_eq!(
        *turbonop_member::open(testdata("debug.apk")).unwrap(),
        *whole
    );
    let library = testdata("debug.apk!/lib/arm64-v8a/libsample.so");
    assert!(
        turbonop_member::open(library)
            .unwrap()
            .starts_with(b"\x7fELF")
    );
    // (Compressed, as this one is.)
    let dex = turbonop_member::open(testdata("release.apk!/classes.dex")).unwrap();
    assert!(dex.starts_with(b"dex\n"));
    let nested = "suite.ear!/web.war!/WEB-INF/lib/shared.jar!/org/turbonop/shared/Shared.class";
    let class = turbonop_member::open(testdata(nested)).unwrap();
    assert!(class.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]));
}

#[test]
fn what_is_not_there() {
    let error = |name: &str| turbonop_member::open(testdata(name)).unwrap_err();
    let kind = std::io::ErrorKind::NotFound;
    assert_eq!(error("none.apk").kind(), kind);
    assert_eq!(error("none.apk!/classes.dex").kind(), kind);
    let e = error("debug.apk!/none.so");
    assert_eq!(e.kind(), kind);
    assert_eq!(e.to_string(), "the archive has no file none.so");
    assert!(error("debug.apk!/assets/notes.txt!/a").to_string().len() > 10);
    // (What isn't an archive has no files in it.)
    assert_eq!(
        error("README.md!/a").kind(),
        std::io::ErrorKind::InvalidData
    );
}

#[cfg(windows)]
#[test]
fn as_windows_writes_paths() {
    let library = testdata("debug.apk!\\lib\\arm64-v8a\\libsample.so");
    assert!(
        turbonop_member::open(library)
            .unwrap()
            .starts_with(b"\x7fELF")
    );
}
