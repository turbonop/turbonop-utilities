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

fn library(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(name)
}

/// The names of `library`'s members.
fn names(data: &[u8]) -> Vec<String> {
    let library = turbonop_archive::Archive::parse(data).unwrap();
    let name = |m: turbonop_archive::Member<'_>| String::from_utf8_lossy(&m.name).into_owned();
    library.files().map(name).collect()
}

/// Every member of libraries of each kind, by the name it has there and by
/// its file name.
#[test]
fn members_of_libraries() {
    for file in [
        "coff/objects.lib",
        "elf/program.a",
        "macho/libprogram-arm64.a",
        "llvm-bitcode/libbitcode.a",
    ] {
        let data = std::fs::read(library(file)).unwrap();
        let archive = turbonop_archive::Archive::parse(&data).unwrap();
        let mut count = 0;
        for member in archive.files() {
            let name = String::from_utf8_lossy(&member.name).into_owned();
            let last = name.rsplit(['/', '\\']).next().unwrap();
            for by in [name.as_str(), last] {
                let read = turbonop_member::open(library(&format!("{file}!/{by}"))).unwrap();
                assert_eq!(*read, *member.data, "{file}: {by}");
            }
            count += 1;
        }
        assert!(count > 0, "{file}");
        let e = turbonop_member::open(library(&format!("{file}!/none.o"))).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(e.to_string(), "the library has no member none.o");
    }
}

/// An archive of `members`, as GNU ar writes short names.
fn archive(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        let header = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            644,
            data.len()
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

/// Of several members with one name, each by its number; of ones in
/// several directories, by those.
#[test]
fn members_with_one_name() {
    let directory = std::env::temp_dir().join(format!("turbonop-member-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("same.lib");
    let members: [(&str, &[u8]); 5] = [
        ("a.obj/", b"first"),
        ("a.obj/", b"second"),
        ("x\\b.obj/", b"x's"),
        ("y\\b.obj/", b"y's"),
        ("c#1.obj/", b"sharp"),
    ];
    let data = archive(&members);
    assert_eq!(
        names(&data),
        ["a.obj", "a.obj", "x\\b.obj", "y\\b.obj", "c#1.obj"]
    );
    std::fs::write(&file, &data).unwrap();
    let open = |name: &str| turbonop_member::open(format!("{}!/{name}", file.display()));
    assert_eq!(&*open("a.obj#1").unwrap(), b"first");
    assert_eq!(&*open("a.obj#2").unwrap(), b"second");
    assert_eq!(&*open("y/b.obj").unwrap(), b"y's");
    assert_eq!(&*open("c#1.obj").unwrap(), b"sharp");
    let error = |name: &str| open(name).unwrap_err().to_string();
    assert_eq!(
        error("a.obj"),
        "the library has 2 members a.obj: give one of a.obj#1, a.obj#2"
    );
    assert_eq!(
        error("b.obj"),
        "the library has 2 members b.obj: give one of x/b.obj, y/b.obj"
    );
    assert_eq!(error("a.obj#3"), "the library has 2 members a.obj, not 3");
    // (A thin library's are files beside it.)
    let thin = directory.join("thin.a");
    std::fs::write(directory.join("t.o"), b"thin's").unwrap();
    let mut data = b"!<thin>\n".to_vec();
    data.extend_from_slice(&archive(&[("t.o/", b"thin's")])[8..68]);
    std::fs::write(&thin, &data).unwrap();
    let read = turbonop_member::open(format!("{}!/t.o", thin.display())).unwrap();
    assert_eq!(&*read, b"thin's");
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The files of a .NET application in one file, stored or compressed.
#[test]
fn a_dotnet_applications_files() {
    let at = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    let library = std::fs::read(at.join("deps/dotnet/Lib-2.dll")).unwrap();
    for name in [
        "app.exe",
        "compressed.exe",
        "net5.exe",
        "core3.exe",
        "app-linux",
        "app-macos",
    ] {
        let file =
            |path: &str| turbonop_member::open(at.join(format!("clr/bundle/{name}!/{path}")));
        assert_eq!(*file("Lib.dll").unwrap(), *library, "{name}");
        let notes = file("data/notes.txt").unwrap();
        assert!(notes.starts_with(b"Neither an assembly"), "{name}");
        let missing = file("none.dll").unwrap_err();
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound, "{name}");
    }
}
