//! Applications in one file, against what .NET's bundler says it put where
//! (testdata/clr/bundle, tools/clr/bundle.py).

use std::path::PathBuf;

use turbonop_clr::bundle::{Bundle, BundledFile, FileKind, Host, host};

fn testdata(name: &str) -> Vec<u8> {
    let at = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    std::fs::read(at.join(name)).unwrap()
}

fn whole(data: &[u8]) -> Option<std::ops::Range<u64>> {
    Some(0..data.len() as u64)
}

fn read(data: &[u8]) -> Bundle {
    let Some(Host::WithBundle(offset)) = host(data, whole(data)) else {
        panic!("no bundle");
    };
    Bundle::parse(data, offset).unwrap()
}

/// A file as the bundler writes it: its type, offset, size, size compressed,
/// and name.
fn line(f: &BundledFile) -> String {
    let kind = match f.kind {
        FileKind::Assembly => "Assembly",
        FileKind::NativeLibrary => "NativeBinary",
        FileKind::Dependencies => "DepsJson",
        FileKind::RuntimeConfiguration => "RuntimeConfigJson",
        FileKind::Symbols => "Symbols",
        FileKind::Other(_) => "Unknown",
    };
    let compressed = f.compressed.unwrap_or(0);
    format!("{kind} {:x} {} {compressed} {}", f.offset, f.size, f.path)
}

#[test]
fn files_are_where_the_bundler_put_them() {
    for (name, version) in [
        ("app.exe", 6),
        ("compressed.exe", 6),
        ("net5.exe", 2),
        ("core3.exe", 1),
        ("app-linux", 6),
        ("app-macos", 6),
    ] {
        let data = testdata(&format!("clr/bundle/{name}"));
        let bundle = read(&data);
        assert_eq!(bundle.version, (version, 0), "{name}");
        assert_eq!(bundle.damage, None);
        assert_eq!(bundle.id.len(), 12, "{}", bundle.id);
        let said = String::from_utf8(testdata(&format!("clr/bundle/{name}.txt"))).unwrap();
        let said: Vec<&str> = said.lines().map(str::trim_end).collect();
        let lines: Vec<String> = bundle.files.iter().map(line).collect();
        assert_eq!(lines, said, "{name}");
        // It is all of the file after its host, but for a Mach-O file's code
        // signature (at a multiple of 16: 0xfade0cc0).
        let end = usize::try_from(bundle.range().end).unwrap();
        if name == "app-macos" {
            let signature = &data[end.next_multiple_of(16)..];
            assert!(signature.starts_with(&[0xfa, 0xde, 0x0c, 0xc0]));
        } else {
            assert_eq!(end, data.len(), "{name}");
        }
        for f in &bundle.files {
            let stored = f.stored(&data).unwrap();
            let fixture = match f.path.as_str() {
                "Lib.dll" => "Lib-2.dll",
                "data/notes.txt" => continue,
                other => other,
            };
            if f.compressed.is_none() {
                assert_eq!(
                    stored,
                    testdata(&format!("deps/dotnet/{fixture}")),
                    "{name}"
                );
            }
        }
        assert!(bundle.find("LIB.DLL").is_some() && bundle.find("none").is_none());
    }
}

#[test]
fn a_host_with_no_application_in_it() {
    let data = testdata("deps/dotnet/host.exe");
    assert_eq!(host(&data, whole(&data)), Some(Host::Alone));
    let data = testdata("clr/Hello.exe");
    assert_eq!(host(&data, whole(&data)), None);
}

/// Cut short or with any byte of its header changed, a bundle is read as far
/// as it goes.
#[test]
fn damaged_bundles() {
    let data = testdata("clr/bundle/compressed.exe");
    let bundle = read(&data);
    let start = usize::try_from(bundle.header.start).unwrap();
    for end in start..data.len() {
        let cut = Bundle::parse(&data[..end], bundle.header.start);
        assert!(cut.is_err() || cut.unwrap().damage.is_some(), "{end}");
    }
    let mut changed = data.clone();
    for at in start..data.len() {
        for value in [0, 1, 0x7f, 0xff] {
            changed[at] = value;
            if let Ok(b) = Bundle::parse(&changed, bundle.header.start) {
                let _ = b.range();
                for f in &b.files {
                    let _ = f.stored(&changed);
                }
            }
        }
        changed[at] = data[at];
    }
    assert!(Bundle::parse(&data, u64::MAX).is_err());
}
