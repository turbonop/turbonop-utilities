//! `hexcavator dump` of class files, DEX files, and archives of them: what
//! javap, dexdump, and aapt2 write of the same files.

use std::process::Command;

macro_rules! testdata {
    ($name:literal) => {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/", $name)
    };
}

fn dump(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("dump")
        .args(args)
        .output()
        .unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace('\r', "");
    (out.status.success(), text(&out.stdout), text(&out.stderr))
}

fn dumped(args: &[&str]) -> String {
    let (ok, out, err) = dump(args);
    assert!(ok && err.is_empty(), "{args:?}: {err}");
    out
}

fn expected(path: &str) -> String {
    String::from_utf8_lossy(&std::fs::read(path).unwrap()).replace('\r', "")
}

/// Everything of `text` from the line that starts with `start` on.
fn from<'a>(text: &'a str, start: &str) -> &'a str {
    let at = text
        .find(&format!("\n{start}"))
        .unwrap_or_else(|| panic!("no {start:?}: {text}"));
    &text[at..]
}

#[test]
fn a_class_as_javap_shows_it() {
    let class = testdata!("java/main/fixture/Color.class");
    let javap = expected(testdata!("java/main/fixture/Color.class.javap.txt"));
    let ours = dumped(&[class]);
    assert!(ours.starts_with(&format!("Classfile {class}\n  Size 1553 bytes\n")));
    let start = "  Compiled from \"Color.java\"\n";
    assert_eq!(from(&ours, start), from(&javap, start));
}

#[test]
fn a_dex_file_as_dexdump_shows_it() {
    let name = "Handmade-container.dex";
    let dex = testdata!("dex/Handmade-container.dex");
    let theirs = expected(testdata!("dex/Handmade-container.dex.txt"));
    let ours = dumped(&["/all", dex]).replace(dex, name);
    // The map is ours: dexdump shows none.
    let mut rest = String::new();
    let (mut in_map, mut maps) = (false, 0);
    for line in ours.split_inclusive('\n') {
        in_map |= line == "Map:\n";
        maps += usize::from(line == "Map:\n");
        if !in_map {
            rest += line;
        }
        in_map &= line != "\n";
    }
    assert_eq!(maps, 2);
    assert!(ours.contains("TYPE_CODE_ITEM"), "{ours}");
    assert!(rest == theirs, "not what dexdump shows");
}

/// A DEX file's header alone, and with what is asked for.
#[test]
fn a_dex_file_s_parts() {
    let dex = testdata!("dex/Sample-035.dex");
    let header = dumped(&[dex]);
    assert!(header.contains("DEX file header:") && header.contains("Map:"));
    assert!(!header.contains("Class descriptor"));
    let classes = dumped(&["/symbols", dex]);
    assert!(classes.contains("Class descriptor") && !classes.contains("return-void"));
    assert!(!classes.contains("DEX file header:"));
    assert!(dumped(&["/disasm", dex]).contains("return-void"));
}

#[test]
fn an_archive_s_entries_and_signing_block() {
    let apk = testdata!("android/release.apk");
    let text = dumped(&[apk]);
    assert!(text.contains("Entries: 10\n"), "{text}");
    assert!(
        text.contains("  stored    63e46ae1  2026-01-01 00:00:00  resources.arsc\n"),
        "{text}"
    );
    assert!(text.contains("APK Signature Scheme v2\n"), "{text}");
    // (apksigner says the same digest.)
    let signatures = expected(testdata!("android/release.apk.signatures.txt"));
    assert!(signatures.contains("Verified using v2 scheme"));
    assert!(!text.contains("Classfile") && !text.contains("Class descriptor"));
}

/// Everything in a package: its compiled XML and resource table as aapt2
/// shows them, its DEX files, its native libraries.
#[test]
fn what_is_in_a_package() {
    let apk = testdata!("android/debug.apk");
    let text = dumped(&["/all", apk]);
    for (entry, of) in [
        (
            "AndroidManifest.xml",
            testdata!("android/debug.apk.AndroidManifest.xml.txt"),
        ),
        (
            "resources.arsc",
            testdata!("android/debug.apk.resources.txt"),
        ),
    ] {
        let start = format!("{apk}!/{entry}:\n");
        // (aapt2 says first which kind of file it is of; and the first of
        // the resources' lines is enough here: turbonop-android compares
        // them all.)
        let theirs = expected(of);
        let theirs = theirs.strip_prefix("Binary APK\n").unwrap_or(&theirs);
        let first = theirs.lines().take(5).collect::<Vec<_>>().join("\n");
        assert!(text.contains(&format!("{start}{first}\n")), "{entry}");
    }
    assert!(text.contains("Processing '"));
    assert!(text.contains("libsample.so\nFormat: elf64"), "{text}");
    // One entry, by its own path.
    let manifest = format!("{apk}!/AndroidManifest.xml");
    let theirs = expected(testdata!("android/debug.apk.AndroidManifest.xml.txt"));
    assert_eq!(dumped(&[&manifest]), theirs);
}

/// The classes of the archives in an archive.
#[test]
fn the_classes_of_nested_archives() {
    let ear = testdata!("android/suite.ear");
    let text = dumped(&["/symbols", ear]);
    let nested = text.lines().filter(|l| {
        l.starts_with("Classfile ") && l.matches("!/").count() > 1 && l.ends_with(".class")
    });
    assert!(nested.count() > 0, "{text}");
}

/// What has no such part says so; what is damaged says how.
#[test]
fn what_can_t_be_shown() {
    let class = testdata!("java/main/fixture/Color.class");
    let (_, _, err) = dump(&["/imports", class]);
    assert!(err.contains("/imports"), "{err}");
    let data = std::fs::read(class).unwrap();
    let path = std::env::temp_dir().join(format!("turbonop-cut-{}.class", std::process::id()));
    std::fs::write(&path, &data[..700]).unwrap();
    let (ok, _, err) = dump(&[path.to_str().unwrap()]);
    let _ = std::fs::remove_file(&path);
    assert!(!ok && err.contains("turbonop-cut"), "{err}");
}
