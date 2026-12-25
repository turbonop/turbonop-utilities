//! What wastes space in class files, DEX files, and archives of them.

use turbonop_advice::packaging::{Group, Item, Kind, find, recommendations};

use crate::archive::stored;

fn testdata(name: &str) -> Vec<u8> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/");
    std::fs::read(format!("{root}{name}")).unwrap()
}

fn items(groups: &[Group], kind: Kind) -> Vec<Item> {
    let of = groups.iter().find(|g| g.kind == kind);
    of.map(|g| g.items.clone()).unwrap_or_default()
}

/// A library in an application, and in a web application in it: one
/// finding, not another for each of its files.
#[test]
fn identical_files_in_nested_archives() {
    let found = find(&testdata("android/suite.ear"));
    let same = items(&found, Kind::IdenticalFiles);
    assert_eq!(same.len(), 1, "{same:?}");
    assert_eq!(
        same[0].places,
        ["lib/shared.jar", "web.war!/WEB-INF/lib/shared.jar"]
    );
    // (Its classes are not defined twice besides.)
    assert!(items(&found, Kind::DuplicateClasses).is_empty());
}

/// Files of one checksum and size are only the same if their bytes are.
#[test]
fn identical_files_are_compared() {
    let archive = stored(&[("a", b"same bytes"), ("b", b"same bytes"), ("c", b"other")]);
    let same = items(&find(&archive), Kind::IdenticalFiles);
    assert_eq!(same.len(), 1);
    assert_eq!((same[0].size, same[0].is_share), (10, false));
    assert_eq!(same[0].places, ["a", "b"]);
    assert!(find(&stored(&[("a", b""), ("b", b"")])).is_empty());
}

#[test]
fn a_package_for_debugging() {
    let found = find(&testdata("android/debug.apk"));
    let twice = items(&found, Kind::DuplicateClasses);
    assert_eq!(twice.len(), 1);
    assert_eq!(twice[0].name, "org.turbonop.shared.Shared");
    assert_eq!(twice[0].places, ["classes.dex", "classes2.dex"]);
    let processors = items(&found, Kind::ExtraProcessors);
    let names: Vec<&str> = processors.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["x86_64", "armeabi-v7a"]);
    // (llvm-strip takes 2,288, 1,936, and 1,860 bytes: padding too, which is
    // left out here.)
    let strip = items(&found, Kind::UnstrippedLibraries);
    let sizes: Vec<u64> = strip.iter().map(|i| i.size).collect();
    assert_eq!(sizes, [2008, 1650, 1598]);
    // (Linked with -z max-page-size=4096; x86-64's with 16384; and pages of
    // 32-bit processors are 4 KB.)
    let unaligned = items(&found, Kind::UnalignedLibraries);
    assert_eq!(unaligned.len(), 1);
    assert_eq!(unaligned[0].name, "lib/arm64-v8a/libsample.so");
    let kinds: Vec<&str> = recommendations(&found).iter().map(|r| r.kind).collect();
    assert!(kinds.contains(&"extra-processors") && !kinds.contains(&"unaligned-libraries"));
}

/// A store splits a bundle by processor; and a release has no symbols.
#[test]
fn a_bundle_and_a_release() {
    let bundle = find(&testdata("android/app.aab"));
    assert!(items(&bundle, Kind::ExtraProcessors).is_empty());
    let release = find(&testdata("android/release.apk"));
    assert!(items(&release, Kind::UnstrippedLibraries).is_empty());
    assert!(items(&release, Kind::DuplicateClasses).is_empty());
}

/// A library mapped from a package must start at a page of 16 KB there, too.
#[test]
fn where_a_library_is_stored() {
    let apk = testdata("android/debug.apk");
    let apk = turbonop_zip::Archive::parse(&apk).unwrap();
    let library = apk.read_by_name("lib/x86_64/libsample.so").unwrap();
    let library = library.unwrap();
    let packaged = stored(&[
        ("AndroidManifest.xml", b""),
        ("lib/x86_64/libsample.so", &library),
    ]);
    let found = items(&find(&packaged), Kind::UnalignedLibraries);
    assert_eq!(found.len(), 1);
    assert!(
        found[0].detail.starts_with("it is stored at 0x"),
        "{found:?}"
    );
}

#[test]
fn files_stored_that_compress() {
    let text = "the same few words, again and again; ".repeat(100);
    let noise: Vec<u8> = (0u32..4096)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13).to_le_bytes()[0])
        .collect();
    let archive = stored(&[("words.txt", text.as_bytes()), ("noise", &noise)]);
    let found = items(&find(&archive), Kind::Compression);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].name, "words.txt");
    assert!(found[0].size > 1000 && found[0].size < text.len() as u64);
    // (An Android package's resource table has to be stored.)
    let table = stored(&[
        ("AndroidManifest.xml", b""),
        ("resources.arsc", text.as_bytes()),
    ]);
    assert!(items(&find(&table), Kind::Compression).is_empty());
}

/// Debug information, exactly in a file by itself, and as a share in a
/// compressed one.
#[test]
fn debug_information() {
    let class = find(&testdata("java/main/fixture/Color.class"));
    let of = items(&class, Kind::DebugInformation);
    // (By javap: 7 tables of 12 lines, 4 tables of 5 local variables, and the
    // source file's name.)
    assert_eq!((of.len(), of[0].is_share), (1, false));
    assert_eq!(
        of[0].detail,
        "line numbers: 104, local variables: 82, source file: 8"
    );
    assert_eq!(of[0].size, 194);
    let jar = find(&testdata("java/fixtures.jar"));
    let of = items(&jar, Kind::DebugInformation);
    assert!(of.iter().all(|i| i.is_share));
    let dex = find(&testdata("dex/Sample-039.dex"));
    assert_eq!(items(&dex, Kind::DebugInformation)[0].size, 1224);
}

/// A constant added to a class that has none unused, and one that names it.
#[test]
fn constants_nothing_refers_to() {
    let class = testdata("java/main/fixture/Color.class");
    assert_eq!(items(&find(&class), Kind::UnusedConstants), []);
    let file = turbonop_java::ClassFile::parse(&class).unwrap();
    let count = u16::try_from(file.constant_pool.count()).unwrap();
    let end = usize::try_from(file.layout().constant_pool.end).unwrap();
    let mut more = class.clone();
    more[8..10].copy_from_slice(&(count + 2).to_be_bytes());
    let name = count.to_be_bytes();
    let added = [&b"\x01\0\x06unused\x07"[..], &name].concat();
    more.splice(end..end, added.iter().copied());
    let found = items(&find(&more), Kind::UnusedConstants);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].size, added.len() as u64);
    assert_eq!(found[0].detail, "2 constants");
}

#[test]
fn damaged_files_find_nothing() {
    for name in ["android/suite.ear", "dex/Sample-039.dex", "java/mr.jar"] {
        let data = testdata(name);
        for cut in [0, 4, 100, data.len() / 2, data.len() - 1] {
            let _ = find(&data[..cut]);
        }
    }
}
