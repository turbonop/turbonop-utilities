//! What wastes space in class files, DEX files, and archives of them.

use turbonop_advice::packaging::{Group, Item, Kind, find, recommendations};

fn testdata(name: &str) -> Vec<u8> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/");
    std::fs::read(format!("{root}{name}")).unwrap()
}

fn items(groups: &[Group], kind: Kind) -> Vec<Item> {
    let of = groups.iter().find(|g| g.kind == kind);
    of.map(|g| g.items.clone()).unwrap_or_default()
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |mut crc, &b| {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
        crc
    })
}

/// An archive of `files`, stored.
fn stored(files: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    let u32 = |n: usize| u32::try_from(n).unwrap().to_le_bytes();
    let u16 = |n: usize| u16::try_from(n).unwrap().to_le_bytes();
    for (name, data) in files {
        let at = out.len();
        let mut common = vec![20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0];
        common.extend(crc32(data).to_le_bytes());
        common.extend(u32(data.len()));
        common.extend(u32(data.len()));
        common.extend(u16(name.len()));
        common.extend([0; 2]);
        out.extend(b"PK\x03\x04");
        out.extend(&common);
        out.extend(name.as_bytes());
        out.extend(*data);
        directory.extend(b"PK\x01\x02\x14\0");
        directory.extend(&common);
        directory.extend([0; 10]);
        directory.extend(u32(at));
        directory.extend(name.as_bytes());
    }
    let at = out.len();
    out.extend(&directory);
    out.extend(b"PK\x05\x06\0\0\0\0");
    out.extend(u16(files.len()));
    out.extend(u16(files.len()));
    out.extend(u32(directory.len()));
    out.extend(u32(at));
    out.extend([0; 2]);
    out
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

#[test]
fn damaged_files_find_nothing() {
    for name in ["android/suite.ear", "dex/Sample-039.dex", "java/mr.jar"] {
        let data = testdata(name);
        for cut in [0, 4, 100, data.len() / 2, data.len() - 1] {
            let _ = find(&data[..cut]);
        }
    }
}
