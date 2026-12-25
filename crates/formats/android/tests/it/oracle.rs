//! What `aapt2` and `apksigner` say of testdata/android's packages (built by
//! tools/android/build.py), said the same.

use turbonop_android::signing::{self, SigningBlock};
use turbonop_android::{Document, Manifest, Table, xml};
use turbonop_zip::Archive;

use crate::{corrected, testdata};

fn text(name: &str) -> String {
    let text = std::fs::read_to_string(testdata(name)).unwrap();
    text.replace("\r\n", "\n")
}

fn assert_same(ours: &str, theirs: &str) {
    for (i, (a, b)) in ours.lines().zip(theirs.lines()).enumerate() {
        assert_eq!(a, b, "line {}", i + 1);
    }
    assert_eq!(ours.lines().count(), theirs.lines().count());
}

fn entry(archive: &Archive<'_>, name: &str) -> Vec<u8> {
    archive.read_by_name(name).unwrap().unwrap().into_owned()
}

#[test]
fn compiled_xml_as_aapt2_dumps_it() {
    let data = std::fs::read(testdata("debug.apk")).unwrap();
    let archive = Archive::parse(&data).unwrap();
    for (name, dump) in [
        ("AndroidManifest.xml", "AndroidManifest.xml"),
        ("res/layout/main.xml", "main.xml"),
        ("res/xml/settings.xml", "settings.xml"),
        ("res/drawable/icon.xml", "icon.xml"),
    ] {
        let document = Document::parse(&entry(&archive, name)).unwrap();
        assert_same(&document.render(), &text(&format!("debug.apk.{dump}.txt")));
    }
}

/// Ordinary, sparse, and compact entries; and every qualifier.
#[test]
fn resource_tables_as_aapt2_dumps_them() {
    for apk in ["debug.apk", "qualifiers.apk", "sparse.apk", "compact.apk"] {
        let data = std::fs::read(testdata(apk)).unwrap();
        let archive = Archive::parse(&data).unwrap();
        let table = entry(&archive, "resources.arsc");
        let table = Table::parse(&table).unwrap();
        let theirs = text(&format!("{apk}.resources.txt"));
        // (Which kind of file it is comes first.)
        let (_, theirs) = theirs.split_once('\n').unwrap();
        let theirs: Vec<String> = theirs.lines().map(corrected).collect();
        assert_same(&table.render(), &theirs.join("\n"));
    }
}

/// Each value in a line of its own, as `aapt2` has it.
#[test]
fn values_listed_as_aapt2_dumps_them() {
    for apk in ["debug.apk", "qualifiers.apk", "sparse.apk", "compact.apk"] {
        let data = std::fs::read(testdata(apk)).unwrap();
        let archive = Archive::parse(&data).unwrap();
        let table = entry(&archive, "resources.arsc");
        let table = Table::parse(&table).unwrap();
        let mut ours = Vec::new();
        for p in &table.packages {
            for of in p.type_ids() {
                for l in table.listed(p, of) {
                    let kind = p.type_name(of).unwrap();
                    ours.push(format!("{:#010x} {kind}/{}", l.id, l.name));
                    // (What is in several lines there: the first.)
                    let first = match l.value.split_once(": ") {
                        Some((first, _)) if l.value.starts_with('(') => first,
                        _ => &l.value,
                    };
                    ours.push(format!("({}) {first}", l.config));
                }
            }
        }
        let mut theirs = Vec::new();
        let mut resource = String::new();
        for line in text(&format!("{apk}.resources.txt")).lines().map(corrected) {
            if let Some(of) = line.strip_prefix("    resource ") {
                resource = of.trim_end_matches(" PUBLIC").to_string();
            } else if line.starts_with("      (") {
                theirs.push(resource.clone());
                theirs.push(line.trim().to_string());
            }
        }
        assert_eq!(ours, theirs, "{apk}");
        assert!(!ours.is_empty());
    }
}

/// The sizes are those `aapt2 dump chunks` gives.
#[test]
fn what_each_byte_of_a_table_is_for() {
    let data = std::fs::read(testdata("debug.apk")).unwrap();
    let archive = Archive::parse(&data).unwrap();
    let data = entry(&archive, "resources.arsc");
    let table = Table::parse(&data).unwrap();
    let size = |name: &str| -> u64 {
        let of = table.spans().iter().filter(|s| s.name == name);
        of.map(|s| s.size).sum()
    };
    for (name, expected) in [
        ("[strings]", 356),
        ("[names]", 292 + 416),
        ("string", 184),
        ("string (de)", 120),
        ("string [flags]", 36),
        ("color (v31)", 108),
        ("style", 184),
    ] {
        assert_eq!(size(name), expected, "{name}");
    }
    // The rest is the table's own header, and its package's.
    let all: u64 = table.spans().iter().map(|s| s.size).sum();
    assert_eq!(data.len(), 4092);
    assert_eq!(all, 4092 - 12 - 288);
}

/// The value of `name:'...'` or `name='...'` in a badging.
fn badge<'t>(badging: &'t str, name: &str) -> Option<&'t str> {
    let at = [":'", "='"]
        .iter()
        .find_map(|quote| badging.find(&format!("{name}{quote}")))?;
    badging[at..].split('\'').nth(1)
}

#[test]
fn a_manifest_as_aapt2_badges_it() {
    for apk in ["debug.apk", "release.apk"] {
        let data = std::fs::read(testdata(apk)).unwrap();
        let archive = Archive::parse(&data).unwrap();
        let table = entry(&archive, "resources.arsc");
        let table = Table::parse(&table).unwrap();
        let manifest = entry(&archive, "AndroidManifest.xml");
        let m = Manifest::parse(&manifest, Some(&table)).unwrap();
        let badging = text(&format!("{apk}.badging.txt"));
        let badge = |name| badge(&badging, name).map(str::to_string);
        assert_eq!(Some(m.package), badge("name"));
        assert_eq!(m.version_code.map(|c| c.to_string()), badge("versionCode"));
        assert_eq!(m.version_name, badge("versionName"));
        assert_eq!(m.compile_sdk, badge("compileSdkVersion"));
        assert_eq!(m.min_sdk, badge("minSdkVersion"));
        assert_eq!(m.target_sdk, badge("targetSdkVersion"));
        assert_eq!(m.debuggable, badging.contains("application-debuggable"));
        assert_eq!(m.extract_native_libs, Some(apk == "release.apk"));
        for p in &m.permissions {
            assert!(badging.contains(&format!("uses-permission: name='{p}'")));
        }
        assert_eq!(
            m.permissions.len(),
            badging.matches("uses-permission: name=").count()
        );
        assert_eq!(m.components, [1, 1, 0, 0]);
    }
}

/// A bundle's manifest is the APK's in another encoding.
#[test]
fn a_bundle_s_manifest_is_the_apk_s() {
    let data = std::fs::read(testdata("app.aab")).unwrap();
    let archive = Archive::parse(&data).unwrap();
    let manifest = entry(&archive, "base/manifest/AndroidManifest.xml");
    assert!(!xml::is_compiled(&manifest));
    let bundle = Document::parse_proto(&manifest).unwrap();
    let ours = bundle.render();
    let m = Manifest::of(&bundle, None);
    assert_eq!(m.package, "org.turbonop.sample");
    assert_eq!(m.version_code, Some(42));
    assert_eq!(m.version_name.as_deref(), Some("@string/version"));
    assert_eq!(m.min_sdk.as_deref(), Some("24"));
    assert!(m.debuggable);
    assert_same(&ours, &text("app.aab.AndroidManifest.xml.txt"));
}

#[test]
fn signatures_as_apksigner_prints_them() {
    for (apk, schemes) in [
        ("debug.apk", &[signing::id::V2, signing::id::V3][..]),
        ("release.apk", &[signing::id::V2]),
        ("rsa.apk", &[signing::id::V2, signing::id::V3]),
    ] {
        let data = std::fs::read(testdata(apk)).unwrap();
        let archive = Archive::parse(&data).unwrap();
        let start = archive.central_directory().start;
        let block = SigningBlock::find(&data, start).unwrap().unwrap();
        assert_eq!(block.range.end, start);
        let printed = text(&format!("{apk}.signatures.txt"));
        for id in [signing::id::V2, signing::id::V3, signing::id::V3_1] {
            let signers = block.signers(id).unwrap();
            assert_eq!(signers.is_empty(), !schemes.contains(&id));
            let said = format!("({}): {}", signing::name(id).unwrap(), !signers.is_empty());
            assert!(printed.contains(&said), "{apk}: {said}");
            for s in &signers {
                assert!(!s.signatures.is_empty() && !s.digests.is_empty());
                assert_eq!(s.certificates.len(), 1);
                assert_eq!(s.sdks.is_some(), id != signing::id::V2);
                assert!(signing::algorithm_name(s.signatures[0].0).is_some());
            }
        }
    }
    // (A bundle's, there is none.)
    let data = std::fs::read(testdata("app.aab")).unwrap();
    let archive = Archive::parse(&data).unwrap();
    let start = archive.central_directory().start;
    assert_eq!(SigningBlock::find(&data, start), Ok(None));
}

/// A bundle's table is made of the same sources as the APK's, and
/// qualifiers.pb by `aapt2 convert` of qualifiers.apk's: they say the same,
/// but that a bundle has the names of Android's own resources.
#[test]
fn a_bundle_s_table_is_the_apk_s() {
    let bundle = std::fs::read(testdata("app.aab")).unwrap();
    let bundle = entry(&Archive::parse(&bundle).unwrap(), "base/resources.pb");
    let qualifiers = std::fs::read(testdata("qualifiers.pb")).unwrap();
    for (ours, apk) in [(bundle, "debug.apk"), (qualifiers, "qualifiers.apk")] {
        let data = std::fs::read(testdata(apk)).unwrap();
        let data = entry(&Archive::parse(&data).unwrap(), "resources.arsc");
        let table = Table::parse(&data).unwrap();
        let package = &table.packages[0];
        let ours = turbonop_android::proto_table::listed(&ours).unwrap();
        let ids = package.type_ids();
        assert_eq!(ids.len(), ours.len());
        for (of, ours) in ids.into_iter().zip(ours) {
            assert_eq!(ours.package, package.name);
            assert_eq!(Some(&ours.name), package.type_name(of).as_ref());
            let mut theirs: Vec<_> = table.listed(package, of).collect();
            let mut values = ours.values;
            for all in [&mut theirs, &mut values] {
                all.sort_by(|a, b| (a.id, &a.config).cmp(&(b.id, &b.config)));
            }
            if ours.name == "style" {
                assert_eq!(
                    values[0].value,
                    "(style) size=4 parent=android:style/Theme.Material.Light (0x01030237): \
                     shade(0x7f020001)=2; edges(0x7f020000)=0x00000003; \
                     size(0x7f020002)=?android:attr/actionBarSize; \
                     colorAccent(0x01010435)=@color/accent"
                );
                values.remove(0);
                theirs.remove(0);
            }
            assert_eq!(values, theirs);
        }
    }
}

/// The same of a bundle's: the sizes of the fields of its package and types
/// as they are in the file, found by a few lines of Python.
#[test]
fn what_each_byte_of_a_bundle_s_table_is_for() {
    let data = std::fs::read(testdata("app.aab")).unwrap();
    let archive = Archive::parse(&data).unwrap();
    let data = entry(&archive, "base/resources.pb");
    let spans = turbonop_android::proto_table::spans(&data).unwrap();
    let size = |name: &str| -> u64 {
        let of = spans.iter().filter(|s| s.name == name);
        of.map(|s| s.size).sum()
    };
    assert_eq!(size("[sources]"), 550);
    assert_eq!(size("array"), 193);
    assert_eq!(size("attr"), 302);
    assert_eq!(size("color") + size("color (v31)"), 121);
    assert_eq!(size("string") + size("string (de)"), 341);
    assert!(size("string (de)") > 0 && size("color (v31)") > 0);
    // In order, none in another; the rest is the package's header and names,
    // and which tools made it.
    assert!(
        spans
            .windows(2)
            .all(|s| s[0].start + s[0].size <= s[1].start)
    );
    let all: u64 = spans.iter().map(|s| s.size).sum();
    assert_eq!(all, 2940 - 3 - 4 - 21 - 54);
}
