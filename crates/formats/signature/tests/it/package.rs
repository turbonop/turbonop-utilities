//! Signed JARs and Android packages, as `jarsigner` and `apksigner` signed
//! them (tools/signature/packages.py, tools/android/build.py), and changed
//! since in each of their parts.

use turbonop_signature::{Report, Roots, Signature, Status, of_file};
use turbonop_zip::Archive;

use super::testdata;

#[path = "../../../../analysis/advice/tests/it/archive.rs"]
mod archive;

fn report(data: &[u8]) -> Report {
    of_file(data, &Roots::default()).unwrap()
}

/// How the check `name` of a signature came out.
fn status(s: &Signature, name: &str) -> Option<Status> {
    let of_signer = s.signer.iter().flat_map(|s| &s.checks);
    let mut all = s.checks.iter().chain(of_signer);
    all.find(|c| c.name == name).map(|c| c.status)
}

/// Every file of an archive.
type Files = Vec<(String, Vec<u8>)>;

/// The archive `data` with its files as `change` leaves them, all stored
/// (what a signature of each file doesn't mind).
fn changed(data: &[u8], change: impl FnOnce(&mut Files)) -> Vec<u8> {
    let zip = Archive::parse(data).unwrap();
    let read = |e| zip.read(e).unwrap().into_owned();
    let entries = zip.entries().iter();
    let mut files: Files = entries.map(|e| (e.name().into_owned(), read(e))).collect();
    change(&mut files);
    let all: Vec<(&str, &[u8])> = files.iter().map(|(n, d)| (n.as_str(), &d[..])).collect();
    archive::stored(&all)
}

fn file<'f>(files: &'f mut Files, name: &str) -> &'f mut Vec<u8> {
    &mut files.iter_mut().find(|f| f.0 == name).unwrap().1
}

const NOTES: &str = "docs/notes.txt";

/// The one of the signatures by the key whose certificate names `name`.
fn by<'r>(report: &'r Report, name: &str) -> &'r Signature {
    let of = |s: &&Signature| s.signer.as_ref().is_some_and(|s| s.name == name);
    report.packages.iter().find(of).unwrap()
}

#[test]
fn jars_as_signed() {
    for (jar, signers) in [
        ("java/fixtures.jar", &["fixture"][..]),
        ("signature/two-signers.jar", &["fixture rsa", "fixture ec"]),
        ("signature/pss.jar", &["fixture rsa"]),
    ] {
        let found = report(&testdata(jar));
        assert_eq!(found.format, "jar");
        assert_eq!(found.packages.len(), signers.len(), "{jar}");
        for name in signers {
            let s = by(&found, name);
            // (By a key that no authority knows.)
            assert_eq!(s.status, Status::Warn, "{jar}: {s:#?}");
            for check in ["Manifest", "Files", "Message digest", "Signature", "Chain"] {
                assert!(
                    matches!(status(s, check), Some(Status::Pass) | None),
                    "{jar}: {check}"
                );
            }
            assert_eq!(status(s, "Signature"), Some(Status::Pass), "{jar}");
            assert_eq!(status(s, "Trust"), Some(Status::Warn), "{jar}");
            let files = s.files.as_ref().unwrap();
            assert!(files.signed > 0);
            assert!(
                files.changed.is_empty() && files.unsigned.is_empty(),
                "{files:?}"
            );
            assert!(files.missing.is_empty(), "{files:?}");
        }
    }
    let pss = report(&testdata("signature/pss.jar"));
    let signer = pss.packages[0].signer.as_ref().unwrap();
    assert_eq!(signer.signature_algorithm, "RSASSA-PSS");
}

#[test]
fn a_changed_jar() {
    let jar = testdata("signature/two-signers.jar");
    // As it is, but stored: every digest is of what is in a file.
    let same = report(&changed(&jar, |_| {}));
    assert!(same.packages.iter().all(|s| s.status == Status::Warn));

    let one = report(&changed(&jar, |f| file(f, NOTES)[0] ^= 1));
    for s in &one.packages {
        assert_eq!(s.status, Status::Fail);
        assert_eq!(s.files.as_ref().unwrap().changed, [NOTES]);
        // (The signer signed what it did.)
        assert_eq!(status(s, "Signature"), Some(Status::Pass));
    }

    let more = report(&changed(&jar, |f| {
        f.push(("added.txt".into(), b"new".to_vec()));
    }));
    for s in &more.packages {
        assert_eq!(s.status, Status::Warn);
        assert_eq!(s.files.as_ref().unwrap().unsigned, ["added.txt"]);
    }

    let less = report(&changed(&jar, |f| f.retain(|(n, _)| n != NOTES)));
    for s in &less.packages {
        assert_eq!(status(s, "Missing files"), Some(Status::Warn));
        assert_eq!(s.files.as_ref().unwrap().missing, [NOTES]);
    }

    // A file, and the manifest's digest of it: the signature file's of that
    // is another.
    let both = report(&changed(&jar, |f| {
        let manifest = String::from_utf8_lossy(file(f, "META-INF/MANIFEST.MF")).into_owned();
        let at = manifest.find("Name: docs/notes.txt").unwrap();
        let digest = at + manifest[at..].find("Digest: ").unwrap() + 8;
        file(f, "META-INF/MANIFEST.MF")[digest] ^= 1;
    }));
    for s in &both.packages {
        assert_eq!(status(s, "Manifest"), Some(Status::Fail), "{s:#?}");
    }

    // A signature file: its signer's signature is of another.
    let list = report(&changed(&jar, |f| {
        file(f, "META-INF/RSA.SF").extend(b"Name: x\r\nSHA-256-Digest: AAAA\r\n\r\n");
    }));
    assert_eq!(by(&list, "fixture rsa").status, Status::Fail);
    assert_eq!(by(&list, "fixture ec").status, Status::Warn);

    // Two files of one name: a reader may take either.
    let twice = report(&changed(&jar, |f| {
        f.push((NOTES.into(), b"other".to_vec()));
    }));
    assert!(twice.packages.iter().all(|s| s.status == Status::Fail));
}

#[test]
fn a_manifest_with_more_since() {
    // (The second signer's: the manifest's own digest isn't the first's.)
    let jar = testdata("signature/two-signers.jar");
    let more = report(&changed(&jar, |f| {
        let manifest = file(f, "META-INF/MANIFEST.MF");
        manifest.extend(b"Name: added.txt\r\nSHA-256-Digest: AAAA\r\n\r\n");
        f.push(("added.txt".into(), b"new".to_vec()));
    }));
    for s in &more.packages {
        assert_eq!(status(s, "Manifest"), Some(Status::Pass), "{s:#?}");
        assert_eq!(status(s, "Files"), Some(Status::Pass));
        assert_eq!(s.files.as_ref().unwrap().unsigned, ["added.txt"]);
    }
}

#[test]
fn unsigned_archives() {
    for name in ["java/mr.jar", "android/compact.apk"] {
        assert!(!report(&testdata(name)).signed(), "{name}");
    }
}

/// What `apksigner` says of a package: each scheme that signs it, and the
/// SHA-256 thumbprints of its newest signers' certificates.
fn apksigner(text: &str) -> (Vec<String>, Vec<String>) {
    let schemes = text.lines().filter_map(|l| {
        let of = l.strip_prefix("Verified using ")?.strip_suffix("): true")?;
        Some(of.split_once(" scheme")?.0.to_string())
    });
    let thumbprints = text
        .lines()
        .filter_map(|l| l.split_once("certificate SHA-256 digest: "));
    (
        schemes.collect(),
        thumbprints.map(|t| t.1.to_string()).collect(),
    )
}

#[test]
fn packages_as_signed() {
    for name in [
        "android/debug.apk",
        "android/release.apk",
        "android/rsa.apk",
    ]
    .map(|p| (p.to_string(), format!("{p}.signatures.txt")))
    .into_iter()
    .chain(["v1", "rotated", "verity", "dsa", "p521"].map(|n| {
        (
            format!("signature/{n}.apk"),
            format!("signature/{n}.apk.txt"),
        )
    })) {
        let (package, text) = name;
        let found = report(&testdata(&package));
        assert_eq!(found.format, "apk");
        let text = String::from_utf8(testdata(&text)).unwrap();
        let (mut schemes, thumbprints) = apksigner(&text);
        let mut ours: Vec<String> = Vec::new();
        for s in &found.packages {
            assert_eq!(s.status, Status::Pass, "{package}: {s:#?}");
            let kind = s.kind.strip_prefix("APK Signature Scheme ").unwrap();
            ours.push(kind.split(' ').next().unwrap().to_string());
        }
        // (It says nothing of a v1 signature that no system it runs on
        // would read.)
        if !schemes.contains(&"v1".to_string()) {
            ours.retain(|s| s != "v1");
        }
        ours.sort();
        schemes.sort();
        assert_eq!(ours, schemes, "{package}");
        let own = |s: &Signature| s.certificates.first().map(|c| c.sha256.clone());
        for (s, thumbprint) in found.packages.iter().zip(&thumbprints) {
            assert_eq!(own(s).as_ref(), Some(thumbprint), "{package}");
        }
    }
}

#[test]
fn a_rotated_key() {
    let found = report(&testdata("signature/rotated.apk"));
    let newest = by(&found, "fixture new");
    assert_eq!(newest.kind, "APK Signature Scheme v3.1");
    assert_eq!(status(newest, "Earlier keys"), Some(Status::Pass));
    let detail = |name: &str| newest.checks.iter().find(|c| c.name == name).unwrap();
    assert!(detail("Earlier keys").detail.contains("fixture old"));
    assert!(detail("Systems").detail.contains("33 and later"));
}

/// Where the central directory of the package `data` is.
fn directory(data: &[u8]) -> usize {
    let zip = Archive::parse(data).unwrap();
    usize::try_from(zip.central_directory().start).unwrap()
}

/// Every byte of a package but the signing block's: none may change.
#[test]
fn a_changed_package() {
    let package = testdata("signature/rotated.apk");
    let directory = directory(&package);
    let block = turbonop_android::signing::range(&package, directory as u64).unwrap();
    let start = usize::try_from(block.start).unwrap();
    // (The end's record of where the directory is, and of its size, make it
    // another archive, or none.)
    let changes = (0..start)
        .step_by(97)
        .chain((directory + 60..package.len() - 22).step_by(41));
    for at in changes {
        let mut other = package.clone();
        other[at] ^= 0x20;
        let Ok(found) = of_file(&other, &Roots::default()) else {
            continue;
        };
        for s in found.packages.iter().filter(|s| !s.kind.contains("v1")) {
            assert_eq!(s.status, Status::Fail, "byte {at:#x}: {}", s.kind);
            assert_eq!(status(s, "File hash"), Some(Status::Fail), "byte {at:#x}");
        }
    }
}

/// No byte of a signer may change, and nothing panics.
#[test]
fn a_changed_signer() {
    let package = testdata("signature/rotated.apk");
    let directory = directory(&package) as u64;
    let block = turbonop_android::signing::SigningBlock::find(&package, directory);
    let block = block.unwrap().unwrap();
    use turbonop_android::signing::id;
    for (part, kind) in [(id::V3_1, "v3.1"), (id::V3, "v3"), (id::V2, "v2")] {
        let part = *block.part(part).unwrap();
        let at = usize::try_from(part.offset).unwrap();
        for i in (0..part.value.len()).step_by(13) {
            let mut other = package.clone();
            other[at + i] ^= 1;
            let found = report(&other);
            let kind = format!("APK Signature Scheme {kind}");
            let its = found.packages.iter().filter(|s| s.kind == kind);
            assert!(its.clone().count() > 0);
            for s in its {
                assert_ne!(s.status, Status::Pass, "{kind}, byte {i:#x}: {s:#?}");
            }
        }
    }
}

/// A newer scheme's signature taken out (its part made one nobody reads):
/// the older ones say it was there.
#[test]
fn a_scheme_taken_out() {
    use turbonop_android::signing::id;
    let package = testdata("signature/rotated.apk");
    let without = |ids: &[u32]| {
        let mut other = package.clone();
        for id in ids {
            let id = id.to_le_bytes();
            let at = other.windows(4).position(|w| w == id).unwrap();
            other[at] ^= 0xFF;
        }
        report(&other)
    };
    let find = |r: &Report, kind: &str| {
        let is = |s: &&Signature| s.kind.starts_with(&format!("APK Signature Scheme {kind}"));
        r.packages
            .iter()
            .find(is)
            .map(|s| (s.status, status(s, "Other schemes")))
    };
    let gone = Some((Status::Fail, Some(Status::Fail)));
    let r = without(&[id::V3_1]);
    assert_eq!(find(&r, "v3"), gone);
    assert_eq!(find(&r, "v2"), Some((Status::Pass, None)));
    let r = without(&[id::V3_1, id::V3]);
    assert_eq!(find(&r, "v2"), gone);
    assert_eq!(find(&r, "v1"), gone);
    let r = without(&[id::V3_1, id::V3, id::V2]);
    assert_eq!(find(&r, "v1"), gone);
}

/// What only scheme v1 signs, changed.
#[test]
fn a_changed_file_by_the_first_scheme() {
    let package = testdata("signature/v1.apk");
    let v1 = |change: &dyn Fn(&mut Files)| {
        // (Rewritten, it has no block, which v1 says it has.)
        let r = report(&changed(&package, |f| {
            for (name, data) in &mut *f {
                if name.ends_with(".SF") {
                    let text = String::from_utf8(data.clone()).unwrap();
                    assert!(text.contains("X-Android-APK-Signed: 2, 3"), "{text}");
                }
            }
            change(f);
        }));
        assert_eq!(r.packages.len(), 1);
        r.packages.into_iter().next().unwrap()
    };
    let same = v1(&|_| {});
    assert_eq!(status(&same, "Other schemes"), Some(Status::Fail));
    assert_eq!(status(&same, "Files"), Some(Status::Pass));
    let other = v1(&|f| file(f, "assets/notes.txt")[0] ^= 1);
    assert_eq!(status(&other, "Files"), Some(Status::Fail));
    // Android takes no package with files unsigned, but for META-INF's.
    let more = v1(&|f| f.push(("assets/new.txt".into(), b"new".to_vec())));
    assert_eq!(status(&more, "Unsigned files"), Some(Status::Fail));
    let more = v1(&|f| f.push(("META-INF/new.txt".into(), b"new".to_vec())));
    assert_eq!(status(&more, "Unsigned files"), Some(Status::Warn));
    let less = v1(&|f| f.retain(|(n, _)| n != "assets/notes.txt"));
    assert_eq!(status(&less, "Missing files"), Some(Status::Fail));
}

/// A package made for Android 16 that only the first scheme signs:
/// `apksigner` says that it doesn't verify, and why.
#[test]
fn the_first_scheme_alone() {
    let text = String::from_utf8(testdata("signature/v1-only.apk.txt")).unwrap();
    assert!(text.contains("requires a minimum of signature scheme v2"));
    let found = report(&testdata("signature/v1-only.apk"));
    let [s] = &found.packages[..] else {
        panic!("{found:#?}");
    };
    assert_eq!(s.status, Status::Fail);
    assert_eq!(status(s, "Scheme"), Some(Status::Fail));
    for holds in ["Manifest", "Files", "Signature"] {
        assert_eq!(status(s, holds), Some(Status::Pass), "{holds}");
    }
}

/// A package signed by the digest of a tree too: a changed byte is found by
/// it as well.
#[test]
fn a_digest_by_a_tree() {
    let data = testdata("signature/verity.apk");
    let count = |data: &[u8], status: Status| {
        let found = report(data);
        let of = found.packages.iter().filter(|s| s.kind.contains(" v2"));
        let checks = of.flat_map(|s| &s.checks);
        let trees = checks.filter(|c| c.name == "File hash" && c.detail.contains("hash tree"));
        trees.filter(|c| c.status == status).count()
    };
    assert_eq!(count(&data, Status::Pass), 1);
    let mut changed = data.clone();
    let at = directory(&changed) + 40;
    changed[at] ^= 1;
    assert_eq!(count(&changed, Status::Fail), 1);
}
