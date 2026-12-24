//! Deltas applied, compared with what Windows made them from, and damaged.

use turbonop_global_alloc as _;

use std::path::PathBuf;

use turbonop_core::ErrorKind;
use turbonop_msdelta::{Delta, MANIFEST_MAGIC, is_compressed_manifest, manifest};

const LARGEST: usize = 1 << 20;

/// Each fixture: its name, source, target, and delta.
type Fixture = (String, Vec<u8>, Vec<u8>, Vec<u8>);

fn fixtures() -> Vec<Fixture> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/msdelta");
    let mut names: Vec<String> = std::fs::read_dir(&root)
        .unwrap()
        .filter_map(|e| Some(e.ok()?.file_name().to_str()?.strip_suffix(".delta")?.into()))
        .collect();
    names.sort();
    assert_eq!(names.len(), 10);
    let read = |name: &str, kind| std::fs::read(root.join(format!("{name}.{kind}")));
    names
        .into_iter()
        .map(|name| {
            let source = read(&name, "source").unwrap_or_default();
            let target = read(&name, "target").unwrap();
            let delta = read(&name, "delta").unwrap();
            (name, source, target, delta)
        })
        .collect()
}

fn fixture(wanted: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (_, source, target, delta) = fixtures().into_iter().find(|f| f.0 == wanted).unwrap();
    (source, target, delta)
}

#[test]
fn deltas_make_what_windows_made_them_from() {
    for (name, source, target, delta) in fixtures() {
        let delta = Delta::parse(&delta).unwrap();
        assert_eq!(delta.target_size, target.len() as u64, "{name}");
        let made = delta.apply(&source, LARGEST).unwrap();
        assert!(made == target, "{name}");
    }
}

#[test]
fn the_header() {
    let (_, _, data) = fixture("hashed");
    let delta = Delta::parse(&data).unwrap();
    // (CALG_MD5)
    assert_eq!((delta.hash_algorithm, delta.hash.len()), (0x8003, 16));
    assert_eq!((delta.flags, delta.target_time), (0x2_0000, 0));
    let kind = |data: &[u8]| Delta::parse(data).unwrap_err().kind;
    assert_eq!(kind(b"PA19...."), ErrorKind::BadMagic);
    assert_eq!(kind(b"PA30"), ErrorKind::Truncated);
}

#[test]
fn a_compressed_manifest() {
    let (base, target, delta) = fixture("manifest");
    let data = [MANIFEST_MAGIC.as_slice(), &delta].concat();
    assert!(is_compressed_manifest(&data) && !is_compressed_manifest(&target));
    assert_eq!(manifest(&data, &base, LARGEST).unwrap(), target);
    // More than was asked for isn't made.
    assert!(manifest(&data, &base, target.len() - 1).is_err());
    assert!(manifest(&target, &base, LARGEST).is_err());
}

#[test]
fn damage_does_not_panic() {
    for (_, source, target, delta) in fixtures() {
        let steps = if delta.len() > 1000 { 211 } else { 1 };
        for at in (0..delta.len()).step_by(steps) {
            let cut = Delta::parse(&delta[..at]).and_then(|d| d.apply(&source, LARGEST));
            assert!(cut.is_err());
            for bit in 0..8 {
                let mut bad = delta.clone();
                bad[at] ^= 1 << bit;
                if let Ok(d) = Delta::parse(&bad) {
                    let _ = d.apply(&source, 2 * target.len() + 64);
                    let _ = d.apply(&[], 2 * target.len() + 64);
                }
            }
        }
    }
}
