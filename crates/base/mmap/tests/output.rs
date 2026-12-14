//! Writing an output through views: a new file, and one there already,
//! written over in place.
#![cfg(windows)]

use turbonop_global_alloc as _;

use turbonop_mmap::Output;

/// A directory of the test's own.
fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("turbonop-mmap-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Fills every view with its bytes of `bytes`.
fn fill(mut out: Output, bytes: &[u8]) {
    for mut v in out.views(64 << 10).unwrap() {
        let at = usize::try_from(v.offset()).unwrap();
        let len = v.len();
        v.copy_from_slice(&bytes[at..at + len]);
    }
}

#[test]
fn a_new_file_is_written_whole() {
    let d = dir("new");
    let p = d.join("a.bin");
    let bytes: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    fill(Output::create_new(&p, bytes.len() as u64).unwrap(), &bytes);
    assert_eq!(std::fs::read(&p).unwrap(), bytes);
    // (It must not exist.)
    assert!(Output::create_new(&p, 1).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_file_there_is_written_over_shorter_or_longer() {
    let d = dir("existing");
    let p = d.join("a.bin");
    std::fs::write(&p, vec![0xAAu8; 200_000]).unwrap();
    let shorter: Vec<u8> = (0..150_000u32).map(|i| (i % 253) as u8).collect();
    fill(
        Output::open_existing(&p, shorter.len() as u64).unwrap(),
        &shorter,
    );
    assert_eq!(std::fs::read(&p).unwrap(), shorter);
    let longer: Vec<u8> = (0..400_000u32).map(|i| (i % 241) as u8).collect();
    fill(
        Output::open_existing(&p, longer.len() as u64).unwrap(),
        &longer,
    );
    assert_eq!(std::fs::read(&p).unwrap(), longer);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_file_open_elsewhere_is_refused_and_left_alone() {
    let d = dir("open");
    let p = d.join("a.bin");
    std::fs::write(&p, b"kept").unwrap();
    let held = std::fs::File::open(&p).unwrap();
    assert!(Output::open_existing(&p, 100).is_err());
    drop(held);
    assert_eq!(std::fs::read(&p).unwrap(), b"kept");
    assert!(Output::open_existing(&d.join("missing.bin"), 1).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}
