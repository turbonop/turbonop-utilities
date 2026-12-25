//! turbonop-dex against dexdump: the fixtures (testdata/dex, built by
//! tools/dex/build.cmd with javac and d8) dumped as `dexdump -a -d -f -h`
//! dumps them, byte for byte against its committed output.

use crate::dump;
use turbonop_dex::dexdump;

use std::path::PathBuf;

fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/dex")
        .join(name)
}

/// (dexdump.exe writes CRLF.)
fn crlf_to_lf(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    for (i, &c) in b.iter().enumerate() {
        if !(c == b'\r' && b.get(i + 1) == Some(&b'\n')) {
            out.push(c);
        }
    }
    out
}

fn check(name: &str) {
    check_with(name, &format!("{name}.txt"), &dexdump::Options::ALL);
}

fn check_with(name: &str, expected: &str, options: &dexdump::Options) {
    let data = std::fs::read(testdata(name)).unwrap();
    let theirs = crlf_to_lf(&std::fs::read(testdata(expected)).unwrap());
    let ours = dexdump::render(name, &data, options).unwrap();
    if let Some(d) = dump::first_difference(&ours, &theirs) {
        panic!("{name} differs from dexdump at {d}");
    }
}

#[test]
fn dex_035_matches_dexdump() {
    check("Sample-035.dex");
}

#[test]
fn dex_037_matches_dexdump() {
    check("Sample-037.dex");
}

#[test]
fn dex_038_matches_dexdump() {
    check("Sample-038.dex");
}

#[test]
fn dex_039_matches_dexdump() {
    check("Sample-039.dex");
}

#[test]
fn dex_041_matches_dexdump() {
    check("Sample-041.dex");
}

#[test]
fn a_whole_program_matches_dexdump() {
    check("Program-035.dex");
}

/// Without its options, dexdump leaves out more than headers: where the
/// parts are, and the instructions.
#[test]
fn without_options_matches_dexdump() {
    let options = dexdump::Options::default();
    check_with("Handmade-039.dex", "Handmade-039.dex.plain.txt", &options);
}
