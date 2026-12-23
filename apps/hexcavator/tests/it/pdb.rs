//! Compares `hexcavator dump pdb --diaformat` with Microsoft's DIA SDK (via
//! tools/diadump): modules, publics, functions, global data, UDTs, and line
//! records must match exactly.
//!
//! `pdb_matches_snapshot` checks a committed PDB against a committed DIA
//! snapshot (tools/fixtures/snapshots.cmd refreshes both). Running DIA
//! itself, on every architecture's fixture, is an extended test
//! (hexcavator-private's `hexc_pdb`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

const KINDS: [&str; 6] = ["MODULE", "PUBLIC", "FUNC", "DATA", "UDT", "LINE"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn hexc_lines(pdb: &Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["dump", "pdb", "-diaformat"])
        .arg(pdb)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "hexcavator failed on {}: {}",
        pdb.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Compares two outputs category by category, as sets.
fn compare(name: &str, expected: &str, actual: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for kind in KINDS {
        let set = |text: &str| -> BTreeSet<String> {
            text.lines()
                .filter(|l| l.starts_with(kind) && l.as_bytes().get(kind.len()) == Some(&b' '))
                .map(str::to_string)
                .collect()
        };
        let (e, a) = (set(expected), set(actual));
        if e != a {
            let missing: Vec<_> = e.difference(&a).take(5).collect();
            let extra: Vec<_> = a.difference(&e).take(5).collect();
            problems.push(format!(
                "{name} {kind}: {} vs {} (missing {missing:?}, extra {extra:?})",
                e.len(),
                a.len()
            ));
        }
    }
    problems
}

#[test]
fn pdb_matches_snapshot() {
    let data = root().join("crates/symbols/pdb/tests/data");
    let expected = std::fs::read_to_string(data.join("test-x64.dia.txt"))
        .unwrap()
        .replace('\r', "");
    let actual = hexc_lines(&data.join("test-x64.pdb"));
    let problems = compare("test-x64", &expected, &actual);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// `hexcavator dump pdb` of an image: its PDB, found as every command finds it; and
/// `-lookup <address>`, an address relative to the image (as `hexcavator dump dwarf
/// -lookup` takes one), and `-addr`'s `section:offset` alike.
#[test]
fn of_an_image_and_by_address() {
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(["dump", "pdb"])
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let exe = root().join("testdata/xref/xref-x64.exe");
    let exe = exe.to_str().unwrap();
    let (code, by_image, err) = run(&["-summary", exe]);
    assert_eq!(code, Some(0), "{err}");
    let pdb = root().join("testdata/xref/xref-x64.pdb");
    let (_, by_pdb, _) = run(&["-summary", pdb.to_str().unwrap()]);
    assert_eq!(by_image, by_pdb);
    // inner(int), at RVA 0x1160: section 1, offset 0x160.
    let (code, out, err) = run(&["-lookup", "0x1160", exe]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains("Address 0001:00000160") && out.contains("?inner@@YAHH@Z"),
        "{out}"
    );
    let (_, by_addr, _) = run(&["-addr", "1:160", exe]);
    assert_eq!(out, by_addr);
    // Bad addresses are errors, not ignored; an image with DWARF isn't a
    // PDB's.
    let (code, _, err) = run(&["-addr", "zz", exe]);
    assert_eq!(code, Some(2), "{err}");
    let elf = root().join("testdata/linkopts/funcs-plain");
    let (code, _, err) = run(&[elf.to_str().unwrap()]);
    assert_eq!(code, Some(3));
    assert!(
        err.contains("isn't a PDB (hexcavator dump dwarf reads DWARF)"),
        "{err}"
    );
}

/// `-sizes` accounts for every block of the file once: the rows' blocks
/// add up to the file's length, and the type streams' records are counted
/// as `-summary` counts them.
#[test]
fn sizes_account_for_every_block() {
    let pdb = root().join("crates/symbols/pdb/tests/data/test-x64.pdb");
    let run = |opt: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(["dump", "pdb", opt])
            .arg(&pdb)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let text = run("-sizes");
    let len = std::fs::metadata(&pdb).unwrap().len();
    assert!(
        text.starts_with(&format!("Sizes ({len} bytes, 4096-byte blocks)")),
        "{text}"
    );
    // Rows are "name  count  bytes  [in blocks]"; a stream's blocks are
    // counted once (the modules' "streams of" rows repeat them).
    let mut blocks = 0;
    let mut tpi = None;
    for line in text.lines().skip(2) {
        if !line.starts_with("  ") || line.starts_with("    ") || line.ends_with(':') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let nums: Vec<u64> = words.iter().rev().map_while(|w| w.parse().ok()).collect();
        if line.contains("TPI records") {
            tpi = Some(nums[nums.len() - 1]);
        }
        if nums.len() == 3 && !line.contains(": streams of ") {
            blocks += nums[0];
        }
    }
    assert_eq!(blocks, len.div_ceil(4096) * 4096, "{text}");
    let summary = run("-summary");
    let types = summary
        .lines()
        .find_map(|l| l.trim().strip_prefix("Types:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap();
    assert_eq!(tpi, Some(types), "{text}");
    assert!(text.contains("modules: symbols"), "{text}");
    assert!(text.contains("TPI by kind:"), "{text}");
}
