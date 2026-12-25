//! Compares `hexcavator dump` with a committed `dumpbin` snapshot, so that the
//! PE structure dumps are checked on every host, not only where Visual
//! Studio is installed.
//!
//! To refresh the snapshot (Windows, with Visual Studio):
//!
//!     dumpbin /nologo /nopdb /headers /exports /imports /loadconfig /relocations /unwindinfo
//!         crates\pdb\tests\data\test-x64.exe > crates\hexcavator\tests\data\test-x64.dumpbin.txt

use std::path::Path;
use std::process::Command;

use crate::common::normalize;

#[test]
fn dump_matches_dumpbin_snapshot() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let image = root.join("../../crates/symbols/pdb/tests/data/test-x64.exe");
    let expected = std::fs::read_to_string(root.join("tests/data/test-x64.dumpbin.txt")).unwrap();
    let actual = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args([
            "dump",
            "-nopdb",
            "-headers",
            "-exports",
            "-imports",
            "-loadconfig",
            "-relocations",
            "-unwindinfo",
        ])
        .arg(&image)
        .output()
        .unwrap();
    assert!(actual.status.success());
    let expected = normalize(&expected);
    let actual = normalize(&String::from_utf8(actual.stdout).unwrap());
    for (i, (e, a)) in expected.iter().zip(&actual).enumerate() {
        assert_eq!(e, a, "line {}", i + 1);
    }
    assert_eq!(expected.len(), actual.len());
}

/// `/disasm` with the image's PDB beside it: function labels, symbolic
/// operands, and linker padding shown as data. To refresh (with the
/// image and PDB copied together somewhere):
///
///     dumpbin /nologo /disasm test-x64.exe > crates\hexcavator\tests\data\test-x64.disasm.txt
#[test]
fn disasm_with_pdb_matches_dumpbin_snapshot() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let image = root.join("../../crates/symbols/pdb/tests/data/test-x64.exe");
    let expected = std::fs::read_to_string(root.join("tests/data/test-x64.disasm.txt")).unwrap();
    let actual = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["dump", "-disasm"])
        .arg(&image)
        .output()
        .unwrap();
    assert!(actual.status.success());
    let expected = normalize(&expected);
    let actual = normalize(&String::from_utf8(actual.stdout).unwrap());
    for (i, (e, a)) in expected.iter().zip(&actual).enumerate() {
        if e != a && dumpbin_lacks(e, a) {
            continue;
        }
        assert_eq!(e, a, "line {}", i + 1);
    }
    assert_eq!(expected.len(), actual.len());
}

/// Whether `actual` is `expected`, bytes the snapshot's dumpbin left
/// undecoded, followed by the instruction we decode them as. The
/// snapshot shows `F1` bare; dumpbin 14.52 knows `int1` and `ud2` but
/// not `ud1` (`0F B9`) or `ud0` (`0F FF`).
fn dumpbin_lacks(expected: &str, actual: &str) -> bool {
    actual
        .strip_prefix(expected)
        .is_some_and(|rest| matches!(rest.trim(), "int1" | "salc" | "ud0" | "ud1"))
}

/// `/unwindinfo` with the image's PDB: function and handler names, and the
/// handler data (C++ EH tables, SEH scopes, GS cookies). To refresh:
///
///     dumpbin /nologo /unwindinfo crates\pdb\tests\data\test-x64.exe > crates\hexcavator\tests\data\test-x64.unwind.txt
#[test]
fn unwind_with_pdb_matches_dumpbin_snapshot() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let image = root.join("../../crates/symbols/pdb/tests/data/test-x64.exe");
    let expected = std::fs::read_to_string(root.join("tests/data/test-x64.unwind.txt")).unwrap();
    let actual = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["dump", "-unwindinfo"])
        .arg(&image)
        .output()
        .unwrap();
    assert!(actual.status.success());
    let expected = normalize(&expected);
    let actual = normalize(&String::from_utf8(actual.stdout).unwrap());
    for (i, (e, a)) in expected.iter().zip(&actual).enumerate() {
        assert_eq!(e, a, "line {}", i + 1);
    }
    assert_eq!(expected.len(), actual.len());
}

/// `/symbols`: COFF symbol tables, as dumpbin shows them (each fixture's
/// `*.symbols.txt`, which tools/coff and tools/mingw record): MSVC's
/// objects (COMDATs and their selections, associative sections, weak
/// externals, undecorated names; `/bigobj`'s too), clang's for MinGW (x64
/// and ARM64: `.file`, weak definitions and references, aliases), clang's
/// for MSVC's target, and MinGW's images (an executable, a DLL with
/// exports).
#[test]
fn symbols_match_dumpbin_snapshots() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    for (dir, file) in [
        ("coff", "objects.obj"),
        ("coff", "objects-big.obj"),
        ("mingw", "program.exe"),
        ("mingw", "library.dll"),
        ("mingw", "weak.o"),
        ("mingw", "weak-arm64.o"),
        ("mingw", "weak.obj"),
    ] {
        let dir = root.join(dir);
        let expected = std::fs::read_to_string(dir.join(format!("{file}.symbols.txt"))).unwrap();
        let actual = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(["dump", "-symbols", file])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(actual.status.success(), "{file}");
        let expected = normalize(&expected);
        let actual = normalize(&String::from_utf8(actual.stdout).unwrap());
        for (i, (e, a)) in expected.iter().zip(&actual).enumerate() {
            assert_eq!(e, a, "{file}: line {}", i + 1);
        }
        assert_eq!(expected.len(), actual.len(), "{file}");
        assert!(expected.iter().any(|l| l == "COFF SYMBOL TABLE"), "{file}");
    }
}

/// 32-bit ARM's `/unwindinfo` (and `/pdata`, the same): its function
/// table, by address, with the PDB's names; dumpbin shows no unwind codes
/// for it. To refresh (in testdata\sizebench\bin):
///
///     dumpbin /nologo /unwindinfo PEParser.Tests.Dllarm32.dll > apps\hexcavator\tests\data\Dllarm32.unwind.txt
#[test]
fn arm32_unwind_matches_dumpbin_snapshot() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let expected = std::fs::read_to_string(root.join("tests/data/Dllarm32.unwind.txt")).unwrap();
    for option in ["-unwindinfo", "-pdata"] {
        let actual = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(["dump", option, "PEParser.Tests.Dllarm32.dll"])
            .current_dir(root.join("../../testdata/sizebench/bin"))
            .output()
            .unwrap();
        assert!(actual.status.success(), "{option}");
        let expected = normalize(&expected);
        let actual = normalize(&String::from_utf8(actual.stdout).unwrap());
        for (i, (e, a)) in expected.iter().zip(&actual).enumerate() {
            assert_eq!(e, a, "{option}: line {}", i + 1);
        }
        assert_eq!(expected.len(), actual.len(), "{option}");
    }
}

/// A library's: each object, named, and what an import library's import
/// objects say, as dumpbin shows them (which names no member, nor says what
/// each is).
#[test]
fn a_library_matches_dumpbins_snapshot() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/coff");
    let dump = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .arg("dump")
            .args(args)
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let expected = std::fs::read_to_string(dir.join("imports.lib.dump.txt")).unwrap();
    let actual = dump(&["-headers", "-exports", "-symbols", "imports.lib"]);
    let members = actual.lines().filter(|l| l.starts_with("Member: "));
    assert_eq!(members.count(), 8);
    let lines = |text: &str| -> Vec<String> {
        let ours = |l: &String| {
            !l.trim().is_empty() && !l.starts_with("Member: ") && l != "File Type: COFF OBJECT"
        };
        normalize(text).into_iter().filter(ours).collect()
    };
    let (expected, actual) = (lines(&expected), lines(&actual));
    for (i, (e, a)) in expected.iter().zip(&actual).enumerate() {
        assert_eq!(e, a, "line {}", i + 1);
    }
    assert_eq!(expected.len(), actual.len());

    // Whatever is asked, of objects compiled either way.
    for args in [
        &["objects.lib"][..],
        &["-all", "objects.lib"],
        &["-headers", "ltcg.lib"],
    ] {
        assert!(dump(args).contains("Member: "), "{args:?}");
    }
}
