//! `--archive`: the libraries of an image's objects, found by comparing it
//! with static libraries given beside it. (What is found is tested against
//! linkers' maps in `turbonop-program`'s tests.)

use std::process::Command;

/// Runs hexcavator in `testdata/archives/<program>`: its standard output,
/// and its standard error.
fn run(program: &str, args: &[&str]) -> (String, String) {
    let directory = format!(
        "{}/../../testdata/archives/{program}",
        env!("CARGO_MANIFEST_DIR")
    );
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .current_dir(directory)
        .args(args)
        .output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).replace("\r\n", "\n");
    (text(&out.stdout), text(&out.stderr))
}

const BOTH: [&str; 4] = ["--archive", "libshapes.a", "--archive", "libwords.a"];

/// `size`, by itself and by libraries: with no debug information, too.
#[test]
fn size_names_them() {
    for program in ["elf-x64", "elf-x64-debug", "elf-arm64", "macho-arm64"] {
        let (tables, notes) = run(program, &[&["size", "program"], &BOTH[..]].concat());
        assert!(
            tables.contains("libshapes.a") && tables.contains("libwords.a"),
            "{program}: {tables}"
        );
        assert!(notes.contains("most likely the archive's given"), "{notes}");
    }
    for program in ["elf-x64", "elf-riscv64", "macho-arm64", "wasm32"] {
        let args = ["size", "--by", "libraries", "--csv", "program"];
        let (rows, _) = run(program, &[&args[..], &BOTH[..]].concat());
        assert!(
            rows.contains("\nlibshapes.a,") && rows.contains("\nlibwords.a,"),
            "{program}: {rows}"
        );
        // (None is named without them.)
        let (rows, _) = run(program, &args);
        assert!(!rows.contains(".a,"), "{program}: {rows}");
    }
}

/// `part`, `about`, `at`, and `symbols` name them too, each as sure as it is.
#[test]
fn every_command_that_names_libraries() {
    let (part, _) = run(
        "elf-x64",
        &[&["part", "program", "libshapes.a"], &BOTH[..]].concat(),
    );
    assert!(
        part.contains("Objects, 2:") && part.contains("ledger_total") && part.contains("areas.o"),
        "{part}"
    );
    let (part, _) = run(
        "elf-x64",
        &[&["part", "program", "words.o"], &BOTH[..]].concat(),
    );
    assert!(part.contains("libwords.a (likely)"), "{part}");
    let later = ["--archive", "libwords-later.a"];
    let (part, notes) = run(
        "elf-x64",
        &[&["part", "program", "words.o"], &later[..]].concat(),
    );
    assert!(part.contains("libwords-later.a (possible)"), "{part}");
    assert!(notes.contains("another version"), "{notes}");
    let about = |archive: &str| {
        let args = [
            "about",
            "--json",
            "program",
            "words_hash",
            "--archive",
            archive,
        ];
        let answer: serde_json::Value = serde_json::from_str(&run("elf-x64", &args).0).unwrap();
        answer
    };
    for (archive, known) in [("libwords.a", "likely"), ("libwords-later.a", "possible")] {
        let answer = about(archive).to_string();
        assert!(
            answer.contains(&format!("\"libraryKnown\":\"{known}\"")) && answer.contains(archive),
            "{answer}"
        );
    }
    let (at, _) = run(
        "elf-x64",
        &[&["at", "program", "0x2012c4"], &BOTH[..]].concat(),
    );
    assert!(at.contains("libshapes.a"), "{at}");
    let query = "name = words_hash select name, library";
    let (rows, _) = run(
        "elf-x64",
        &[&["symbols", "program", query], &BOTH[..]].concat(),
    );
    assert!(rows.contains("libwords.a"), "{rows}");
}

/// What can't be compared is said, in every command.
#[test]
fn what_isnt_an_archive_of_its() {
    for command in [&["size", "program"][..], &["part", "program", "libwords.a"]] {
        for (archive, why) in [
            ("program", "not a static library"),
            ("../wasm32/libwords.a", "for wasm32"),
            ("none.a", "none.a"),
        ] {
            let (out, error) = run("elf-x64", &[command, &["--archive", archive]].concat());
            assert!(out.is_empty() && error.contains(why), "{out}{error}");
        }
    }
}
