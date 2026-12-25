//! Static libraries in every command: their objects' symbols, types, lines,
//! and code together, each object a compiland.

use std::path::Path;
use std::process::Command;

fn run(command: &str, file: &str, rest: &[&str]) -> (bool, String, String) {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .current_dir(testdata)
        .args(command.split(' '))
        .arg(file)
        .args(rest)
        .output()
        .unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (out.status.success(), text(out.stdout), text(out.stderr))
}

fn json(command: &str, file: &str, rest: &[&str]) -> serde_json::Value {
    let rest: Vec<&str> = rest.iter().copied().chain(["--json"]).collect();
    let (ok, out, err) = run(command, file, &rest);
    assert!(ok, "{command} {file}: {err}");
    serde_json::from_str(&out).unwrap()
}

/// A library's symbols are its objects', each its object's.
#[test]
fn symbols() {
    for (library, members) in [
        ("coff/objects.lib", &["objects-big.obj", "objects.obj"][..]),
        (
            "macho/libprogram-arm64.a",
            &["program-arm64.o", "second-arm64.o"],
        ),
    ] {
        let names = |file: &str| {
            let said = json("symbols", file, &["--limit", "0"]);
            let all = said["rows"].as_array().unwrap().clone();
            let mut names: Vec<(String, u64)> = all
                .iter()
                .map(|s| {
                    let size = s["vm"].as_u64().unwrap();
                    (s["name"].as_str().unwrap().to_string(), size)
                })
                .collect();
            names.sort();
            names
        };
        let mut each: Vec<(String, u64)> = members
            .iter()
            .flat_map(|m| names(&format!("{library}!/{m}")))
            .collect();
        each.sort();
        assert!(each.len() > 5);
        assert_eq!(names(library), each, "{library}");
    }
    let (_, out, _) = run("symbols", "macho/libprogram-arm64.a", &[]);
    let row = |name: &str| out.lines().find(|l| l.starts_with(name)).unwrap();
    assert!(row("compute(int)").contains("program-arm64.o"), "{out}");
    assert!(row("second_len()").contains("second-arm64.o"), "{out}");
}

/// A class that several objects define is one; a library's lines are each
/// object's.
#[test]
fn types_and_lines() {
    let (ok, out, _) = run("types", "coff/objects.lib", &[]);
    assert!(ok && out.starts_with("2 types;"), "{out}");
    let (ok, out, _) = run("sourcefiles", "coff/objects.lib", &[]);
    // (161 bytes of each.)
    assert!(ok && out.starts_with("1 source file: 322 bytes"), "{out}");
}

/// A function of a library, or of a COFF object: one that several objects
/// have is told by its address.
#[test]
fn disassembly() {
    let (ok, alone, err) = run("disasm", "coff/objects.obj", &["exported"]);
    assert!(ok && alone.starts_with("exported(int):\n"), "{alone}{err}");
    let (ok, _, err) = run("disasm", "coff/objects.lib", &["exported"]);
    assert!(!ok);
    let choices: Vec<&str> = err
        .lines()
        .filter_map(|l| l.trim().strip_prefix("exported(int) at "))
        .collect();
    assert_eq!(choices.len(), 2, "{err}");
    for at in choices {
        let (ok, out, err) = run("disasm", "coff/objects.lib", &[at]);
        assert!(ok, "{err}");
        assert_eq!(out.lines().count(), alone.lines().count(), "{out}");
    }
    let (ok, out, _) = run("disasm", "elf/program.a", &["compute"]);
    assert!(ok && out.starts_with("compute(int):\n"), "{out}");
}

/// What isn't read of one is said, and the mitigations of its objects are
/// told together.
#[test]
fn what_is_said_of_one() {
    let (_, _, err) = run("symbols", "elf/program.a", &[]);
    assert!(
        err.contains(
            "not read: program-aarch64-linux-gnu.o, for another system than the others' (ELF x64)"
        ),
        "{err}"
    );
    let (ok, out, _) = run("security", "macho/libprogram-arm64.a", &[]);
    assert!(
        ok && out.contains("a static library of 2 objects, not linked"),
        "{out}"
    );
    let (ok, _, err) = run(
        "symbols",
        "coff/objects.lib",
        &["--debug", "coff/README.md"],
    );
    assert!(
        !ok && err.contains("have their own debug information"),
        "{err}"
    );
}

/// `dump dwarf` shows each object's; and says so of a library, or an image,
/// that has none.
#[test]
fn dumped_dwarf() {
    // (Unasked, a universal library's image is this machine's.)
    let (ok, all, _) = run(
        "dump dwarf",
        "macho/libprogram-universal.a",
        &["--arch", "x86_64"],
    );
    assert!(ok);
    for object in ["program-x86_64.o", "second-x86_64.o"] {
        let named = format!("macho/libprogram-universal.a({object}): DWARF");
        assert_eq!(all.matches(&named).count(), 1, "{all}");
    }
    for file in ["coff/objects.lib", "clr/Hello.exe"] {
        let (ok, _, why) = run("dump dwarf", file, &[]);
        assert!(!ok && why.ends_with("it has no DWARF\n"), "{why}");
    }
}

/// An executable older than PE is said to be, and by what it is read.
#[test]
fn older_executables() {
    let (ok, _, why) = run("symbols", "legacy/sample-vxd.le", &[]);
    assert!(
        !ok && why.contains("LE, or LX executable (which `hexcavator info`"),
        "{why}"
    );
}

/// What an object of a library refers to in another is that, as when they
/// are linked together; what none defines is undefined.
#[test]
fn references_among_objects() {
    let library = "macho/libprogram-arm64.a";
    let (ok, out, err) = run("refs", library, &["second_len()"]);
    assert!(ok && out.contains("start() calls it"), "{out}{err}");
    let (ok, out, _) = run("disasm", library, &["start()"]);
    assert!(ok && out.contains("bl          second_len()"), "{out}");
    // Alone, the object only names it.
    let object = "macho/libprogram-arm64.a!/program-arm64.o";
    let (ok, out, _) = run("refs", object, &["start()"]);
    assert!(
        ok && out.contains("calls second_len  (undefined)") && !out.contains("tlv_bootstrap"),
        "{out}"
    );
    // Each object's copy of a table has its own copies of the functions.
    let (ok, out, _) = run("vtables", "coff/objects.lib", &[]);
    assert!(ok && out.contains("(4 tables)"), "{out}");
    assert_eq!(out.matches("Square::area() const").count(), 2, "{out}");
    assert_eq!(out.matches("(undefined)  _purecall").count(), 2, "{out}");
}
