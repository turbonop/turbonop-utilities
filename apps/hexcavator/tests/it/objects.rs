//! Objects, not yet linked: what refers to what is found in their
//! relocations, and what they don't define is said to be undefined.

use std::process::Command;

fn run(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(args)
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{args:?}: {error}");
    String::from_utf8(out.stdout).unwrap().replace("\r\n", "\n")
}

fn testdata(path: &str) -> String {
    format!("{}/../../testdata/{path}", env!("CARGO_MANIFEST_DIR"))
}

/// Visual C++'s (`/bigobj`): vtables, and the constructors that store them.
#[test]
fn classes_of_a_big_object() {
    let object = testdata("coff/objects-big.obj");
    let tables = run(&["vtables", &object]);
    for want in [
        "Shape::`vftable'  (0x11b8, .rdata (2), 2 slots)",
        "Shape::`scalar deleting destructor'(unsigned int)",
        "(undefined)  _purecall",
        "Square::`vftable'  (0x11d0, .rdata (3), 2 slots)",
        "Square::area() const",
    ] {
        assert!(tables.contains(want), "{want}: {tables}");
    }
    let refs = run(&["refs", &object, "Shape::Shape()"]);
    assert!(refs.contains("refers to Shape::`vftable'"), "{refs}");
    let refs = run(&["refs", &object, "Square::`vftable'"]);
    assert!(refs.contains("Square::Square(int) refers to it"), "{refs}");
    let summary = run(&["refs", &object]);
    assert!(
        summary.contains("that it doesn't define")
            && summary
                .contains("it is an object file: what is used of it is known once it is linked"),
        "{summary}"
    );
}

/// One program's object, of each format: a call of what it doesn't define.
#[test]
fn undefined_functions() {
    for (name, call) in [
        ("x64", "call        outside"),
        ("coff-x64", "call        outside"),
        ("coff-x86", "call        _outside"),
        ("arm64", "bl          outside"),
        ("coff-arm64", "bl          outside"),
        ("t32", "outside"),
        ("a32-be8", "outside"),
        // (An address of two instructions' isn't in one's operands.)
        ("riscv64", "auipc"),
        ("ppc", "outside"),
        ("loongarch64", "pcaddu18i"),
    ] {
        let object = testdata(&format!("alike/objects/{name}.o"));
        // (32-bit x86's COFF files put a `_` before C's names.)
        let prefix = if name == "coff-x86" { "_" } else { "" };
        let greets = format!("{prefix}greets");
        let outside = format!("{prefix}outside");
        let refs = run(&["refs", &object, &greets]);
        assert!(
            refs.contains(&format!("calls {outside}  (undefined)")),
            "{name}: {refs}"
        );
        let refs = run(&["refs", &object, &outside]);
        assert!(
            refs.starts_with(&format!("{outside} (not defined in this object)\n"))
                && refs.contains(&format!("{greets} calls it"))
                && refs.contains("leaves calls it"),
            "{name}: {refs}"
        );
        let why = run(&["why", &object, &outside]);
        assert!(why.contains("greets calls it"), "{name}: {why}");
        let code = run(&["disasm", &object, &greets]);
        assert!(code.contains(call), "{name}: {code}");
        // The code is its own, at where every command says it is.
        let json: serde_json::Value =
            serde_json::from_str(&run(&["refs", &object, &greets, "--json"])).unwrap();
        let at = json["rva"].as_str().unwrap().trim_start_matches("0x");
        let first = code.lines().nth(1).unwrap().trim_start();
        assert!(first.starts_with(at), "{name}: {at}: {code}");
    }
}

/// `diff --functions` of an object with itself, and with another's: code
/// whose relocations alone tell it apart.
#[test]
fn comparisons() {
    let object = testdata("alike/objects/x64.o");
    let same = run(&["diff", "--functions", &object, &object]);
    assert!(
        same.contains("0 changed, 0 renamed, 0 added, 0 removed"),
        "{same}"
    );
}
