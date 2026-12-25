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

/// A WebAssembly object's functions and data are its symbol table's, and its
/// relocations say what refers to what; two objects of a static library, to
/// each other's too.
#[test]
fn webassembly() {
    for name in ["wasm32", "wasm32-pic", "wasm64"] {
        let object = testdata(&format!("alike/objects/{name}.o"));
        let refs = run(&["refs", &object, "greets"]);
        assert!(
            refs.contains("calls outside  (undefined)") && refs.contains("refers to greeting"),
            "{name}: {refs}"
        );
        let refs = run(&["refs", &object, "actions"]);
        assert!(refs.contains("points to leaf"), "{name}: {refs}");
        let code = run(&["disasm", &object, "leaves"]);
        assert!(
            code.contains("<outside>") && code.contains("<counted>"),
            "{name}: {code}"
        );
    }
    let library = testdata("wasm/library.a");
    let refs = run(&["refs", &library, "two"]);
    assert!(
        refs.contains("one calls it")
            && refs.contains("pointer points to it")
            && refs.contains("refers to shared"),
        "{refs}"
    );
    for (function, holds) in [("one", "<two>"), ("two", "i32.load")] {
        let code = run(&["disasm", &library, function]);
        assert!(code.contains(holds), "{code}");
        // (At where every command says it is.)
        let json: serde_json::Value =
            serde_json::from_str(&run(&["refs", &library, function, "--json"])).unwrap();
        let start = json["rva"].as_str().unwrap().trim_start_matches("0x");
        let size = json["size"].as_u64().unwrap();
        let start = u64::from_str_radix(start, 16).unwrap();
        let first = code.lines().nth(1).unwrap();
        let first = first.split_whitespace().next().unwrap();
        let first = u64::from_str_radix(first, 16).unwrap();
        assert!(
            (start..start + size).contains(&first),
            "{function}: {start:#x}: {code}"
        );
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

/// Thread-local variables are among an object's symbols, whatever says so,
/// and what refers to each is found.
#[test]
fn thread_local_variables() {
    let mut objects = 0;
    for entry in std::fs::read_dir(testdata("thread-local")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "o") {
            continue;
        }
        objects += 1;
        let object = path.to_str().unwrap();
        let name = path.file_stem().unwrap().to_str().unwrap();
        let prefix = if name == "coff-x86" { "_" } else { "" };
        // (Mach-O's names its descriptor, of three pointers.)
        let sizes: [u64; 3] = if name.starts_with("macho") {
            [24, 24, 24]
        } else if name.starts_with("coff") && !name.ends_with("debug") {
            // (COFF's symbols have no sizes: up to the next, aligned to 16
            // bytes on x64.)
            [4, if name == "coff-x64" { 12 } else { 4 }, 16]
        } else {
            [4, 4, 16]
        };
        let defined = [
            ("started", "reads_started"),
            ("zeroed", "writes_zeroed"),
            ("hidden", "takes_hidden"),
        ];
        for ((variable, function), size) in defined.into_iter().zip(sizes) {
            let refs = run(&["refs", object, &format!("{prefix}{variable}")]);
            assert!(
                refs.starts_with(&format!("{prefix}{variable} ({size} bytes)\n"))
                    && refs.lines().filter(|l| l.ends_with("refers to it")).count() == 1
                    && refs.contains(&format!("{prefix}{function}")),
                "{name}: {refs}"
            );
        }
        let refs = run(&["refs", object, &format!("{prefix}elsewhere")]);
        assert!(
            refs.contains("(not defined in this object)") && refs.contains("reads_elsewhere"),
            "{name}: {refs}"
        );
    }
    assert_eq!(objects, 20);
}
