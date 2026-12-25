//! `dump --json`: what a file holds, the same for every format, and of a
//! static library and a universal file, what each file in it does.

use std::process::Command;

use serde_json::Value;

/// `dump --json`'s answer, and whether it could read every file.
fn dump(args: &[&str]) -> (Value, bool) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["dump", "--json"])
        .args(args)
        .output()
        .unwrap();
    let answer = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{args:?}: {e}: {}", String::from_utf8_lossy(&out.stderr)));
    (answer, out.status.success())
}

/// What it says of one file, which it can read.
fn of(path: &str, options: &[&str]) -> Value {
    let (mut answer, read) = dump(&[options, &[path]].concat());
    assert!(read, "{path}");
    assert_eq!(answer["schemaVersion"], 1);
    answer["files"][0].take()
}

fn testdata(path: &str) -> String {
    format!("{}/../../testdata/{path}", env!("CARGO_MANIFEST_DIR"))
}

fn list<'v>(of: &'v Value, name: &str) -> &'v [Value] {
    of[name].as_array().map_or(&[], Vec::as_slice)
}

/// What is said of a member, without where it is.
fn alone(v: &Value) -> Value {
    let mut v = v.clone();
    let v2 = v.as_object_mut().unwrap();
    for name in ["path", "name", "offset"] {
        v2.remove(name);
    }
    v
}

/// Every kind of member is described as the same file is alone.
#[test]
fn members_are_described_as_files() {
    let mut kinds = Vec::new();
    for library in [
        "coff/objects.lib",
        "coff/imports.lib",
        "coff/ltcg.lib",
        "elf/program.a",
        "wasm/library.a",
        "llvm-bitcode/libbitcode.a",
    ] {
        let path = testdata(library);
        let whole = of(&path, &[]);
        assert_eq!(whole["kind"], "static-library", "{library}");
        let members = list(&whole, "members");
        assert!(!members.is_empty(), "{library}");
        for m in members {
            let name = m["name"].as_str().unwrap();
            let kind = m["kind"].as_str().unwrap_or("none");
            let format = m["format"].as_str().unwrap_or("none");
            let what = (kind.to_string(), format.to_string());
            if !kinds.contains(&what) {
                kinds.push(what);
            }
            // (Members of one name, an import library's, can't be told apart
            // by it.)
            if members.iter().filter(|o| o["name"] == m["name"]).count() == 1 {
                let file = of(&format!("{path}!/{name}"), &[]);
                assert_eq!(alone(&file), alone(m), "{library}: {name}");
            }
            assert!(m["offset"].as_u64() < whole["size"].as_u64(), "{name}");
        }
    }
    kinds.sort();
    let kinds: Vec<_> = kinds.iter().map(|(k, f)| (&**k, &**f)).collect();
    assert_eq!(
        kinds,
        [
            ("import", "pe"),
            ("intermediate", "pe"),
            ("object", "elf"),
            ("object", "llvm-bitcode"),
            ("object", "pe"),
            ("object", "wasm"),
        ]
    );
}

/// A universal file's libraries, of Mach-O objects.
#[test]
fn universal_library() {
    let whole = of(&testdata("macho/libprogram-universal.a"), &[]);
    assert_eq!(whole["kind"], "universal");
    let architectures = list(&whole, "architectures");
    assert_eq!(architectures.len(), 2);
    for a in architectures {
        assert_eq!(a["kind"], "static-library");
        for m in list(a, "members") {
            assert_eq!(
                (&m["kind"], &m["format"]),
                (&"object".into(), &"macho".into())
            );
            assert!(!list(m, "sections").is_empty() && !list(m, "symbols").is_empty());
        }
    }
}

/// An object's undefined symbols, and the relocations that refer to them.
#[test]
fn objects_symbols_and_relocations() {
    let object = of(&testdata("alike/objects/x64.o"), &[]);
    let outside: Vec<&Value> = list(&object, "symbols")
        .iter()
        .filter(|s| s["name"] == "outside")
        .collect();
    assert_eq!(outside.len(), 1);
    assert_eq!(outside[0]["state"], "undefined");
    assert_eq!(outside[0].get("sectionNumber"), None);
    let text = list(&object, "sections")
        .iter()
        .find(|s| s["name"] == ".text")
        .unwrap();
    let calls = list(text, "relocations")
        .iter()
        .filter(|r| r["symbol"] == "outside");
    assert!(calls.count() >= 1);
}

/// Compact relocations (`SHT_CREL`) are relocations like any (as many as
/// llvm-readobj lists).
#[test]
fn compact_relocations() {
    let object = of(
        &testdata("elf/model/clang-x86_64-crel.o"),
        &["/relocations"],
    );
    let counted: usize = list(&object, "sections")
        .iter()
        .map(|s| list(s, "relocations").len())
        .sum();
    assert_eq!(counted, 31);
}

/// Only what is asked for is said, and a file that can't be read has its
/// error, beside the others' answers.
#[test]
fn parts_and_errors() {
    let object = testdata("alike/objects/x64.o");
    let symbols = of(&object, &["/symbols"]);
    assert!(symbols.get("symbols").is_some() && symbols.get("sections").is_none());
    let (answer, read) = dump(&[&object, "nonesuch.o"]);
    assert!(!read);
    assert_eq!(answer["files"][0]["kind"], "object");
    assert!(answer["files"][1]["error"].is_string());
    assert_eq!(answer["files"][1].get("kind"), None);
}
