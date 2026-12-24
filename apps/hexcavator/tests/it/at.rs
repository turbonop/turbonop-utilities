//! `hexcavator at` end to end: what is at an address, in every format.

use std::path::Path;
use std::process::Command;

fn at(options: &[&str], file: &str, address: &str) -> (Option<i32>, String, String) {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(file);
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("at")
        .args(options)
        .arg(file)
        .arg(address)
        .output()
        .unwrap();
    let text = |b| String::from_utf8(b).unwrap();
    (out.status.code(), text(out.stdout), text(out.stderr))
}

/// Relative to the image, or with its base: the same place.
#[test]
fn addresses_either_way() {
    let relative = at(&[], "lines/lines.exe", "0x1062");
    assert_eq!(relative.0, Some(0), "{}", relative.2);
    for what in ["  sections      .text", "  symbols       main", "[0x1060, "] {
        assert!(relative.1.contains(what), "{}", relative.1);
    }
    assert_eq!(at(&[], "lines/lines.exe", "140001062"), relative);
}

#[test]
fn every_format() {
    for (file, name) in [
        ("shop.exe", "run"),
        ("shop.elf", "run"),
        ("shop.macho", "run"),
        ("shop.wasm", "run"),
    ] {
        let file = format!("four-formats/{file}");
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata")
            .join(&file);
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(["symbols", "--json"])
            .arg(path)
            .arg(format!("name~'\\b{name}\\b' kind=function limit 1"))
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let row = &v["rows"][0];
        let address = row["rva"].as_str().expect(&file);
        let (code, text, e) = at(&["--json"], &file, address);
        assert_eq!(code, Some(0), "{file}: {e}");
        let found: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(
            found["symbols"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["name"] == row["name"]),
            "{file}: {row} {found}"
        );
        assert!(
            found["ranges"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["dataSource"] == "sections" && r["name"].is_string()),
            "{found}"
        );
    }
}

#[test]
fn files_and_errors() {
    let (code, text, e) = at(&["--file-offset"], "coff/objects.lib", "8");
    assert_eq!(code, Some(0), "{e}");
    assert!(text.contains("  armembers     [AR Headers]"), "{text}");
    let (code, _, e) = at(&[], "lines/lines.exe", "0xfffffff");
    assert_eq!(code, Some(3));
    assert!(e.contains("nothing is at 0xfffffff in the image"), "{e}");
    let (code, _, e) = at(&[], "lines/lines.exe", "main");
    assert_eq!(code, Some(2));
    assert!(e.contains("'main' is not a hexadecimal address"), "{e}");
}
