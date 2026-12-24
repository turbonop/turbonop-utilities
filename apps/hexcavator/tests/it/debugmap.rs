//! A Mach-O image without a dSYM: its DWARF read from the objects its
//! debug map names (testdata/macho/oso: one object given whole, one a
//! member of an archive; see tools/macho/build.cmd), against dsymutil's
//! dSYM of the same image (`oso-<arch>.dsymutil`): each command's output
//! the same either way (but the libraries, which only the debug map
//! names: a dSYM doesn't keep its objects' archives).

use std::path::{Path, PathBuf};
use std::process::Command;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/macho/oso")
}

fn hexcavator(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(args)
        .current_dir(dir())
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const QUERY: &str = "select name, kind, file, vm, rva, section, compiland, static, source, line";

#[test]
fn the_debug_map_reads_as_dsymutil_s_dsym() {
    for arch in ["arm64", "x86_64"] {
        let image = format!("oso-{arch}");
        let dsym = format!("oso-{arch}.dsymutil");
        let commands: [&[&str]; 9] = [
            &["symbols", QUERY],
            &["sourcefiles", "-n", "0"],
            &["sourcefiles", "-file", "program.c"],
            &["sourcefiles", "-file", "second.c"],
            &["inlines", "-n", "0"],
            &["refs", "-n", "0"],
            &["size", "-sizebench"],
            &["security", "-audit"],
            &["data"],
        ];
        for c in commands {
            let (cmd, rest) = c.split_first().unwrap();
            // (`symbols` takes its text after the image; `data` a name.)
            let tail: Vec<&str> = match *cmd {
                "symbols" => vec![&image, rest[0]],
                "data" => vec![&image, "counter"],
                _ => rest.iter().copied().chain([image.as_str()]).collect(),
            };
            let mut mapped = vec![*cmd];
            mapped.extend(&tail);
            let mut oracle = vec![*cmd, "-pdb", &dsym];
            oracle.extend(&tail);
            let (ok, got, err) = hexcavator(&mapped);
            assert!(ok, "{arch} {c:?}: {err}");
            let (ok, want, err) = hexcavator(&oracle);
            assert!(ok, "{arch} {c:?} (dSYM): {err}");
            // (SizeBench's lines without their libraries: each compiland's
            // and range's, in order.)
            let unlibrary = |text: &str| -> Vec<String> {
                let mut lines: Vec<String> = text
                    .lines()
                    .filter(|l| !l.starts_with("LIB"))
                    .map(|l| match l.split_once(' ') {
                        Some((tag, rest)) if tag.starts_with("COMPILAND") || tag == "RANGE" => {
                            format!("{tag} {}", rest.split_once(" | ").map_or(rest, |r| r.1))
                        }
                        _ => l.to_string(),
                    })
                    .collect();
                lines.sort();
                lines
            };
            if *cmd == "size" {
                assert_eq!(unlibrary(&got), unlibrary(&want), "{arch} {c:?}");
            } else {
                assert_eq!(got, want, "{arch} {c:?}");
            }
            assert!(!got.trim().is_empty(), "{arch} {c:?}: nothing");
        }
        // Each object's code is there, by source line.
        let (_, q, _) = hexcavator(&["symbols", &image, QUERY]);
        for name in [
            "compute(int)",
            "second_sum(int)",
            "second_table",
            "hidden_state",
        ] {
            assert!(q.contains(name), "{arch}: {name} in\n{q}");
        }
        assert!(q.contains("program.c") && q.contains("second.c"), "{q}");
    }
}

#[test]
fn objects_of_an_archive_name_it_and_info_lists_them() {
    let (ok, q, err) = hexcavator(&["symbols", "oso-arm64", "select name, library"]);
    assert!(ok, "{err}");
    let line = q.lines().find(|l| l.starts_with("second_sum")).unwrap();
    assert!(line.contains("libsecond-arm64.a"), "{line}");
    let line = q.lines().find(|l| l.starts_with("compute")).unwrap();
    assert!(!line.contains(".a"), "{line}");
    let (ok, info, err) = hexcavator(&["info", "-json", "oso-arm64"]);
    assert!(ok, "{err}");
    let v: serde_json::Value = serde_json::from_str(&info).unwrap();
    let debug = &v["files"][0]["debug"];
    assert_eq!(debug["kind"], "debugmap", "{v}");
    let objects: Vec<&str> = debug["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o.as_str().unwrap())
        .collect();
    assert_eq!(objects.len(), 2, "{objects:?}");
    assert!(objects.iter().any(|o| o.ends_with("program-arm64.o")));
    assert!(objects.iter().any(|o| o.ends_with("libsecond-arm64.a")));
    let tools: Vec<&str> = v["files"][0]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert!(tools.contains(&"dump dwarf"), "{tools:?}");
    // hexcavator dump dwarf: each object's, in turn.
    let (ok, out, err) = hexcavator(&["dump", "dwarf", "-summary", "oso-arm64"]);
    assert!(ok, "{err}");
    assert!(out.contains("program-arm64.o: DWARF"), "{out}");
    assert!(
        out.contains("libsecond-arm64.a(second-arm64.o): DWARF"),
        "{out}"
    );
}

#[test]
fn without_its_objects_an_image_has_no_debug_information() {
    let tmp = std::env::temp_dir().join(format!("hexcavator-debugmap-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let image = tmp.join("oso-arm64");
    std::fs::copy(dir().join("oso-arm64"), &image).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["symbols"])
        .arg(&image)
        .arg("select name")
        .current_dir(&tmp)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
    // (Its symbols are what its symbol table says.)
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("no debug information found"), "{err}");
}

/// The size report's libraries are the debug map's archives (as it names
/// them), each with its members' compilands.
#[test]
fn size_libraries_are_the_debug_maps_archives() {
    let (ok, out, err) = hexcavator(&["size", "oso-arm64"]);
    assert!(ok, "{err}");
    assert!(out.contains("Libraries: 2"), "{out}");
    let line = out
        .lines()
        .find(|l| l.trim_end().ends_with("libsecond-arm64.a"))
        .unwrap_or_else(|| panic!("{out}"));
    // (second.c's code and data, and nothing of program.c's.)
    assert!(line.split_whitespace().next() == Some("236"), "{line}");
    // bloaty's libraries source, too: the archive's, and the object
    // linked directly in none.
    let (ok, out, err) = hexcavator(&["size", "-d", "libraries", "oso-arm64"]);
    assert!(ok, "{err}");
    assert!(out.contains("libsecond-arm64.a"), "{out}");
    assert!(out.contains("[no library]"), "{out}");
}
