//! .NET applications in one file (tools/clr/bundle.py): the program that is
//! their host, and the files in it.

use std::process::Command;

use serde_json::Value;

const BUNDLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/clr/bundle");
/// What they were made of.
const LIBRARIES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/deps/dotnet");
const ALL: [&str; 6] = [
    "app.exe",
    "compressed.exe",
    "net5.exe",
    "core3.exe",
    "app-linux",
    "app-macos",
];
/// The size of the string table of app-macos's host, as its linker made it.
const STRINGS: u64 = 40;

fn run(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn json(command: &str, args: &[&str]) -> Value {
    let mut all = vec![command, "--json"];
    all.extend_from_slice(args);
    let (_, out, err) = run(&all);
    serde_json::from_str(&out).unwrap_or_else(|e| panic!("{all:?}: {e}\n{out}{err}"))
}

#[test]
fn size_names_each_file() {
    for name in ALL {
        let path = format!("{BUNDLES}/{name}");
        let (ok, out, err) = run(&["size", "-d", "sections,symbols", "-n", "0", "--csv", &path]);
        assert!(ok, "{err}");
        // (sections, symbols, vm size, file size)
        let rows = out.lines().skip(1).map(|l| {
            let cells: Vec<&str> = l.split(',').collect();
            let size: u64 = cells[cells.len() - 1].parse().unwrap();
            (cells[0].to_string(), cells[1].to_string(), size)
        });
        let rows: Vec<_> = rows.collect();
        let total: u64 = rows.iter().map(|r| r.2).sum();
        assert_eq!(total, std::fs::metadata(&path).unwrap().len(), "{name}");
        let info = json("info", &[&path]);
        let files = info["files"][0]["application"]["files"].as_array().unwrap();
        assert_eq!(files.len(), 6);
        for file in files {
            let label = format!("[bundled] {}", file["path"].as_str().unwrap());
            let stored = file["compressedSize"].as_u64();
            let stored = stored.or(file["size"].as_u64()).unwrap();
            let row = rows.iter().find(|r| r.1 == label).unwrap();
            assert_eq!(row.0, "[.NET application bundle]");
            assert_eq!(row.2, stored, "{name}: {label}");
        }
        // Nothing of a PE host's file is left over. (In an ELF one, the
        // linker's own padding is.)
        let left = rows.iter().filter(|r| r.0 == "[Unmapped]");
        let left: u64 = left.map(|r| r.2).sum();
        assert!(left < 16, "{name}: {left}");
        // A Mach-O host's string table is said to go on over the bundle.
        let strings = rows.iter().filter(|r| r.0 == "String Table");
        let strings: u64 = strings.map(|r| r.2).sum();
        assert_eq!(strings, if name == "app-macos" { STRINGS } else { 0 });
    }
}

#[test]
fn every_command_opens_a_file_in_one() {
    let own = |name: &str| std::fs::read(format!("{LIBRARIES}/{name}")).unwrap().len();
    for name in ALL {
        let path = format!("{BUNDLES}/{name}!/app.dll");
        let info = json("info", &[&path]);
        assert_eq!(info["files"][0]["managed"]["identity"]["name"], "app");
        assert_eq!(info["files"][0]["size"], own("app.dll"), "{name}");
        let (ok, out, err) = run(&["disasm", &path, "App::Main"]);
        assert!(ok && out.contains("call"), "{name}: {out}{err}");
        let (ok, out, err) = run(&["dump", "dotnet", &path]);
        assert!(ok && out.contains("table MethodDef"), "{name}: {err}");
    }
    let (ok, _, err) = run(&["info", &format!("{BUNDLES}/app.exe!/none.dll")]);
    assert!(!ok && err.contains("has no file none.dll"), "{err}");
}

#[test]
fn at_says_which_file_a_byte_is_of() {
    let path = format!("{BUNDLES}/app.exe");
    let (ok, out, err) = run(&["at", &path, "--file-offset", "0x2100"]);
    assert!(ok, "{err}");
    assert!(out.contains("[bundled] app.dll  [0x2000, 0x3000)"), "{out}");
}
