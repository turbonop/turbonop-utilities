//! A program that .NET compiled ahead of time, without its IL (Native AOT):
//! what its runtime's own tables say of it, and its names, sizes, and
//! references as they give them, with its PDB and without.

use std::process::Command;

use serde_json::Value;

/// tools/clr/Ahead.cs, compiled by tools/clr/ahead.cmd.
const AHEAD: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/clr/aot/Ahead.exe"
);

fn run(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(args)
        .output()
        .unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace('\r', "");
    (out.status.success(), text(&out.stdout), text(&out.stderr))
}

fn json(command: &str, args: &[&str]) -> Value {
    let (ok, out, err) = run(&[&[command, "--json"], args].concat());
    assert!(ok, "{command} {args:?}: {err}");
    serde_json::from_str(&out).unwrap()
}

#[test]
fn info_says_what_it_is() {
    let v = json("info", &[AHEAD]);
    let file = &v["files"][0];
    let aot = &file["nativeAot"];
    assert_eq!(aot["runtime"], ".NET 9");
    assert_eq!(aot["formatVersion"], "10.1");
    let assemblies = aot["assemblies"].as_array().unwrap();
    assert_eq!(assemblies.len(), 6);
    assert_eq!(assemblies[0]["name"], "Ahead");
    let commands = file["commands"].as_array().unwrap();
    assert!(commands.iter().any(|c| c == "dump dotnet"), "{commands:?}");
    let (ok, text, _) = run(&["info", AHEAD]);
    assert!(ok);
    let says = "compiled ahead of time by .NET 9 (Native AOT, format 10.1)";
    assert!(text.contains(says), "{text}");
}

#[test]
fn its_tables_are_dumped() {
    let (ok, text, error) = run(&["dump", "dotnet", "--all", AHEAD]);
    assert!(ok, "{error}");
    assert!(!text.contains("damaged") && !text.contains("undecodable"));
    for line in [
        "NativeAot version=10.1 (.NET 9) ",
        "  section 313 EmbeddedMetadata ",
        "String 0x14010e8e0 \"{0} (0x{0:x4})\"",
        "Function 0x140001fb4 [Ahead] Shapes.Circle::Area()",
        "MethodTable 0x140110730 [Ahead] Shapes.Circle class size=0x50 object=24 methods=5 of=Shapes.Shape",
        "  implements Shapes.IShape",
    ] {
        assert!(text.lines().any(|l| l.starts_with(line)), "{line}");
    }
}

#[test]
fn what_only_an_assembly_has_it_has_not() {
    for args in [&["--il"][..], &["--pdb"], &["--table", "TypeDef"]] {
        let (ok, _, error) = run(&[&["dump", "dotnet"], args, &[AHEAD]].concat());
        assert!(!ok && error.contains("has no IL"), "{args:?}: {error}");
    }
}

/// The program with no PDB beside it, in a directory of its own.
struct Stripped(std::path::PathBuf);

impl Stripped {
    fn new(test: &str) -> Self {
        let name = format!("hexcavator-aot-{test}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(AHEAD, dir.join("Alone.exe")).unwrap();
        Self(dir)
    }

    fn path(&self) -> String {
        self.0.join("Alone.exe").to_str().unwrap().to_string()
    }
}

impl Drop for Stripped {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex(v: &Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// Every symbol: (address, size, name, compiland, library).
fn symbols(path: &str) -> Vec<(u64, u64, String, String, String)> {
    let v = json("symbols", &["--limit", "0", path]);
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let rows = v["rows"].as_array().unwrap().iter();
    let mut all: Vec<_> = rows
        .filter(|r| r["folded"] == false)
        .map(|r| {
            let size = r["vm"].as_u64().unwrap();
            let (compiland, library) = (text(&r["compiland"]), text(&r["library"]));
            (hex(&r["rva"]), size, text(&r["name"]), compiland, library)
        })
        .collect();
    all.sort();
    all
}

/// The names .NET has for them, whose they are, and their sizes: with the
/// PDB, and from the image alone.
#[test]
fn symbols_are_named_as_dotnet_names_them() {
    let stripped = Stripped::new("symbols");
    let with = symbols(AHEAD);
    let without = symbols(&stripped.path());
    for (all, which) in [(&with, "with"), (&without, "without")] {
        for (name, size) in [
            ("Shapes.Circle::Area()", 21),
            ("[method table] Shapes.Circle", 80),
        ] {
            let found = all.iter().find(|s| s.2 == name);
            let (_, its, _, compiland, library) =
                found.unwrap_or_else(|| panic!("{name} {which} a PDB"));
            assert_eq!(*its, size, "{name}");
            assert_eq!(compiland, "Shapes.Circle", "{name}");
            assert_eq!(library, "Ahead.dll", "{name}");
        }
        // Each byte is one symbol's.
        let mut end = 0;
        for (at, size, name, ..) in all {
            assert!(*size == 0 || *at >= end, "{name} {which} a PDB");
            end = end.max(at + size);
        }
    }
    // What the image alone says of a method's code, the PDB agrees with.
    let methods = |all: &[(u64, u64, String, String, String)]| -> Vec<(u64, u64, String)> {
        let its = all
            .iter()
            .filter(|s| s.2.contains("::") && s.4.ends_with(".dll"));
        its.filter(|s| !s.2.starts_with(['[', '`']))
            .map(|s| (s.0, s.1, s.2.clone()))
            .collect()
    };
    let (with, without) = (methods(&with), methods(&without));
    assert!(without.len() > 2000, "{}", without.len());
    let missing: Vec<_> = without.iter().filter(|m| !with.contains(m)).collect();
    assert!(missing.is_empty(), "{missing:?}");
}

/// Sizes by assembly, namespace, and type: every byte of the file in one.
#[test]
fn sizes_are_by_assembly_namespace_and_type() {
    let stripped = Stripped::new("sizes");
    let length = std::fs::metadata(AHEAD).unwrap().len();
    for path in [AHEAD, &stripped.path()] {
        for (by, name) in [
            ("libraries", "Ahead.dll"),
            ("namespaces", "Shapes"),
            ("compilands", "Shapes.Circle"),
        ] {
            let v = json("size", &["--by", by, "--limit", "0", path]);
            let total = &v["total"];
            assert_eq!(total["file"], length, "{by}");
            let children = total["children"].as_array().unwrap();
            let sum: u64 = children.iter().map(|c| c["file"].as_u64().unwrap()).sum();
            assert_eq!(sum, length, "{by}");
            let its = children.iter().find(|c| c["name"] == name);
            assert!(
                its.is_some_and(|c| c["file"].as_u64() > Some(0)),
                "{by}: {name}"
            );
        }
    }
}

/// What uses what, through the method tables: a chain of them keeps a method
/// that is only called virtually.
#[test]
fn a_virtual_method_is_kept_by_its_method_table() {
    let (ok, text, error) = run(&["why", AHEAD, "Shapes.Circle::Area"]);
    assert!(ok, "{error}");
    for line in [
        "jumps to Program::Main(string[])",
        "refers to [method table] Shapes.Circle",
        "points to Shapes.Circle::Area()",
    ] {
        assert!(text.lines().any(|l| l.trim() == line), "{line}: {text}");
    }
    // What nothing is seen to use isn't said to be unused.
    let (ok, text, error) = run(&["recommend", AHEAD]);
    assert!(ok, "{error}");
    let says = "What is unreachable can't be known (it is a .NET program compiled ahead of time";
    assert!(text.contains(says), "{text}");
    assert!(!text.contains("/Gy"), "{text}");
}

/// Without its PDB, what isn't known is said to be, not that there is none.
#[test]
fn stripped_it_says_what_it_does_not_know() {
    let stripped = Stripped::new("unknown");
    for (command, says) in [
        ("symbols", "named by what it keeps for its runtime"),
        ("inlines", "records no inlined functions"),
        ("types", "records no types"),
        ("sourcefiles", "records no source lines"),
    ] {
        let (ok, _, error) = run(&[command, &stripped.path()]);
        assert!(ok && error.contains(says), "{command}: {error}");
    }
}
