//! A program that .NET compiled ahead of time, without its IL (Native AOT):
//! what its runtime's own tables say of it.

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
