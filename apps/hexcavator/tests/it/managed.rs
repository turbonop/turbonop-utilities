//! .NET assemblies, asked what native images are: their metadata (and
//! their portable PDB) answers, or the answer says why it can't.

use std::process::Command;

use serde_json::Value;

const SAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/clr/Sample.dll");
const HELLO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/clr/Hello.exe");
const MODULE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/clr/Sample.Extra.netmodule"
);
/// One with a Windows PDB, whose lines aren't read.
const WINDOWS_PDB: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/sizebench/bin/SizeBenchV2.AnalysisEngine.Tests.Dllx64Managed.dll"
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

/// The answer's notes, as one text.
fn notes(v: &Value) -> String {
    let all = v["notes"].as_array().map(Vec::as_slice).unwrap_or_default();
    let all: Vec<&str> = all.iter().filter_map(Value::as_str).collect();
    all.join("\n")
}

#[test]
fn every_command_answers_of_every_assembly() {
    for image in [SAMPLE, HELLO, MODULE, WINDOWS_PDB] {
        for command in [
            "info",
            "size",
            "symbols",
            "findings",
            "recommend",
            "types",
            "vtables",
            "refs",
            "annotations",
            "init",
            "relocations",
            "inlines",
            "sourcefiles",
            "generics",
            "panics",
            "futures",
            "batch",
            "security",
            "resources",
        ] {
            let (ok, _, err) = run(&[command, image]);
            assert!(ok, "{command} {image}: {err}");
        }
        // (No: they differ. What went wrong is on standard error.)
        let (ok, out, err) = run(&["diff", image, SAMPLE]);
        assert!(ok == (image == SAMPLE) && err.is_empty(), "{image}: {err}");
        assert!(out.contains("Bytes: "), "{image}: {out}");
    }
}

#[test]
fn a_method_is_a_function() {
    let about = json("about", &[SAMPLE, "Sample.Code::Exceptions"]);
    assert_eq!(about["name"], "Sample.Code::Exceptions(int32)");
    assert_eq!(about["address"], "0x100021f0");
    let file = about["source"].as_str().unwrap();
    assert!(file.ends_with("Sample.cs"), "{about}");
    assert_eq!(about["line"], 141);

    let at = json("at", &[SAMPLE, "0x100021f8"]);
    assert!(at.to_string().contains("Sample.Code::Exceptions(int32)"));
    let (_, out, _) = run(&["symbolize", SAMPLE, "0x100021fc"]);
    assert!(out.contains("Sample.Code::Exceptions(int32)+0xc"), "{out}");
    assert!(out.contains("Sample.cs:"), "{out}");
    let part = json("part", &[SAMPLE, "Sample.Circle"]);
    assert!(
        part["size"].is_object() || part["file"].is_number(),
        "{part}"
    );
}

#[test]
fn il_is_listed_in_blocks() {
    let l = json(
        "disasm",
        &["--blocks", SAMPLE, "Sample.Code::Switch(int32)"],
    );
    assert_eq!(l["isa"], "cil");
    let lines = l["lines"].as_array().unwrap();
    let switch = lines
        .iter()
        .position(|x| x["text"].as_str().unwrap().starts_with("switch (L"))
        .unwrap();
    // Each of its cases is a block it goes to, and so is the next.
    let blocks = l["blocks"].as_array().unwrap();
    let ends = |b: &&Value| {
        b["firstInstruction"].as_u64().unwrap() + b["instructionCount"].as_u64().unwrap()
            == switch as u64 + 1
    };
    let to = blocks.iter().find(ends).unwrap()["successors"]
        .as_array()
        .unwrap();
    assert!(to.len() > 2, "{to:?}");
    assert!(to.iter().any(|s| s["edge"] == "not-taken"));

    // A handler starts a block, though nothing branches to it.
    let l = json(
        "disasm",
        &["--blocks", SAMPLE, "Sample.Code::Exceptions(int32)"],
    );
    let heading = l["heading"].to_string();
    assert!(heading.contains("finally"), "{heading}");
    let code = u64::from_str_radix(&l["lines"][0]["address"].as_str().unwrap()[2..], 16).unwrap();
    let handler = format!("{:#x}", code + 0x45);
    let lines = l["lines"].as_array().unwrap();
    let first = lines.iter().position(|x| x["address"] == handler.as_str());
    let first = first.unwrap() as u64;
    let blocks = l["blocks"].as_array().unwrap();
    assert!(blocks.iter().any(|b| b["firstInstruction"] == first));

    // Its text is IL's; a method with none says so.
    let (_, text, _) = run(&["disasm", SAMPLE, "Sample.Code::Exceptions"]);
    assert!(text.contains("\n  IL_0000: ldarg.0\n"), "{text}");
    let (_, text, _) = run(&["disasm", "--blocks", SAMPLE, "Sample.Code::Exceptions"]);
    assert!(text.contains("// .try IL_0000"), "{text}");
    assert!(
        text.contains("\nL2:\n") && text.contains("ble.s L"),
        "{text}"
    );
    let (_, text, _) = run(&["disasm", SAMPLE, "Sample.IShape::get_Area"]);
    assert!(text.contains("no IL body"), "{text}");
}

#[test]
fn a_layout_the_runtime_decides_isnt_known() {
    let union = json("types", &["--layout", "Sample.Union", SAMPLE]);
    assert_eq!(union["size"], 16);
    assert_eq!(union["parts"][1]["offset"], 0);
    assert_eq!(notes(&union), "");
    let circle = json("types", &["--layout", "Sample.Circle", SAMPLE]);
    assert!(circle["size"].is_null());
    let radius = &circle["parts"][0];
    assert_eq!(radius["name"], "radius");
    assert_eq!(
        (&radius["type"], &radius["size"]),
        (&"float64".into(), &8.into())
    );
    assert!(radius["offset"].is_null());
    assert!(notes(&circle).contains("runtime decides"), "{circle}");
    // Data that says no more than its size: none of it is padding.
    let list = json("types", &["--filter", "StaticArray", SAMPLE]);
    for t in list["types"].as_array().unwrap() {
        assert!(t["size"].is_number() && t["incomplete"] == true, "{t}");
    }
}

#[test]
fn what_it_cant_have_is_said_not_none() {
    for (command, why) in [
        ("vtables", "the runtime makes them"),
        ("inlines", "nothing is inlined in IL"),
        ("annotations", "native compiler"),
        ("init", "type initializers"),
        ("relocations", "native entry stub"),
        ("findings", "made as a .NET assembly runs"),
        ("recommend", "no linker drops or folds"),
        ("futures", "no Rust"),
        ("panics", "no Rust"),
    ] {
        let v = json(command, &[SAMPLE]);
        assert!(notes(&v).contains(why), "{command}: {v}");
    }
    let refs = json("refs", &[SAMPLE]);
    assert!(refs["unreachableUnknown"].is_string(), "{refs}");
}

#[test]
fn a_windows_pdb_isnt_said_to_have_no_lines() {
    for command in ["sourcefiles", "symbols", "refs"] {
        let v = json(command, &[WINDOWS_PDB]);
        assert!(notes(&v).contains("is a Windows PDB"), "{command}: {v}");
        assert!(!notes(&v).contains("records no"), "{command}: {v}");
    }
}

#[test]
fn info_says_what_can_be_asked() {
    let commands = |image| {
        let v = json("info", &[image]);
        let file = v["files"][0].clone();
        let all = file["commands"].as_array().unwrap().clone();
        let all: Vec<String> = all.iter().map(|c| c.as_str().unwrap().into()).collect();
        (all, file["debug"]["kind"].clone())
    };
    let (all, kind) = commands(SAMPLE);
    assert_eq!(kind, "portable-pdb");
    for c in ["symbols", "types", "sourcefiles", "refs", "disasm"] {
        assert!(all.iter().any(|a| a == c), "{c}: {all:?}");
    }
    assert!(!all.iter().any(|a| a == "vtables" || a == "dump dwarf"));
    let (all, kind) = commands(HELLO);
    assert_eq!(kind, "metadata");
    assert!(!all.iter().any(|a| a == "sourcefiles"), "{all:?}");
}

#[test]
fn a_references_graph_is_ils() {
    let of = json("refs", &[SAMPLE, "Sample.Point::ToString()"]);
    let to = of["references"].as_array().unwrap();
    let calls = |r: &Value| {
        let name = r["name"].as_str().unwrap();
        r["edge"] == "calls" && name.starts_with("Sample.Point::PrintMembers(")
    };
    assert!(to.iter().any(calls), "{of}");
    let (ok, out, err) = run(&["why", SAMPLE, "Sample.Code::Exceptions"]);
    assert!(ok, "{err}");
    assert!(out.contains("it is public"), "{out}");
}
