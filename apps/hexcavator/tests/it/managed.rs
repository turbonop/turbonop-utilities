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
/// One compiled ahead of time (tools/clr/readytorun.py).
const COMPILED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/clr/ReadyToRun.dll"
);
/// One whose methods handle exceptions (tools/clr/Handlers.cs), compiled
/// ahead of time.
const HANDLERS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/clr/crossgen/handlers/x64-windows.dll"
);
/// Several assemblies' native code in one image (tools/clr/crossgen.cmd).
const COMPOSITE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/clr/crossgen/composite/composite.r2r.dll"
);
/// One whose PDB has more than lines (tools/clr/Debugging.cs).
const DEBUGGING: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/clr/Debugging.dll"
);
/// One for a system other than Windows.
const MACOS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/clr/crossgen/arm64-osx.dll"
);
/// `UNUSED`, compiled ahead of time.
const INLINING: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/clr/crossgen/Trim.dll"
);
/// A C++/CLI program, native code and IL together (tools/clr/Mixed.cpp).
const MIXED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/clr/Mixed.exe");
/// One of which some is used and some isn't (tools/clr/Trim.cs).
const UNUSED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/clr/Trim.dll");
/// One with names that differ only in case (tools/clr/Case.cs).
const CASE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/clr/Case.dll");
/// Programs and libraries that use each other.
const NET: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/deps/dotnet");
/// One of no code, whose Windows PDB so has no lines.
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
    for image in [
        SAMPLE,
        HELLO,
        MODULE,
        COMPILED,
        COMPOSITE,
        MACOS,
        WINDOWS_PDB,
        MIXED,
    ] {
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
    assert_eq!(l["isa"], "msil");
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
fn a_windows_pdb_without_code_has_no_lines() {
    let v = json("sourcefiles", &[WINDOWS_PDB]);
    assert!(notes(&v).contains("records no"), "{v}");
    for command in ["symbols", "refs"] {
        let v = json(command, &[WINDOWS_PDB]);
        assert_eq!(notes(&v), "", "{command}: {v}");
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

/// The one field with 24 bytes of initial data (six primes).
const PRIMES: &str = "<PrivateImplementationDetails>::197B93CAE488D58D929E2B5C281928D60E9685B6EB8995CA3754876945D862FA4";

#[test]
fn a_fields_data_by_name_and_by_address() {
    let bytes = "020000000300000005000000070000000b0000000d000000";
    let named = json("data", &[SAMPLE, PRIMES]);
    assert_eq!(named["bytes"], bytes);
    assert_eq!(named["address"], "0x10005ef0");
    // From its start, or from its middle, by either kind of address.
    for (address, offset) in [("0x10005ef0", 0), ("0x5ef4", 4), ("0x10005ef4", 4)] {
        let at = json("data", &[SAMPLE, address]);
        assert_eq!(
            (&at["name"], &at["bytes"]),
            (&named["name"], &named["bytes"])
        );
        assert_eq!(at["offset"], offset);
        assert_eq!(at["referrers"][0]["name"], "Sample.Circle::get_Primes()");
        // (No word of it is an address: IL names data by tokens.)
        assert_eq!(at["pointers"].as_array().unwrap().len(), 0);
    }
    // A method's bytes have no value; its name leads to its IL instead.
    let method = json("data", &[SAMPLE, "0x100021f8"]);
    assert_eq!(method["name"], "Sample.Code::Exceptions(int32)");
    assert!(method["decoded"].is_null(), "{method}");
    let (ok, _, err) = run(&["data", SAMPLE, "Sample.Code::Exceptions(int32)"]);
    assert!(!ok && err.contains("disassemble it"), "{err}");
}

#[test]
fn a_method_by_address_is_its_il() {
    let named = json("disasm", &[SAMPLE, "Sample.Code::Exceptions(int32)"]);
    // (Its header's address, and one in its code, by either kind.)
    for address in ["0x100021f0", "0x100021fd", "0x21fd"] {
        assert_eq!(json("disasm", &[SAMPLE, address]), named, "{address}");
    }
    let (ok, _, err) = run(&["disasm", SAMPLE, "0x10005ef0"]);
    assert!(!ok && err.contains("no method's IL is at"), "{err}");
}

/// IL is never read as the machine's code its header is for: what a method
/// calls, what is loaded by name, and what differs come of IL, or aren't
/// said.
#[test]
fn il_is_not_taken_for_native_code() {
    for image in [SAMPLE, HELLO, WINDOWS_PDB] {
        // (Whether its runtime is found is this machine's to say: `deps`
        // answers all the same.)
        let (_, deps, err) = run(&["deps", "--json", "--dynamic", image]);
        assert!(deps.starts_with('{'), "{err}");
        assert!(deps.contains("what its IL loads by name"), "{deps}");
    }
    // An assembly's method whose IL has a number that would be an address in
    // a native image differs, if that alone does.
    let data = std::fs::read(SAMPLE).unwrap();
    let dir = std::env::temp_dir().join(format!("hexcavator-il-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // `Exceptions`' first `ldstr`'s operand (its bytes in the file: `.text`
    // is at 0x2000 in memory and 0x200 in the file).
    let at = 0x21f0 + 12 + 5 - 0x2000 + 0x200;
    assert_eq!(data[at - 1], 0x72, "an ldstr");
    let mut other = data.clone();
    other[at] ^= 0x10;
    let changed = dir.join("Sample.dll");
    std::fs::write(&changed, &other).unwrap();
    std::fs::copy(SAMPLE.replace(".dll", ".pdb"), dir.join("Sample.pdb")).unwrap();
    let changed = changed.to_str().unwrap().to_string();
    let (_, out, err) = run(&["diff", SAMPLE, &changed]);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(out.contains("Sample.Code::Exceptions(int32)"), "{out}{err}");
    assert!(out.contains("1 differ;"), "{out}");
}

#[test]
fn its_sources_in_its_terms() {
    let listed = json("size", &["--list-sources", SAMPLE]);
    let sources = listed["sources"].as_array().unwrap();
    let of = |name: &str| sources.iter().find(|s| s["name"] == name).unwrap();
    assert_eq!(
        of("libraries")["description"],
        "its types' namespaces, from its metadata"
    );
    assert_eq!(of("groups")["available"], false);
    let (_, out, _) = run(&["size", "-d", "inlines", "-n", "0", SAMPLE]);
    assert!(out.contains("Sample.cs:141"), "{out}");
}

/// A method compiled ahead of time: its IL, then its native code, each piece
/// with the IL it is of.
#[test]
fn native_code_is_listed_beside_its_il() {
    let l = json("disasm", &[COMPILED, "Compiled.Program::Guarded(int32)"]);
    assert_eq!(l["isa"], "msil");
    let native = l["native"].as_array().unwrap();
    let names: Vec<&str> = native.iter().map(|n| n["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "[native] Compiled.Program::Guarded(int32)",
            "[native] Compiled.Program::Guarded(int32) [funclet 1]"
        ]
    );
    assert_eq!(
        (&native[0]["isa"], &native[0]["size"]),
        (&"x86-64".into(), &29.into())
    );
    let heading = native[0]["heading"].to_string();
    assert!(
        heading.contains("before it first runs: string"),
        "{heading}"
    );
    let lines = native[0]["lines"].as_array().unwrap();
    let call = lines.iter().find(|x| x["flow"] == "call").unwrap();
    assert!(
        call["text"]
            .as_str()
            .unwrap()
            .contains("[import] call Compiled.Program::Twice(int32)"),
        "{call}"
    );
    assert_eq!(call["il"][0], "IL_0000: ldarg.0");

    let (_, text, _) = run(&["disasm", COMPILED, "Compiled.Program::Twice"]);
    assert!(text.contains("  IL_0000: ldarg.0\n"), "{text}");
    assert!(
        text.contains("\n[native] Compiled.Program::Twice(int32):\n"),
        "{text}"
    );
    assert!(
        text.contains("[import] call Compiled.Program::Add(int32, int32)"),
        "{text}"
    );
    // By its own name, or its address: the native code alone.
    let named = json(
        "disasm",
        &[COMPILED, "[native] Compiled.Program::Twice(int32)"],
    );
    assert_eq!(named["isa"], "x86-64");
    assert_eq!(json("disasm", &[COMPILED, "0x140006016"]), named);
}

/// Native code's exception handlers are said as its IL's are, by address; and
/// their list's bytes are the method's.
#[test]
fn native_code_says_its_exception_handlers() {
    let name = "[native] Handlers.Program::Caught(string)";
    let l = json("disasm", &[HANDLERS, name]);
    let heading = l["heading"].as_array().unwrap().iter();
    let clauses: Vec<&str> = heading
        .filter_map(|l| l.as_str()?.strip_prefix(".try "))
        .collect();
    assert_eq!(
        clauses,
        [
            "0x18000180a to 0x180001813, handler 0x18000181c to 0x180001833: \
             catch [System.Runtime]System.FormatException",
            "0x18000180a to 0x180001813, handler 0x180001833 to 0x18000184a: \
             catch Handlers.Refused",
        ]
    );
    let (ok, out, err) = run(&["size", "-d", "symbols", "-n", "0", "--csv", HANDLERS]);
    assert!(ok, "{err}");
    // (Two, of 24 bytes each.)
    let row = format!("{name} [exception clauses],48,48");
    assert!(out.lines().any(|l| l == row), "{out}");
    let (ok, out, err) = run(&["dump", "dotnet", "--native", HANDLERS]);
    let filter = "  try +0xd..+0x16 filter +0x1f handler +0x4d..+0x64\n";
    assert!(ok && out.contains(filter), "{err}{out}");
}

/// A generic method's IL is one; its native code is of its instantiations.
#[test]
fn instantiations_are_found() {
    let l = json("disasm", &[COMPILED, "Compiled.Program::Same"]);
    assert!(l["native"].is_null(), "{l}");
    let instances = l["instances"].as_array().unwrap();
    let names: Vec<&str> = instances
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "[native] Compiled.Program::Same<int32>(!!0)",
            "[native] Compiled.Program::Same<class System.__Canon>(!!0)"
        ]
    );
    let (ok, text, _) = run(&["disasm", COMPILED, names[0]]);
    assert!(ok && text.contains("eax,ecx"), "{text}");
    let found = json("findings", &[COMPILED]);
    let families = &found["templateFamilies"];
    assert!(
        families
            .to_string()
            .contains("Compiled.Program::Same<>(!!0)"),
        "{found}"
    );
    assert!(notes(&found).contains("compiled ahead of time"), "{found}");
}

/// What a method takes is told apart: its IL, its native code, and the
/// tables'.
#[test]
fn native_code_has_its_own_size() {
    let of = |name: &str| {
        let v = json(
            "symbols",
            &["--limit", "0", COMPILED, &format!("name=\"{name}\"")],
        );
        v["rows"].as_array().unwrap().len()
    };
    assert_eq!(of("Compiled.Program::Twice(int32)"), 1);
    assert_eq!(of("[native] Compiled.Program::Twice(int32)"), 1);
    assert_eq!(of("[pdata] [native] Compiled.Program::Twice(int32)"), 1);
    let (_, text, _) = run(&["size", "-d", "groups", "-n", "0", COMPILED]);
    for group in [
        "[ReadyToRun code]",
        "[ReadyToRun tables]",
        "[CLR IL and data]",
    ] {
        assert!(text.contains(group), "{group}: {text}");
    }
    // The IL's method, and the native code, each know the other.
    let il = json("refs", &[COMPILED, "Compiled.Program::Guarded(int32)"]).to_string();
    assert!(
        il.contains("[native] Compiled.Program::Guarded(int32)"),
        "{il}"
    );
    let native = json(
        "refs",
        &[COMPILED, "[native] Compiled.Program::Guarded(int32)"],
    );
    let to = native["references"].as_array().unwrap();
    let calls = |name: &str| {
        to.iter()
            .any(|r| r["name"].as_str().unwrap().contains(name))
    };
    assert!(calls("Compiled.Program::Twice(int32)"), "{native}");
    let at = json("at", &[COMPILED, "0x140006016"]).to_string();
    assert!(
        at.contains("[native] Compiled.Program::Twice(int32)"),
        "{at}"
    );
    let (_, info, _) = run(&["info", COMPILED]);
    assert!(
        info.contains("native code of 3 methods and 2 instances of generic ones (84 bytes)"),
        "{info}"
    );
}

#[test]
fn metadata_is_dumped() {
    let (ok, text, _) = run(&["dump", "dotnet", SAMPLE]);
    assert!(ok && text.starts_with("cor20 runtime=2.5 "), "{text}");
    let (ok, text, _) = run(&["dump", "dotnet", "--table", "assembly", "--strings", SAMPLE]);
    assert!(ok, "{text}");
    assert!(
        text.contains("Assembly[1] hash=0x8004 version=1.2.3.4 "),
        "{text}"
    );
    assert!(text.contains("US 0x1 "), "{text}");
    // (Its portable PDB, whichever way it is asked for.)
    let pdb = SAMPLE.replace(".dll", ".pdb");
    for args in [&["dump", "dotnet", &pdb][..], &["dump", &pdb]] {
        let (ok, text, _) = run(args);
        assert!(ok && text.contains("table Document rows=1 "), "{text}");
    }
    for file in [&pdb, SAMPLE] {
        let (ok, _, error) = run(&["dump", "pdb", file]);
        assert!(
            !ok && error.contains("see hexcavator dump dotnet"),
            "{error}"
        );
    }
    let (ok, _, error) = run(&["dump", "dotnet", "--table", "Nonesuch", SAMPLE]);
    assert!(!ok && error.contains("no table"), "{error}");
}

#[test]
fn info_has_what_an_assembly_says_as_fields() {
    let pdb = SAMPLE.replace(".dll", ".pdb");
    let v = json("info", &[SAMPLE, COMPILED, &pdb]);
    let sample = &v["files"][0]["managed"];
    assert_eq!(sample["identity"]["name"], "Sample");
    assert_eq!(sample["identity"]["version"], "1.2.3.4");
    assert_eq!(sample["moduleReferences"][0], "kernel32.dll");
    assert_eq!(sample["manifestResources"][0]["size"], 818);
    assert_eq!(sample["readyToRun"], Value::Null);
    let native = &v["files"][1]["managed"]["readyToRun"];
    assert_eq!(native["formatVersion"], "9.1");
    assert_eq!(native["machine"], "x64");
    assert_eq!(native["methodCount"], 3);
    assert_eq!(native["instanceCount"], 2);
    let file = &v["files"][2];
    assert_eq!(file["description"], "portable PDB");
    assert_eq!(file["portablePdb"]["documentCount"], 1);
    assert_eq!(file["commands"], serde_json::json!(["info", "dump dotnet"]));
}

/// .NET tells them apart: each is a type, a namespace, or a method of its own.
#[test]
fn names_that_differ_only_in_case_are_several() {
    let (ok, out, err) = run(&["size", "-d", "compileunits", "-n", "0", "--csv", CASE]);
    assert!(ok, "{err}");
    let size = |name: &str| {
        let row = out
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(','));
        let size = row.and_then(|r| r.rsplit(',').next()?.parse::<u64>().ok());
        size.unwrap_or_else(|| panic!("{name}: {out}"))
    };
    // (The methods' bodies and rows, and the type's row and its fields'.)
    let sizes = ["Names.Shape", "Names.SHAPE", "NAMES.Shape"].map(size);
    assert_eq!(sizes, [71, 118, 47], "{out}");
    for name in ["Names.Shape", "Names.SHAPE", "NAMES.Shape"] {
        let (ok, out, err) = run(&["part", CASE, name]);
        assert!(ok && out.starts_with(&format!("{name}\n")), "{err}{out}");
        let area = format!("{name}::Area");
        let (ok, out, err) = run(&["disasm", CASE, &area]);
        assert!(
            ok && out.starts_with(&format!("{area}(int32):")),
            "{err}{out}"
        );
    }
}

#[test]
fn a_composite_image_s_methods_are_its_assemblies() {
    let (ok, text, _) = run(&["dump", "dotnet", "--native", COMPOSITE]);
    assert!(ok, "{text}");
    // (By the metadata of the assemblies beside it.)
    for name in [
        " Compiled.Program::Add(int32, int32)\n",
        " Compiled.Program::Same<int32>(!!0)\n",
        " Sample.Extra.FromModule/Inside::.ctor()\n",
        "ManifestAssemblyRef[2] version=0.0.0.0 key= name=Extra\n",
    ] {
        assert!(text.contains(name), "{name}: {text}");
    }
}

#[test]
fn another_systems_image_says_so() {
    let v = json("info", &[MACOS]);
    let file = &v["files"][0];
    assert_eq!(
        file["description"],
        "PE32+ image, ARM64, of a .NET for macOS"
    );
    assert_eq!(file["arch"], "arm64");
}

/// Source files' text, where the PDB has it; else, where it says they are.
#[test]
fn source_files_text() {
    let source = include_str!("../../../../tools/clr/Debugging.cs").replace('\r', "");
    let (ok, out, err) = run(&["sourcefiles", "--text", r"Debugging\.cs$", DEBUGGING]);
    assert!(ok, "{err}");
    assert_eq!(out, source);
    let of = json("sourcefiles", &["--text", r"Debugging\.cs$", DEBUGGING]);
    assert_eq!(of["text"], source);
    let url = "https://example.com/turbonop/raw/0123abcd/tools/clr/Debugging.Linked.cs";
    let of = json("sourcefiles", &["--text", "Linked", DEBUGGING]);
    assert_eq!((&of["text"], &of["url"]), (&Value::Null, &url.into()));
    let (ok, _, err) = run(&["sourcefiles", "--text", "Linked", DEBUGGING]);
    assert!(
        !ok && err.contains("doesn't have the text") && err.contains(url),
        "{err}"
    );
    // (Neither, of another PDB.)
    let (ok, _, err) = run(&["sourcefiles", "--text", "Sample", SAMPLE]);
    assert!(!ok && err.trim_end().ends_with("Sample.cs"), "{err}");

    let all = json("sourcefiles", &[DEBUGGING]);
    let files = all["files"].as_array().unwrap();
    let embedded: Vec<bool> = files.iter().map(|f| f["isEmbedded"] == true).collect();
    assert_eq!(embedded, [true, false], "{all}");
    assert_eq!(files[1]["url"], url);
    let listing = json("disasm", &[DEBUGGING, "Debugging.Program::Constants"]);
    assert_eq!(listing["embeddedSources"], listing["sources"]);
    let listing = json("disasm", &[DEBUGGING, "Debugging.Program::Triple"]);
    assert!(listing["embeddedSources"].is_null(), "{listing}");
}

/// What a listing says of a method that the source has otherwise: an async
/// method or an iterator, whose code is another's; and constants.
#[test]
fn a_listing_says_what_the_source_had() {
    let heading = |method| {
        let listing = json("disasm", &[DEBUGGING, method]);
        let lines = listing["heading"].as_array().unwrap().clone();
        let lines: Vec<String> = lines.iter().map(|l| l.as_str().unwrap().into()).collect();
        lines.join("\n")
    };
    let of = heading("Debugging.Program::SumAsync");
    let code =
        "async method: this starts it; its code is in Debugging.Program/<SumAsync>d__2::MoveNext()";
    assert!(of.contains(code), "{of}");
    let of = heading("<SumAsync>d__2::MoveNext");
    assert!(
        of.contains("the code of the async method Debugging.Program::SumAsync("),
        "{of}"
    );
    let fields = "locals in fields (total IL_0000-IL_01b0, task IL_0041-IL_0145, each IL_0052-IL_013e)\n.try ";
    assert!(of.contains(fields), "{of}");
    let of = heading("<Words>d__3::MoveNext");
    assert!(
        of.contains("the code of the iterator Debugging.Program::Words(string)"),
        "{of}"
    );
    let of = heading("Debugging.Program::Constants");
    assert!(of.contains("constants (bool yes = true, "), "{of}");
    // (As text, too: what the metadata says.)
    let (ok, out, err) = run(&["disasm", DEBUGGING, "Debugging.Program::SumAsync"]);
    assert!(ok, "{err}");
    assert!(out.contains(&format!("  // {code}\n")), "{out}");
}

/// A Windows PDB of .NET code has its lines and locals, as a portable one.
#[test]
fn a_windows_pdb_has_lines_and_locals() {
    const WINDOWS: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/clr/Windows/Debugging.dll"
    );
    let (ok, out, err) = run(&["sourcefiles", WINDOWS]);
    let (_, portable, _) = run(&["sourcefiles", DEBUGGING]);
    assert!(ok && err.is_empty(), "{err}");
    assert_eq!(out, portable.replace(" (embedded)", ""));
    let all = json("sourcefiles", &[WINDOWS]);
    let url = "https://example.com/turbonop/raw/0123abcd/tools/clr/Debugging.Linked.cs";
    assert_eq!(all["files"][1]["url"], url, "{all}");
    let method = "Debugging.Program::Constants";
    let of = |image| json("disasm", &[image, method]);
    let (windows, portable) = (of(WINDOWS), of(DEBUGGING));
    assert!(
        windows["lines"].is_array() || windows["sources"].is_array(),
        "{windows}"
    );
    assert_eq!(windows["sources"], portable["sources"]);
    assert_eq!(windows["variables"], portable["variables"]);
    assert!(windows["variables"].is_array(), "{windows}");
}

#[test]
fn recommend_says_what_nothing_uses() {
    let trim = |args: &[&str]| {
        let v = json("recommend", args);
        let all = v["recommendations"].as_array().unwrap().iter();
        let mut found = all.filter(|r| r["kind"] == "trimming");
        (found.next().cloned(), v["importerCount"].clone())
    };
    let (found, importers) = trim(&[UNUSED, "--limit", "0"]);
    let found = found.unwrap();
    assert_eq!(importers, Value::Null);
    let examples = found["examples"].as_array().unwrap();
    let has = |name: &str| examples.iter().any(|e| e["name"] == name);
    assert!(
        has("UnusedSquare") && has("Program::get_UnusedProperty()"),
        "{found}"
    );
    assert!(!has("Circle::Area()"));
    let sum: u64 = examples.iter().map(|e| e["size"].as_u64().unwrap()).sum();
    assert_eq!(found["saving"], sum);
    assert!(found["advice"].as_str().unwrap().contains("PublishTrimmed"));
    // A library, by what others can name, and by what one that uses it does.
    let (library, user) = (format!("{NET}/Lib-2.dll"), format!("{NET}/app.dll"));
    let (_, importers) = trim(&[&library]);
    assert_eq!(importers, Value::Null);
    let (found, importers) = trim(&[&library, "--importers", &user]);
    assert_eq!(importers, 1);
    assert!(
        found.unwrap()["advice"]
            .as_str()
            .unwrap()
            .contains("the assemblies given")
    );
}

#[test]
fn a_mixed_images_two_kinds_of_code() {
    // (Its addresses are dumpbin's.)
    let listing = |name: &str| {
        let v = json("disasm", &[MIXED, name]);
        (v["isa"].clone(), v["address"].clone(), v["name"].clone())
    };
    let (isa, at, name) = listing("CountLetters");
    assert_eq!((isa, at), ("x86-64".into(), "0x1400010c0".into()), "{name}");
    let (isa, at, name) = listing("Counter::get_Total");
    assert_eq!((isa, at), ("msil".into(), "0x14000119c".into()), "{name}");
    // (By address, its IL and the native code beside it.)
    assert_eq!(listing("0x140001134").2, "<Module>::Twice(int32)");
    assert_eq!(listing("0x140001145").2, "CallsBack(int)");
    let about = json("about", &[MIXED, "Counter::get_Total"]);
    assert_eq!(about["kind"], "il-code", "{about}");
    assert_eq!(about["line"], 55, "{about}");
    let object = about["placement"]["compiland"].as_str().unwrap();
    assert!(object.ends_with("Mixed.obj"), "{about}");
    // (The types are the PDB's.)
    let types = json("types", &[MIXED]);
    assert!(notes(&types).contains("aren't listed"), "{types}");
    let (ok, out, err) = run(&["disasm", "--definition", MIXED, "main"]);
    assert!(ok && out.trim_end().ends_with("Mixed.cpp:62"), "{out}{err}");
}

#[test]
fn a_mixed_images_references_go_both_ways() {
    // Managed code calls native code, which calls managed code through a
    // thunk and the word the loader fills in.
    let (ok, out, err) = run(&["why", MIXED, "<Module>::Twice(int32)"]);
    assert!(ok, "{err}");
    let steps: Vec<&str> = out.lines().map(str::trim).collect();
    let expected = [
        "<Module>::Twice(int32):",
        "<Module>::mainCRTStartupStrArray(string[])  (the entry point)",
        "calls <Module>::main(string[])",
        "calls Counter::Count(string)",
        "calls CallsBack(int)",
        "calls Twice(int)",
        "refers to __m2mep@?Twice@@$$FYAHH@Z",
        "points to <Module>::Twice(int32)",
    ];
    assert_eq!(steps, expected);
    // (And what is unreachable isn't known, as of any assembly.)
    let refs = json("refs", &[MIXED]);
    assert!(refs["unreachableUnknown"].is_string(), "{refs}");
}

#[test]
fn a_mixed_image_without_its_pdb_says_so() {
    let dir = std::env::temp_dir().join(format!("hexc-mixed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let alone = dir.join("Alone.exe");
    std::fs::copy(MIXED, &alone).unwrap();
    let alone = alone.to_str().unwrap();
    for command in ["symbols", "sourcefiles", "vtables", "findings"] {
        let all = notes(&json(command, &[alone]));
        assert!(all.contains("without its PDB"), "{command}: {all}");
        // (What an assembly of IL alone can't have, it can.)
        assert!(!all.contains("a .NET assembly"), "{command}: {all}");
    }
    let il = json("disasm", &[alone, "Counter::get_Total"]);
    assert_eq!(il["isa"], "msil");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What was inlined, of a list that says which methods into which alone.
#[test]
fn inlined_without_places() {
    let v = json("inlines", &["-n", "0", INLINING]);
    assert_eq!((&v["unplaced"], &v["size"]), (&true.into(), &0.into()));
    assert_eq!(v["inlineeCount"], 24);
    let made = "Program/<Count>d__6::.ctor(int32)";
    let first = &v["inlinees"][0];
    assert_eq!(
        (&first["name"], &first["functionCount"]),
        (&made.into(), &3.into())
    );
    // (By the C# that Count(int) is: it makes one.)
    let v = json("inlines", &["--of", made, INLINING]);
    let functions = v["functions"].as_array().unwrap();
    let count = "[native] Program::Count(int32)";
    assert!(functions.iter().any(|f| f["function"] == count), "{v}");
    assert_eq!(v["sites"], serde_json::json!([]));
    let v = json("about", &[INLINING, count]);
    assert_eq!(v["inlinedUnplaced"], true);
    assert_eq!(v["inlinedFunctions"][0]["name"], made);
    // Nothing claims bytes that aren't known.
    for arguments in [&["inlines", INLINING][..], &["about", INLINING, count]] {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(arguments)
            .output();
        let text = String::from_utf8(out.unwrap().stdout).unwrap();
        assert!(text.contains(made) && !text.contains(" 0 bytes"), "{text}");
    }
}

/// Native code's listing says where its variables are, by their names in the
/// IL; and its debug information is its method's.
#[test]
fn native_variables_and_debug_information() {
    let find = "[native] Program::Count(int32)";
    let v = json("disasm", &[INLINING, find]);
    let variables = v["variables"].as_array().unwrap_or_else(|| panic!("{v}"));
    let count = variables.iter().find(|v| v["param"] == true).unwrap();
    assert_eq!(count["type"], "int32");
    assert_eq!(count["ranges"][0]["register"], "rcx");
    let named = format!("[debug information] {find}");
    let v = json("about", &[INLINING, &named]);
    assert_eq!((&v["name"], &v["found"]), (&named.into(), &true.into()));
}
