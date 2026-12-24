//! `hexcavator mcp` end to end: a client's session over stdio.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

/// An object from members, in order.
fn object<K: Into<String>>(members: impl IntoIterator<Item = (K, Value)>) -> Value {
    Value::Object(members.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

fn testdata(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(rel)
}

/// Sends `requests` (with ids 1, 2, ..., for JSON unless they say)
/// after initializing; returns the
/// responses by id.
fn session(requests: &[(&str, Value)]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = String::new();
    input.push_str(r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}"#);
    input.push('\n');
    input.push_str(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    input.push('\n');
    for (i, (tool, args)) in requests.iter().enumerate() {
        let mut args = args.clone();
        if args.get("json").is_none() {
            args["json"] = Value::from(true);
        }
        let call = object([
            ("jsonrpc", Value::from("2.0")),
            ("id", Value::from(i as u64 + 1)),
            ("method", Value::from("tools/call")),
            (
                "params",
                object([("name", Value::from(*tool)), ("arguments", args)]),
            ),
        ]);
        input.push_str(&call.to_string());
        input.push('\n');
    }
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let mut responses: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .collect();
    assert_eq!(responses.len(), requests.len() + 1);
    // (Answered as they finish.)
    responses.sort_by_key(|r| r["id"].as_u64());
    responses.remove(0);
    responses
}

fn result(r: &Value) -> &Value {
    let result = r.get("result").unwrap_or_else(|| panic!("{r}"));
    assert_eq!(
        result.get("isError").and_then(Value::as_bool),
        Some(false),
        "{r}"
    );
    result.get("structuredContent").unwrap()
}

#[test]
fn image_session() {
    let dll = testdata("sizebench/bin/PEParser.Tests.Dllx64.dll");
    let path = || Value::from(dll.to_string_lossy().into_owned());
    let len = std::fs::metadata(&dll).unwrap().len() as i64;
    let r = session(&[
        ("size", object([("file", path())])),
        (
            "size",
            object([
                ("file", path()),
                ("by", Value::from(vec!["sections", "compileunits"])),
                ("limit", Value::from(3u32)),
            ]),
        ),
        (
            "symbols",
            object([
                ("image", path()),
                ("query", Value::from("sort by file desc limit 5")),
            ]),
        ),
        (
            "symbols",
            object([
                ("image", path()),
                ("query", Value::from("name~'(?i)dllmain' kind=function")),
            ]),
        ),
        (
            "at",
            object([("image", path()), ("address", Value::from("0x1000"))]),
        ),
        (
            "at",
            object([("image", path()), ("address", Value::from("0xFFFFFFF"))]),
        ),
        (
            "size",
            object([
                ("file", path()),
                (
                    "base",
                    Value::from(
                        testdata("sizebench/bin/PEParser.Tests.Dllx86.dll")
                            .to_string_lossy()
                            .into_owned(),
                    ),
                ),
            ]),
        ),
    ]);
    // Sections: every file byte.
    let report = result(&r[0]);
    assert_eq!(
        report.get("total").unwrap().get("file").unwrap().as_i64(),
        Some(len)
    );
    // By section then compiland, three rows a level.
    let report = result(&r[1]);
    let sections = report
        .get("total")
        .unwrap()
        .get("children")
        .unwrap()
        .as_array()
        .unwrap();
    assert!(sections.len() <= 4);
    assert!(sections.iter().any(|s| s.get("children").is_some()));
    // The largest symbols, largest first.
    let symbols = result(&r[2]).get("rows").unwrap().as_array().unwrap();
    assert_eq!(symbols.len(), 5);
    let sizes: Vec<u64> = symbols
        .iter()
        .map(|s| s.get("file").unwrap().as_u64().unwrap())
        .collect();
    assert!(sizes.windows(2).all(|w| w[0] >= w[1]), "{sizes:?}");
    // A name search.
    let found = result(&r[3]);
    assert!(found.get("matched").unwrap().as_u64().unwrap() >= 1);
    let first = &found.get("rows").unwrap().as_array().unwrap()[0];
    assert!(
        first
            .get("name")
            .unwrap()
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("dllmain")
    );
    // What's at the start of .text.
    let at = result(&r[4]);
    assert_eq!(
        at.get("sources")
            .unwrap()
            .get("sections")
            .unwrap()
            .get("label")
            .unwrap()
            .as_str(),
        Some(".text")
    );
    assert!(!at.get("symbols").unwrap().as_array().unwrap().is_empty());
    // Nothing is mapped far away: a tool error, not a protocol error.
    let nothing = r[5].get("result").unwrap();
    assert_eq!(nothing.get("isError").unwrap().as_bool(), Some(true));
    // A diff.
    let diff = result(&r[6]);
    assert_eq!(diff.get("diff").unwrap().as_bool(), Some(true));
}

#[test]
fn library_session() {
    let lib = testdata("coff/objects.lib");
    let path = || Value::from(lib.to_string_lossy().into_owned());
    let r = session(&[
        (
            "size",
            object([("file", path()), ("by", Value::from("armembers,symbols"))]),
        ),
        (
            "size",
            object([
                ("file", path()),
                ("by", Value::from("symbols")),
                ("source-filter", Value::from("use_statics")),
            ]),
        ),
        (
            "at",
            object([
                ("image", path()),
                ("address", Value::from(8u32)),
                ("file", Value::from(true)),
            ]),
        ),
    ]);
    let report = result(&r[0]);
    let members: Vec<&str> = report
        .get("total")
        .unwrap()
        .get("children")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.get("name").unwrap().as_str().unwrap())
        .collect();
    assert!(
        members.contains(&"objects.obj") && members.contains(&"objects-big.obj"),
        "{members:?}"
    );
    let named = &result(&r[1])["total"]["children"];
    assert!(!named.as_array().unwrap().is_empty(), "{named}");
    let at = result(&r[2]);
    assert_eq!(
        at.get("sources")
            .unwrap()
            .get("sections")
            .unwrap()
            .get("label")
            .unwrap()
            .as_str(),
        Some("[AR Headers]")
    );
}

#[test]
fn elf_session() {
    let exe = testdata("elf/unwind-x86_64-linux-gnu");
    let path = || Value::from(exe.to_string_lossy().into_owned());
    let r = session(&[
        (
            "size",
            object([("file", path()), ("by", Value::from("segments"))]),
        ),
        (
            "symbols",
            object([("image", path()), ("query", Value::from("name~'comp'"))]),
        ),
        // `_start`'s address, from the fixture's symbol table.
        (
            "at",
            object([("image", path()), ("address", Value::from("0x201350"))]),
        ),
    ]);
    let report = result(&r[0]);
    let names: Vec<&str> = report
        .get("total")
        .unwrap()
        .get("children")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.get("name").unwrap().as_str().unwrap())
        .collect();
    assert!(names.contains(&"LOAD #2 [RX]"), "{names:?}");
    let symbols = result(&r[1]);
    assert_eq!(symbols.get("matched").unwrap().as_u64(), Some(1));
    let at = result(&r[2]);
    let sources = at.get("sources").unwrap();
    let label = |s: &str| {
        sources
            .get(s)
            .unwrap()
            .get("label")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(label("sections"), ".text");
    assert_eq!(label("segments"), "LOAD #2 [RX]");
    assert_eq!(label("symbols"), "_start");
}

#[test]
fn findings_session() {
    let dll = testdata("sizebench/bin/CppTestCases_BasicDiffObjectsAfter.dll");
    let path = || Value::from(dll.to_string_lossy().into_owned());
    let r = session(&[
        ("findings", object([("image", path())])),
        (
            "findings",
            object([("image", path()), ("json", Value::from(false))]),
        ),
    ]);
    let f = result(&r[0]);
    let dups = f.get("duplicate_data").unwrap();
    assert_eq!(dups.get("count").unwrap().as_i64(), Some(2));
    assert!(f.get("template_families").is_some());
    let virtuals = f.get("wasteful_virtuals").unwrap();
    assert_eq!(virtuals.get("count").unwrap().as_i64(), Some(6));
    let text = r[1]
        .get("result")
        .unwrap()
        .get("content")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .get("text")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(text.contains("inline constexpr"), "{text}");
}

/// The symbols tool's query language; a bad query
/// is an error result, not a failed session.
#[test]
fn symbols_queries() {
    let exe = testdata("xref/xref-x64.exe");
    let path = || Value::from(exe.to_string_lossy().into_owned());
    let r = session(&[
        (
            "symbols",
            object([
                ("image", path()),
                (
                    "query",
                    Value::from(r"name~'^(inner|outer)\(' select name sort by name"),
                ),
            ]),
        ),
        (
            "symbols",
            object([
                ("image", path()),
                ("query", Value::from("kind=function group by kind")),
            ]),
        ),
        (
            "symbols",
            object([("image", path()), ("query", Value::from("size>1"))]),
        ),
    ]);
    let v = result(&r[0]);
    assert_eq!(v["matched"], 2);
    assert_eq!(v["rows"][0]["name"], "inner(int)");
    assert_eq!(v["rows"][1]["name"], "outer(int)");
    let v = result(&r[1]);
    assert_eq!(v["rows"].as_array().unwrap().len(), 1);
    assert_eq!(v["rows"][0]["kind"], "function");
    assert!(v["rows"][0]["count"].as_u64().unwrap() > 10);
    let e = r[2].get("result").unwrap();
    assert_eq!(e["isError"], true, "{e}");
    assert!(e.to_string().contains("no column 'size'"), "{e}");
}

/// The resources tool: the list, and one decoded.
#[test]
fn resources_tool() {
    let exe = testdata("resources/resources.exe");
    let path = || Value::from(exe.to_string_lossy().into_owned());
    let r = session(&[
        ("resources", object([("image", path())])),
        (
            "resources",
            object([
                ("image", path()),
                ("show", Value::from("GROUP_ICON/#1/1033")),
            ]),
        ),
        (
            "resources",
            object([("image", path()), ("show", Value::from("NOPE"))]),
        ),
    ]);
    let v = result(&r[0]);
    assert!(
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == "VERSION/#1/1033")
    );
    let v = result(&r[1]);
    assert_eq!(v["images"].as_array().unwrap().len(), 2);
    let e = r[2].get("result").unwrap();
    assert_eq!(e["isError"], true, "{e}");
    assert!(e.to_string().contains("has no resource 'NOPE'"), "{e}");
}

/// The why and recommend tools, over one cached graph.
#[test]
fn why_and_recommend_tools() {
    let exe = testdata("xref/xref-x64.exe");
    let path = || Value::from(exe.to_string_lossy().into_owned());
    let r = session(&[
        (
            "why",
            object([("image", path()), ("name", Value::from("Square::area"))]),
        ),
        (
            "why",
            object([("image", path()), ("name", Value::from("dead_helper"))]),
        ),
        ("recommend", object([("image", path())])),
        (
            "why",
            object([("image", path()), ("name", Value::from("nope"))]),
        ),
    ]);
    let v = result(&r[0]);
    assert_eq!(v["reached"], true);
    assert_eq!(v["root"]["reason"], "the entry point");
    assert_eq!(
        v["chain"].as_array().unwrap().last().unwrap()["name"],
        "Square::area() const"
    );
    let v = result(&r[1]);
    assert_eq!(v["reached"], false);
    assert_eq!(v["comdat"], false);
    let v = result(&r[2]);
    assert_eq!(v["saving"], 308);
    assert_eq!(v["link"]["optIcf"], true);
    let e = r[3].get("result").unwrap();
    assert_eq!(e["isError"], true, "{e}");
    assert!(
        e.to_string().contains("no function or data named 'nope'"),
        "{e}"
    );
}

/// The why and recommend tools beyond PE: ELF and Mach-O images with
/// their DWARF (as `hexcavator refs` and `hexcavator recommend` read them), and one
/// without debug information (what its structure shows).
#[test]
fn why_and_recommend_tools_beyond_pe() {
    let p = |rel: &str| Value::from(testdata(rel).to_string_lossy().into_owned());
    let r = session(&[
        (
            "why",
            object([
                ("image", p("linkopts/funcs-plain")),
                ("name", Value::from("unused1")),
            ]),
        ),
        ("recommend", object([("image", p("linkopts/funcs-plain"))])),
        (
            "why",
            object([
                ("image", p("linkopts/macho-plain")),
                ("name", Value::from("add_a")),
            ]),
        ),
        ("recommend", object([("image", p("linkopts/macho-ld-O1"))])),
        ("recommend", object([("image", p("elf/relr-rela.so"))])),
        (
            "why",
            object([("image", p("elf/relr-rela.so")), ("name", Value::from("x"))]),
        ),
    ]);
    let v = result(&r[0]);
    assert_eq!(v["reached"], false, "{v}");
    let v = result(&r[1]);
    assert_eq!(v["toolchain"], "gnu");
    let kinds: Vec<&str> = v["recommendations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"gc") && kinds.contains(&"icf"), "{v}");
    let v = result(&r[2]);
    assert_eq!(v["reached"], true, "{v}");
    assert_eq!(v["root"]["reason"], "the entry point", "{v}");
    let v = result(&r[3]);
    assert_eq!(v["toolchain"], "apple");
    assert!(
        v.to_string().contains("link without -no_deduplicate"),
        "{v}"
    );
    // No debug information: the image's structure only (RELR); and `why` of
    // what the image doesn't name.
    let v = result(&r[4]);
    assert_eq!(v["debug"], false);
    assert_eq!(v["recommendations"][0]["kind"], "relr", "{v}");
    let e = r[5].get("result").unwrap();
    assert_eq!(e["isError"], true, "{e}");
    assert!(
        e.to_string().contains("no function or data named 'x'"),
        "{e}"
    );
}

/// symbols, findings, and at beyond PE: an ELF and a Mach-O
/// image with their DWARF, read as a PE image with its PDB is.
#[test]
fn every_tool_beyond_pe() {
    let p = |rel: &str| Value::from(testdata(rel).to_string_lossy().into_owned());
    for image in ["linkopts/funcs-plain", "linkopts/macho-plain"] {
        let r = session(&[
            (
                "symbols",
                object([
                    ("image", p(image)),
                    ("query", Value::from("name~'unused1' select name, kind")),
                ]),
            ),
            ("findings", object([("image", p(image))])),
            (
                "symbols",
                object([
                    ("image", p(image)),
                    ("query", Value::from("name~'unused1'")),
                ]),
            ),
        ]);
        let v = result(&r[0]);
        assert_eq!(v["matched"], 1, "{image}: {v}");
        assert_eq!(v["rows"][0]["kind"], "function", "{image}: {v}");
        let v = result(&r[1]);
        assert!(v.get("duplicate_data").is_some(), "{image}: {v}");
        let v = result(&r[2]);
        assert_eq!(v["matched"], 1, "{image}: {v}");
        // (A number, which `at` takes as one.)
        let address = v["rows"][0]["rva"].as_u64().unwrap();
        // What's at the function: its section, symbol, and compile unit.
        let r = session(&[(
            "at",
            object([("image", p(image)), ("address", Value::from(address))]),
        )]);
        let v = result(&r[0]);
        let sources = &v["sources"];
        assert!(
            sources["symbols"]["label"]
                .as_str()
                .unwrap()
                .contains("unused1"),
            "{image}: {v}"
        );
        assert!(
            sources["compileunits"]["label"]
                .as_str()
                .is_some_and(|l| !l.is_empty()),
            "{image}: {v}"
        );
    }
}

/// symbolize: frames at addresses (structured as `hexcavator symbolize -json`
/// gives them), and a log's text annotated; an image missing is an error.
#[test]
fn symbolize_session() {
    let exe = testdata("lines/lines.exe").to_string_lossy().into_owned();
    let r = session(&[
        (
            "symbolize",
            object([
                ("image", Value::from(exe.clone())),
                ("address", Value::from(vec!["0x140001043", "lines+0x1062"])),
            ]),
        ),
        (
            "symbolize",
            object([
                ("image", Value::from(exe.clone())),
                ("text", Value::from("crashed at 0x140001062\n")),
                ("json", Value::from(false)),
            ]),
        ),
        ("symbolize", object([("address", Value::from(vec!["0x1"]))])),
    ]);
    let a = result(&r[0])["result"].as_array().unwrap();
    assert_eq!(a.len(), 2);
    assert_eq!(a[0]["frames"][0]["function"], "square");
    assert_eq!(a[0]["frames"][2]["function"], "third");
    assert_eq!(a[1]["frames"][0]["function"], "main");
    assert_eq!(
        r[1]["result"]["content"][0]["text"],
        "crashed at 0x140001062 [main+0x2 (R:\\tools\\lines\\lines.cpp:13)]\n"
    );
    let failed = r[2].get("result").unwrap();
    assert_eq!(
        failed.get("isError").and_then(Value::as_bool),
        Some(true),
        "{failed}"
    );
}

/// recommend's `importers`: what they import of a library's exports is
/// kept, the rest recommended hidden.
#[test]
fn recommend_with_importers() {
    let p = |rel: &str| Value::from(testdata(rel).to_string_lossy().into_owned());
    let r = session(&[
        (
            "recommend",
            object([
                ("image", p("linkopts/libexp.so")),
                ("importers", Value::from(vec![p("linkopts/exp-main")])),
            ]),
        ),
        ("recommend", object([("image", p("linkopts/libexp.so"))])),
    ]);
    let v = result(&r[0]);
    assert_eq!(v["importers"], 1, "{v}");
    assert!(
        v["recommendations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "visibility"),
        "{v}"
    );
    let v = result(&r[1]);
    assert!(v["importers"].is_null(), "{v}");
    assert!(
        !v["recommendations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "visibility"),
        "{v}"
    );
}

/// A binary rebuilt between two questions: its files can be written (none
/// is held open), and the second answer is about the new ones.
#[test]
fn a_rebuilt_binary_is_read_again() {
    let dir = std::env::temp_dir().join(format!("hexcavator-mcp-rebuilt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let put = |which: &str| {
        for extension in ["dll", "pdb"] {
            let from = format!("sizebench/bin/CppTestCases_BasicDiffObjects{which}.{extension}");
            std::fs::copy(testdata(&from), dir.join(format!("app.{extension}"))).unwrap();
        }
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut ask = |tool: &str| {
        let image = dir.join("app.dll").to_string_lossy().into_owned();
        let pdb = dir.join("app.pdb").to_string_lossy().into_owned();
        let mut arguments = match tool {
            "symbols" => serde_json::json!({"image": image}),
            "size" => serde_json::json!({"file": image, "by": "symbols", "limit": 0}),
            _ => serde_json::json!({"image": image, "name": "DllMain"}),
        };
        arguments["debug"] = pdb.into();
        arguments["json"] = true.into();
        let call = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        });
        writeln!(input, "{call}").unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let r: Value = serde_json::from_str(&line).unwrap();
        result(&r).clone()
    };
    let tools = ["symbols", "size", "why"];
    put("Before");
    let before = tools.map(&mut ask);
    assert_eq!(tools.map(&mut ask), before);
    put("After");
    let after = tools.map(&mut ask);
    assert_ne!(after[0], before[0]);
    assert_ne!(after[1], before[1]);
    drop(input);
    assert!(child.wait().unwrap().success());
    std::fs::remove_dir_all(&dir).unwrap();
}
