//! Every command's JSON keeps the one convention docs/hexcavator-json.md
//! says it has: each command that answers in JSON is asked of the fixtures,
//! and every member of every answer checked. A command added to the table
//! fails here until it is asked too.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

use crate::stripped::Stripped;

/// What is asked: each a command's name, and the rest of its arguments.
/// (`{x}`: asked of every format's `shop`; `{stripped}`, of it stripped.)
const ASKED: &[(&str, &[&str])] = &[
    ("info", &["{x}"]),
    ("info", &["four-formats/shop.exe", "nonesuch.exe"]),
    ("dump", &["{x}"]),
    (
        "dump",
        &["coff/objects.lib", "coff/imports.lib", "coff/ltcg.lib"],
    ),
    ("dump", &["elf/program.a", "macho/libprogram-universal.a"]),
    (
        "dump",
        &["llvm-bitcode/libbitcode.a", "llvm-bitcode/kinds.bc"],
    ),
    (
        "dump",
        &["wasm/library.a", "alike/objects/x64.o", "nonesuch.o"],
    ),
    ("resources", &["--all", "{x}"]),
    ("resources", &["--all", SIZEBENCH_NEW]),
    ("signature", &["signature/signed.exe", "nonesuch.exe"]),
    ("signature", &["signature/signed-ecdsa.exe"]),
    ("signature", &["signature/two-signers.jar"]),
    ("signature", &["signature/rotated.apk"]),
    ("size", &["-d", "sections,symbols", "{x}"]),
    ("size", &["-d", "sections,symbols", "{x}", "--", "{v2}"]),
    ("size", &["--table", "-d", "sections,symbols", "{x}"]),
    ("size", &["--addresses", "{x}"]),
    ("size", &["--list-sources"]),
    ("generics", &["rust/shop-x86_64-windows.exe"]),
    ("generics", &["rust/shop-x86_64-linux"]),
    ("panics", &["rust/shop-x86_64-windows.exe"]),
    ("futures", &["rust/shop-x86_64-windows.exe"]),
    ("inlines", &["{x}"]),
    ("inlines", &["--of", "shop::clamp", "{x}"]),
    ("sourcefiles", &["{x}"]),
    ("sourcefiles", &["--of", "shop.h", "{x}"]),
    ("findings", &["{x}"]),
    ("findings", &[SIZEBENCH_NEW]),
    ("findings", &[SIZEBENCH_NEW, "--", SIZEBENCH_OLD]),
    ("recommend", &["--limit", "0", "{x}"]),
    ("budget", &["{budget}", "{x}"]),
    ("budget", &["{budget}", "{v2}", "--", "{x}"]),
    ("symbols", &["{x}"]),
    ("symbols", &["{x}", "group by section, kind"]),
    ("about", &["{x}", "run(int)"]),
    ("about", &["{x}", "nonesuch"]),
    ("about", &["{x}", "shop::Order"]),
    ("about", &["{x}", "run(int)", "--", "{v2}"]),
    ("part", &["{x}", "{text}"]),
    ("part", &["{x}", "{text}", "--", "{v2}"]),
    ("part", &["{x}", "{object}"]),
    ("at", &["{x}", "{address}"]),
    ("at", &["--file-offset", "{x}", "0x410"]),
    ("disasm", &["{x}", "run(int)"]),
    ("disasm", &["{x}", "{address}"]),
    ("disasm", &["{stripped}", "{address}"]),
    (
        "disasm",
        &[
            "--compare",
            "shop::add(int, int)",
            "{x}",
            "shop::subtract(int, int)",
        ],
    ),
    ("data", &["{x}", "shop::price_table"]),
    ("data", &["{x}", "{data}"]),
    ("data", &["{stripped}", "{data}"]),
    ("types", &["--code", "{x}"]),
    ("types", &["{x}", "--", "{v2}"]),
    ("types", &["--templates", "{x}"]),
    ("types", &["--layout", "shop::Circle", "{x}"]),
    ("types", &["--layout", "shop::Circle", "{x}", "--", "{v2}"]),
    ("types", &["--refs", "shop::Shape", "{x}"]),
    ("types", &["--definition", "shop::Shape", "{x}"]),
    (
        "types",
        &["--layout", "enums::Shape", "rust/enums-x86_64-linux"],
    ),
    ("vtables", &["{x}"]),
    ("why", &["{x}", "run(int)"]),
    ("refs", &["{x}"]),
    ("refs", &["{x}", "run(int)"]),
    ("refs", &["--unreachable", "{x}"]),
    ("refs", &["--vtables", "{x}"]),
    ("refs", &["--identical", "{x}"]),
    ("annotations", &["{x}"]),
    ("diff", &["{v2}", "{x}"]),
    ("diff", &["--functions", "{v2}", "{x}"]),
    ("deps", &["{x}"]),
    ("deps", &["--modules", "{x}"]),
    (
        "deps",
        &["--modules", "--follow-dynamic", "deps/dynamic/x64.exe"],
    ),
    ("deps", &["--dynamic", "deps/dynamic/arm64.macho"]),
    ("deps", &["deps/saved-graph.json"]),
    // (A graph of a program that was run: nothing is run here.)
    ("deps", &["deps/saved-run.json"]),
    (
        "deps",
        &["--exports", "deps/pe/app/helper.dll", "deps/pe/app/app.exe"],
    ),
    ("deps", &["{v2}", "--", "{x}"]),
    (
        "deps",
        &["deps/pe/app/app.exe", "--", "deps/saved-graph.json"],
    ),
    (
        "deps",
        &[
            "deps/process/pe/unmarked.exe",
            "--",
            "deps/process/pe/main.exe",
        ],
    ),
    ("init", &["--calls", "{x}"]),
    ("relocations", &["--list", "{x}"]),
    ("symbolize", &["{x}", "{address}", "0xffffffffff"]),
    ("security", &["--audit", "{x}"]),
    ("security", &["{x}", "nonesuch.exe"]),
    ("linkerlog", &["linkerlog/verbose.txt"]),
    ("linkerlog", &["linkmap/elf.log"]),
    (
        "linkerlog",
        &["linkerlog/verbose.txt", "--", "linkmap/elf.log"],
    ),
    ("batch", &["--findings", "{x}", "nonesuch.exe"]),
    // Bytecode.
    ("info", &["java/main/fixture/Color.class"]),
    ("info", &["java/mr.jar"]),
    ("info", &["dex/Handmade-container.dex"]),
    ("info", &["android/debug.apk"]),
    ("info", &["android/app.aab"]),
    ("resources", &["android/debug.apk"]),
    ("resources", &["android/app.aab", "--all"]),
    ("findings", &["android/debug.apk"]),
    (
        "findings",
        &["android/debug.apk", "--", "android/release.apk"],
    ),
    ("recommend", &["android/debug.apk"]),
    ("batch", &["--findings", "android/debug.apk"]),
    // A .NET assembly.
    ("info", &[MANAGED]),
    ("generics", &[MANAGED]),
    ("panics", &[MANAGED]),
    ("futures", &[MANAGED]),
    ("inlines", &[MANAGED]),
    ("sourcefiles", &[MANAGED]),
    ("sourcefiles", &["clr/Debugging.dll"]),
    ("sourcefiles", &["--text", "Linked", "clr/Debugging.dll"]),
    ("disasm", &["clr/Debugging.dll", "Debugging.Program::Main"]),
    ("findings", &[MANAGED]),
    ("recommend", &[MANAGED]),
    ("symbols", &[MANAGED]),
    ("about", &[MANAGED, "Sample.Code::Exceptions"]),
    ("part", &[MANAGED, "Sample.Circle"]),
    ("at", &[MANAGED, "0x100021f8"]),
    ("disasm", &["--blocks", MANAGED, "Sample.Code::Exceptions"]),
    ("disasm", &[MANAGED, "Sample.IShape::get_Area"]),
    ("types", &["--sort", "name", MANAGED]),
    ("types", &["--layout", "Sample.Union", MANAGED]),
    ("types", &["--layout", "Sample.Circle", MANAGED]),
    (
        "types",
        &["--layout", "Sample.Circle", MANAGED, "--", MANAGED],
    ),
    ("types", &[MANAGED, "--", "clr/Hello.exe"]),
    ("types", &["--templates", MANAGED]),
    ("vtables", &[MANAGED]),
    ("why", &[MANAGED, "Sample.Code::Exceptions"]),
    ("refs", &[MANAGED]),
    ("refs", &["--identical", MANAGED]),
    ("annotations", &[MANAGED]),
    ("diff", &["clr/Hello.exe", MANAGED]),
    ("init", &[MANAGED]),
    ("relocations", &["--list", MANAGED]),
    ("symbolize", &[MANAGED, "0x100021f8"]),
    ("batch", &["--findings", MANAGED]),
];

const MANAGED: &str = "clr/Sample.dll";

const SIZEBENCH_NEW: &str = "sizebench/bin/SizeBenchV2.AnalysisEngine.Tests.CppTestCasesAfter.dll";
const SIZEBENCH_OLD: &str = "sizebench/bin/SizeBenchV2.AnalysisEngine.Tests.CppTestCasesBefore.dll";

/// Members whose values are of the kind their object says: a value before and
/// after (a number, or words), and what identifies one of its kind.
const OF_ANY_TYPE: [&str; 3] = ["id", "new", "old"];

/// Members that are addresses, or ranges' ends.
const ADDRESSES: [&str; 7] = [
    "address",
    "rva",
    "start",
    "end",
    "preferredBase",
    "slot",
    "target",
];

/// Members that are one of a few words.
const WORDS: [&str; 12] = [
    "certainty",
    "does",
    "edge",
    "encoding",
    "in",
    "kind",
    "libraryKnown",
    "need",
    "outcome",
    "severity",
    "state",
    "status",
];

/// What the answers have, by member's name: its values' types, with a
/// question whose answer has it so.
#[derive(Default)]
struct Members(BTreeMap<String, BTreeMap<&'static str, String>>);

impl Members {
    /// `v` and all in it; `question` names whose answer it is of.
    fn read(&mut self, v: &Value, question: &str, wrong: &mut BTreeSet<String>) {
        match v {
            Value::Array(all) => {
                for x in all {
                    self.read(x, question, wrong);
                }
            }
            Value::Object(members) => {
                let text = |name| members.get(name).and_then(Value::as_str);
                if let (Some(path), Some(error)) = (text("path"), text("error"))
                    && error.contains(path)
                {
                    wrong.insert(format!("an error repeats its path ({question})"));
                }
                for (name, x) in members {
                    if let Some(why) = misnamed(name).or_else(|| misshapen(name, x)) {
                        wrong.insert(format!("{name}: {why} ({question})"));
                    }
                    if let Some(is) = type_of(x) {
                        self.0
                            .entry(name.clone())
                            .or_default()
                            .entry(is)
                            .or_insert_with(|| question.to_string());
                    }
                    self.read(x, question, wrong);
                }
            }
            _ => {}
        }
    }
}

fn type_of(v: &Value) -> Option<&'static str> {
    Some(match v {
        Value::Null => return None,
        Value::Bool(_) => "true or false",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "a list",
        Value::Object(_) => "an object",
    })
}

/// What is wrong with a member's name.
fn misnamed(name: &str) -> Option<&'static str> {
    if !name.starts_with(|c: char| c.is_ascii_lowercase())
        || !name.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Some("a name is camelCase");
    }
    (name == "list").then_some("a list is named by what it holds")
}

/// What is wrong with a value, for its member's name.
fn misshapen(name: &str, v: &Value) -> Option<&'static str> {
    let counted = name == "count" || name.ends_with("Count");
    let sized = matches!(name, "file" | "vm" | "size" | "oldFile" | "oldVm")
        || name.ends_with("Size")
        || name.ends_with("Offset");
    if (counted || sized) && !(v.is_number() || v.is_null()) {
        return Some("a count, size, or offset is a number");
    }
    if name == "notes"
        && !v
            .as_array()
            .is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_string))
    {
        return Some("notes are a list of strings, left out if there are none");
    }
    let text = v.as_str();
    let hexadecimal = |s: &str| {
        s.strip_prefix("0x").is_some_and(|digits| {
            !digits.is_empty() && digits.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
        })
    };
    if ADDRESSES.contains(&name) && text.map_or(v.is_number(), |s| !hexadecimal(s)) {
        return Some("an address is a string: 0x and lower-case hexadecimal");
    }
    let word = |s: &str| {
        !s.is_empty()
            && s.split('-')
                .all(|w| !w.is_empty() && w.chars().all(|c| matches!(c, 'a'..='z' | '0'..='9')))
    };
    if WORDS.contains(&name) && text.is_some_and(|s| !word(s)) {
        return Some("one of a few is lower-case words, with hyphens");
    }
    None
}

/// `command`'s answers, one for each line `batch` writes.
fn answers(command: &str, arguments: &[String]) -> Result<Vec<Value>, String> {
    let mut args: Vec<&str> = command.split(' ').collect();
    args.push("--json");
    args.extend(arguments.iter().map(String::as_str));
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata"))
        .args(&args)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let read = |s: &str| serde_json::from_str(s).map_err(|e| e.to_string());
    let all: Result<Vec<Value>, String> = if command == "batch" {
        text.lines().map(read).collect()
    } else {
        read(&text).map(|v| vec![v])
    };
    all.map_err(|e| format!("{e}: {}", String::from_utf8_lossy(&out.stderr)))
}

#[test]
fn every_answer_keeps_the_convention() {
    let budget = std::env::temp_dir().join(format!("hexc-convention-{}.json", std::process::id()));
    let rules = r#"{"rules": [{"maxFile": 1}, {"source": "symbols", "maxVm": 100}]}"#;
    std::fs::write(&budget, rules).unwrap();

    let stripped = Stripped::new("convention");
    for format in ["exe", "elf", "macho", "wasm"] {
        stripped.image(&format!("four-formats/shop.{format}"));
    }

    // (Every question of every format, on every core.)
    let mut questions: Vec<(&str, Vec<String>)> = Vec::new();
    for (command, arguments) in ASKED {
        for (format, text, address, data, object) in [
            (
                "exe",
                ".text",
                "0x140001010",
                "0x140003100",
                "shop-shop.obj",
            ),
            ("elf", ".text", "0x1c90", "0x43b0", "shop.cpp"),
            (
                "macho",
                "__TEXT,__text",
                "0x1000006d0",
                "0x100008100",
                "shop.cpp",
            ),
            ("wasm", "Code", "0x100", "0x10990", "shop.cpp"),
        ] {
            let bare = stripped.0.join(format!("shop.{format}"));
            let given = arguments
                .iter()
                .map(|a| {
                    a.replace("{x}", &format!("four-formats/shop.{format}"))
                        .replace("{v2}", &format!("four-formats/shop-v2.{format}"))
                        .replace("{stripped}", bare.to_str().unwrap())
                        .replace("{text}", text)
                        .replace("{data}", data)
                        .replace("{address}", address)
                        .replace("{object}", object)
                        .replace("{budget}", budget.to_str().unwrap())
                })
                .collect();
            questions.push((command, given));
            if !arguments
                .iter()
                .any(|a| a.contains("{x}") || a.contains("{stripped}"))
            {
                break;
            }
        }
    }
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let answered: Vec<(usize, Result<Vec<Value>, String>)> = std::thread::scope(|scope| {
        let ask = || {
            let mut mine = Vec::new();
            while let Some((i, (command, given))) = {
                let i = next.fetch_add(1, Ordering::Relaxed);
                questions.get(i).map(|q| (i, q))
            } {
                mine.push((i, answers(command, given)));
            }
            mine
        };
        let all: Vec<_> = (0..threads).map(|_| scope.spawn(ask)).collect();
        all.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    let _ = std::fs::remove_file(&budget);

    let mut members = Members::default();
    let mut wrong = BTreeSet::new();
    let mut asked = BTreeSet::new();
    let mut refused = Vec::new();
    for (i, answer) in answered {
        let (command, given) = &questions[i];
        let question = format!("{command} {}", given.join(" "));
        match answer {
            Ok(all) => {
                asked.insert(*command);
                for v in &all {
                    if !v["schemaVersion"].is_number() {
                        wrong.insert(format!("no schemaVersion ({question})"));
                    }
                    members.read(v, &question, &mut wrong);
                }
            }
            Err(e) => refused.push(format!("{question}: {e}")),
        }
    }
    assert!(refused.is_empty(), "not answered:\n{}", refused.join("\n"));

    for (name, types) in &members.0 {
        if types.len() > 1 && !OF_ANY_TYPE.contains(&name.as_str()) {
            wrong.insert(format!(
                "{name}: of one type in one answer, of another in another: {types:?}"
            ));
        }
    }
    let wrong: Vec<String> = wrong.into_iter().collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    // Every command that has --json was asked.
    for name in hexcavator::command_names() {
        let mut help = vec!["help"];
        help.extend(name.split(' '));
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(&help)
            .output()
            .unwrap();
        let has_json = String::from_utf8(out.stdout)
            .unwrap()
            .contains("\n  --json ");
        assert!(!has_json || asked.contains(name), "{name}: not asked here");
    }
}
