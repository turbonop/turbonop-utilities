//! `hexcavator serve` and `hexcavator mcp`: an input is what a client sends,
//! lines of requests, which are answered in this process. Whatever the
//! lines hold, the server must not panic, hang, or allocate without bound,
//! and must answer each request once, with a message of its protocol's.
//!
//! A request names the files it asks of by marks ([`FILES`]: `@shop.exe`),
//! which stand for small fixtures written to the scratch directory. A
//! mutated request could name anything, so that one is run only if every
//! string in it names a fixture or nothing ([`is_confined`]): no other file
//! or directory of this machine is read, no pipe or network share is
//! opened, and nothing is written. (What `serve` runs starts a process only
//! to ask a symbol server, and `serve_in_process` has none.)

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::Scratch;

/// The files requests name, each by an `@` and its name; `@files` is the
/// directory they are in.
const FILES: &[(&str, &[u8])] = &[
    // (Longest first, where one's name begins another's.)
    (
        "shop.macho.dwarf",
        include_bytes!("../../../testdata/four-formats/shop.macho.dwarf"),
    ),
    (
        "shop.macho",
        include_bytes!("../../../testdata/four-formats/shop.macho"),
    ),
    (
        "shop.exe",
        include_bytes!("../../../testdata/four-formats/shop.exe"),
    ),
    (
        "shop.pdb",
        include_bytes!("../../../testdata/four-formats/shop.pdb"),
    ),
    (
        "shop.elf",
        include_bytes!("../../../testdata/four-formats/shop.elf"),
    ),
    (
        "shop.wasm",
        include_bytes!("../../../testdata/four-formats/shop.wasm"),
    ),
    (
        "base.exe",
        include_bytes!("../../../testdata/four-formats/shop-v2.exe"),
    ),
    (
        "base.pdb",
        include_bytes!("../../../testdata/four-formats/shop-v2.pdb"),
    ),
    (
        "resources.exe",
        include_bytes!("../../../testdata/resources/resources.exe"),
    ),
    (
        "records.obj",
        include_bytes!("../../../testdata/ltcg-il/records.obj"),
    ),
    (
        "records.lib",
        include_bytes!("../../../testdata/ltcg-il/records.lib"),
    ),
    (
        "Sample.dll",
        include_bytes!("../../../testdata/clr/Sample.dll"),
    ),
    (
        "library.aar",
        include_bytes!("../../../testdata/android/library.aar"),
    ),
    (
        "root.cer",
        include_bytes!("../../../testdata/signature/test-root.cer"),
    ),
    ("link.log", LINK_LOG),
    ("budget.json", BUDGET),
    (
        "order.txt",
        include_bytes!("../../../testdata/deps/search-order.txt"),
    ),
    (
        "graph.json",
        include_bytes!("../../../testdata/deps/saved-graph.json"),
    ),
    (
        "run.json",
        include_bytes!("../../../testdata/deps/saved-run.json"),
    ),
];

/// A linker's log (`/VERBOSE`), of a few lines.
const LINK_LOG: &[u8] = b"Starting pass 1\r\n\
Processed /DEFAULTLIB:libcmt.lib\r\n\
Searching libraries\r\n    Searching C:\\lib\\libcmt.lib:\r\n\
      Found mainCRTStartup\r\n        Loaded libcmt.lib(exe_main.obj)\r\n\
      Found _purecall\r\n        Referenced in shop.obj\r\n        Loaded libcmt.lib(purevirt.obj)\r\n\
Finished searching libraries\r\nFinished pass 1\r\n\
   Discarded \"int __cdecl unused(int)\" (?unused@@YAHH@Z) from shop.obj\r\n\
Finished pass 2\r\n";

/// Rules for `hexcavator budget`: one met, one not.
const BUDGET: &[u8] = br#"{"rules": [
    {"name": "image", "maxFile": "1 MiB"},
    {"source": "sections", "match": "^\\.text$", "maxVm": 16}
]}"#;

/// The most lines of an input that are sent.
const MOST_LINES: usize = 64;

/// `hexcavator serve`.
pub fn serve(data: &[u8], s: &Scratch) {
    let directory = directory(s);
    let sent = confined_lines(data, &directory);
    let answers = hexcavator::serve_in_process(&sent.join(&b'\n'));
    // (A line that cancels a request has no answer; what it cancels does.)
    let cancels =
        |l: &&Vec<u8>| serde_json::from_slice::<Value>(l).is_ok_and(|m| m.get("cancel").is_some());
    let requests = sent.iter().filter(|l| !cancels(l));
    let mut asked: Vec<String> = requests.map(|l| id(l).to_string()).collect();
    let mut answered = Vec::new();
    for v in messages(&answers) {
        let output = |name: &str| v.get(name).is_some_and(Value::is_string);
        if v.get("code").is_some() {
            assert!(output("stdout") && output("stderr"), "{v}");
            // (Its panic is caught, so that the server goes on.)
            assert_ne!(v["code"], 101, "a command panicked: {}", v["stderr"]);
        } else {
            assert!(output("error"), "neither a result nor an error: {v}");
        }
        answered.push(v["id"].to_string());
    }
    // (In any order: as they finish.)
    asked.sort();
    answered.sort();
    assert_eq!(answered, asked, "each request is answered once");
    unchanged(&directory);
}

/// `hexcavator mcp`.
pub fn mcp(data: &[u8], s: &Scratch) {
    let directory = directory(s);
    let sent = confined_lines(data, &directory);
    let answers = messages(&hexcavator::mcp_in_process(&sent.join(&b'\n')));
    // (In any order: as they finish. One the client cancels has no answer,
    // unless it was too late.)
    let cancelled: Vec<Value> = sent.iter().filter_map(|l| cancels(l)).collect();
    let is_cancelled = |id: &&Value| cancelled.contains(id);
    let asked: Vec<Value> = sent
        .iter()
        .filter(|l| needs_answer(l))
        .map(|l| id(l))
        .collect();
    let of = |ids: &[Value]| {
        let mut ids: Vec<String> = ids
            .iter()
            .filter(|id| !is_cancelled(id))
            .map(Value::to_string)
            .collect();
        ids.sort();
        ids
    };
    let answered: Vec<Value> = answers.iter().map(|v| v["id"].clone()).collect();
    assert_eq!(of(&answered), of(&asked), "each request is answered once");
    assert!(answered.len() <= asked.len(), "one is answered twice");
    for v in &answers {
        assert_eq!(v["jsonrpc"], "2.0", "{v}");
        assert!(
            v.get("result").is_some() != v.get("error").is_some(),
            "a result or an error: {v}"
        );
        let text = v["result"]["content"][0]["text"].as_str();
        assert!(
            !text.is_some_and(|t| t.starts_with("internal error")),
            "a tool panicked"
        );
    }
    unchanged(&directory);
}

/// The id of the request that an MCP message cancels, if it is one that does.
fn cancels(line: &[u8]) -> Option<Value> {
    let m: Value = serde_json::from_slice(line).ok()?;
    let is_it = m["method"] == "notifications/cancelled" && m.get("id").is_none();
    is_it.then(|| m["params"].get("requestId").cloned())?
}

/// Whether an MCP message needs an answer: not a notification, nor a
/// response.
fn needs_answer(line: &[u8]) -> bool {
    let Ok(Value::Object(m)) = serde_json::from_slice(line) else {
        return true;
    };
    let is_request = m.get("method").is_some_and(Value::is_string);
    let is_response = !is_request && (m.contains_key("result") || m.contains_key("error"));
    m.contains_key("id") || !(is_request || is_response)
}

/// A request's id: null if it has none.
fn id(line: &[u8]) -> Value {
    serde_json::from_slice::<Value>(line)
        .ok()
        .and_then(|v| v.get("id").cloned())
        .unwrap_or(Value::Null)
}

/// The messages of `output`, one a line.
fn messages(output: &[u8]) -> Vec<Value> {
    assert!(output.is_empty() || output.ends_with(b"\n"), "a line cut");
    output
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).expect("an answer is JSON"))
        .collect()
}

/// The directory the fixtures are in, written if they aren't there (once
/// for a process: what is built of them is kept while they don't change).
fn directory(s: &Scratch) -> PathBuf {
    let directory = s.dir.join("requests");
    std::fs::create_dir_all(&directory).expect("the fixtures' directory");
    for (name, bytes) in FILES {
        let path = directory.join(name);
        if !std::fs::metadata(&path).is_ok_and(|m| m.len() == bytes.len() as u64) {
            std::fs::write(&path, bytes).expect("writing a fixture");
        }
    }
    directory
}

/// Checks that requests wrote nothing beside the fixtures.
fn unchanged(directory: &Path) {
    let there = std::fs::read_dir(directory).map_or(0, Iterator::count);
    assert_eq!(there, FILES.len(), "a request wrote a file");
}

/// The lines of the input `data` that are sent, naming the fixtures in `s`.
pub fn sent(data: &[u8], s: &Scratch) -> Vec<Vec<u8>> {
    confined_lines(data, &directory(s))
}

/// The lines of `data` to send: those with something in them, the marks in
/// them replaced by the fixtures' paths in `directory`, and without those
/// that name anything else.
pub fn confined_lines(data: &[u8], directory: &Path) -> Vec<Vec<u8>> {
    data.split(|&b| b == b'\n')
        .filter(|l| !l.trim_ascii().is_empty())
        .take(MOST_LINES)
        .map(|l| named(l, directory))
        .filter(|l| match serde_json::from_slice::<Value>(l) {
            Ok(v) => is_confined(&v, directory),
            // (Not JSON: nothing is run.)
            Err(_) => true,
        })
        .collect()
}

/// `path`, with `/` between its parts (which JSON needn't escape).
fn shown(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// `line`, the marks in it replaced by the fixtures' paths.
fn named(line: &[u8], directory: &Path) -> Vec<u8> {
    let directory = shown(directory);
    let mut out = Vec::with_capacity(line.len());
    let mut rest = line;
    while let Some((&first, after)) = rest.split_first() {
        let mark = (first == b'@')
            .then(|| {
                let of = |name: &str| after.strip_prefix(name.as_bytes());
                FILES
                    .iter()
                    .find_map(|(name, _)| Some((format!("{directory}/{name}"), of(name)?)))
                    .or_else(|| Some((directory.clone(), of("files")?)))
            })
            .flatten();
        if let Some((path, after)) = mark {
            out.extend_from_slice(path.as_bytes());
            rest = after;
        } else {
            out.push(first);
            rest = after;
        }
    }
    out
}

/// Whether `request` can touch nothing but the fixtures in `directory`: no
/// string in it names another file that is there, a device, or a network
/// share, and it asks for nothing to be written.
pub fn is_confined(request: &Value, directory: &Path) -> bool {
    let directory = shown(directory);
    let mut strings = Vec::new();
    gather(request, &mut strings);
    if strings.iter().any(|s| !names_nothing_else(s, &directory)) {
        return false;
    }
    // What an image loads is looked for in the system's directories, unless
    // another system's root is given.
    let is = |v: &Value, what: &str| v.as_str() == Some(what);
    let args = request["args"].as_array().map_or(&[][..], Vec::as_slice);
    if args.first().is_some_and(|c| is(c, "deps")) {
        // (As an option takes its value: first, so that it is one.)
        return args.get(1).is_some_and(|a| is(a, "--sysroot"))
            && args.get(2).is_some_and(|a| is(a, &directory))
            && !args[3..]
                .iter()
                .filter_map(Value::as_str)
                .any(|a| option(a).is_some_and(|(name, _)| name == "sysroot"));
    }
    let call = &request["params"];
    !is(&call["name"], "deps") || is(&call["arguments"]["sysroot"], &directory)
}

/// The name of the option the argument `s` could be, and its value if it
/// has one with it (`--option=value`).
fn option(s: &str) -> Option<(&str, Option<&str>)> {
    let name = s.strip_prefix("--").or_else(|| s.strip_prefix('-'))?;
    Some(match name.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (name, None),
    })
}

/// Every string in `v`.
fn gather<'v>(v: &'v Value, out: &mut Vec<&'v str>) {
    match v {
        Value::String(s) => out.push(s),
        Value::Array(a) => a.iter().for_each(|v| gather(v, out)),
        Value::Object(o) => o.values().for_each(|v| gather(v, out)),
        _ => {}
    }
}

/// Whether the argument `s` names a fixture, or nothing there is: it, and
/// what follows each `=` and `:` in it (`--option=path`, `/option:path`).
fn names_nothing_else(s: &str, directory: &str) -> bool {
    // The options that write.
    if option(s).is_some_and(|(name, _)| matches!(name, "save" | "save-order" | "xlsx")) {
        return false;
    }
    let is_ours = |s: &str| {
        s == directory
            || s.strip_prefix(directory)
                .and_then(|r| r.strip_prefix('/'))
                .is_some_and(|name| FILES.iter().any(|(n, _)| *n == name))
    };
    let mut rest = s;
    loop {
        // (Past a fixture's path, nothing more: the `:` of its drive.)
        if is_ours(rest) {
            return true;
        }
        if is_elsewhere(rest) {
            return false;
        }
        match rest.find(['=', ':']) {
            Some(at) => rest = &rest[at + 1..],
            None => return true,
        }
    }
}

/// Whether `path` is of something that is there, or that opening could
/// wait for: a device, or another machine's share.
fn is_elsewhere(path: &str) -> bool {
    let is_separator = |c: char| c == '/' || c == '\\';
    if path.starts_with(is_separator) && path[1..].starts_with(is_separator) {
        return true;
    }
    // (Windows's devices, in any directory and with any extension.)
    let name = path.rsplit(is_separator).next().unwrap_or(path);
    let name = name.split(['.', ':']).next().unwrap_or(name).trim();
    let name = name.to_ascii_uppercase();
    let numbered = |of: &str| {
        name.strip_prefix(of)
            .is_some_and(|n| n.chars().count() == 1)
    };
    let is_device = matches!(
        name.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || numbered("COM")
        || numbered("LPT");
    // (Trailing dots and spaces, which Windows ignores, too.)
    is_device || std::fs::symlink_metadata(path).is_ok()
}

// ----------------------------------------------------------------- seeds

/// A `serve` request.
fn command(args: &[&str]) -> Vec<u8> {
    let is_json = args.contains(&"--json");
    json!({"id": 1, "args": args, "json": is_json})
        .to_string()
        .into_bytes()
}

/// What stands for `what`, a parameter of a command as its help names it
/// (`<image>`), of the command `of`.
fn argument(what: &str, of: &str) -> &'static str {
    match what {
        "path" if of == "batch" => "@files",
        "image" | "file" | "new" => match of {
            "dump ltcg" => "@records.obj",
            "dump dotnet" => "@Sample.dll",
            "resources" => "@resources.exe",
            "dump dwarf" => "@shop.elf",
            "dump pdb" => "@shop.pdb",
            _ => "@shop.exe",
        },
        "base" | "old" => "@base.exe",
        "path" => "@shop.pdb",
        "dir" => "@files",
        "log" => "@link.log",
        "budget" => "@budget.json",
        "order" => "@order.txt",
        "step" | "search" => "default",
        "name=value" => "DYLD_FALLBACK_LIBRARY_PATH=lib",
        "name" | "function" | "symbol" | "name|0xaddress" => "run",
        "function|0xaddress" => "0x140001000",
        "table" => "TypeDef",
        "query" => "kind=function sort by file desc limit 5",
        "address" | "addr" if of == "dump pdb" => "0x1000",
        "address" | "addr" => "0x140001000",
        "sec:off" => "1:0",
        "sources" => "sections,symbols",
        "size" => "4k",
        "cert" => "@root.cer",
        "id" => "VERSION/#1/1033",
        // (A configuration of data sources.)
        "text" if of == "size" => {
            "custom_data_source: { name: \"kind\" base_data_source: \"sections\" \
             rewrite: { pattern: \"^(.).*\" replacement: \"\\\\1\" } }"
        }
        "regex" | "text" => "shop",
        "member" => "purevirt.obj",
        "parts" => "bytes,headers",
        "level" => "x86-64-v3",
        "library" => "KERNEL32.dll",
        "sql|xlsx" => "sql",
        "section|group" | "section|group|object|library" => "section",
        "by" => "size",
        "column" => "file",
        "command" => "size",
        "shell" => "powershell",
        "vm|file|both" => "vm",
        "none|short|full" => "full",
        _ => "3",
    }
}

/// The parameters in `usage` (`[options] <image> [<name>]`), as arguments:
/// each `<...>`.
fn arguments(usage: &str, of: &str) -> Vec<&'static str> {
    if usage == "<id>=<path>" {
        return vec!["shop.wasm.map=@shop.pdb"];
    }
    usage
        .split('<')
        .skip(1)
        .filter_map(|p| p.split('>').next())
        .map(|p| argument(p, of))
        .collect()
}

/// Seeds for [`serve`]: every command of hexcavator's table, plainly, as
/// JSON, and with each option its help lists; and lines that are not
/// requests.
pub fn serve_seeds() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![
        b"{\"id\": 1}".to_vec(),
        b"{\"id\": \"a\", \"args\": [\"size\", 5]}\nnot JSON\n\n{\"args\": []}".to_vec(),
        b"{\"id\": 1, \"args\": [\"version\"]}\n{\"cancel\": 1}\n{\"cancel\": 2}".to_vec(),
    ];
    for name in hexcavator::command_names() {
        // (Of one word, or two: `dump pdb`.)
        let words: Vec<&str> = name.split(' ').collect();
        let ask = [&["help"], &words[..]].concat();
        let help = messages(&hexcavator::serve_in_process(&command(&ask)));
        let help = help[0]["stdout"].as_str().unwrap_or_default().to_string();
        let mut lines = help.lines();
        let usage = lines.next().unwrap_or_default();
        let (usage, base) = usage.split_once(" [-- ").unwrap_or((usage, ""));
        let (given, base) = (arguments(usage, name), arguments(base, name));
        let mut add = |options: &[&str], after: &[&str]| {
            let mut args = words.clone();
            if name == "deps" {
                args.extend(["--sysroot", "@files"]);
            }
            args.extend(options);
            args.extend(&given);
            args.extend(after);
            out.push(command(&args));
        };
        // (As its options are: refused, they would run nothing.)
        let has = |option: &str| help.contains(&format!("\n  --{option}"));
        add(&[], &[]);
        if has("json ") {
            add(&["--json"], &[]);
        }
        if has("json ") && has("limit") {
            add(&["--json", "--limit", "0"], &[]);
        }
        if !base.is_empty() {
            let after = [&["--"], &base[..]].concat();
            add(&[], &after);
            if has("json ") {
                add(&["--json"], &after);
            }
        }
        let mut in_options = false;
        for line in lines {
            if line.starts_with("options") {
                in_options = true;
            }
            // (`  --option, -o <what>   what it does`; `dump`'s, `  /option`.)
            let Some(option) = line
                .strip_prefix("  ")
                .filter(|o| in_options && o.starts_with(['-', '/']))
                .and_then(|o| o.split("  ").next())
            else {
                continue;
            };
            let (names, value) = option.split_at(option.find(" <").unwrap_or(option.len()));
            let value = arguments(value.trim_start(), name);
            // (Given instead of the addresses: below.)
            if name == "symbolize" && ["--input", "--text"].contains(&names) {
                continue;
            }
            // (The type's name after the image is the same.)
            if name == "types" && names == "--layout" {
                continue;
            }
            // (Of bytecode alone: below.)
            if names == "--constants-by-use" {
                continue;
            }
            for flag in names.split(", ") {
                // What it goes with: its own, or as JSON.
                let with = match (name, flag) {
                    ("resources", "--save") => &["--show", "VERSION/#1/1033"][..],
                    ("diff", "--by") => &["--sizes"],
                    ("part", "--in-kind") => &["--in", ".text"],
                    ("init", "--calls" | "--callees") => &["--json"],
                    _ => &[],
                };
                let mut options = with.to_vec();
                options.push(flag);
                options.extend(&value);
                add(&options, &[]);
                if has("json ") && !options.contains(&"--json") {
                    options.push("--json");
                    add(&options, &[]);
                }
            }
        }
    }
    // Text to find addresses in, rather than addresses.
    out.push(command(&["symbolize", "--input", "@link.log", "@shop.exe"]));
    out.push(command(&[
        "symbolize",
        "--text",
        "at 0x140001010",
        "@shop.exe",
    ]));
    // Bytecode's own.
    for options in [
        &["--constants-by-use"][..],
        &["--constants-by-use", "--json"],
    ] {
        let args = [&["size"], options, &["@library.aar"]].concat();
        out.push(command(&args));
    }
    // A saved graph, alone and compared.
    let graph = ["deps", "--sysroot", "@files", "--json", "@graph.json"];
    out.push(command(&graph));
    out.push(command(&["deps", "--json", "@run.json"]));
    out.push(command(&[&graph[..], &["--csv"]].concat()));
    out.push(command(&[&graph[..], &["--", "@shop.exe"]].concat()));
    // The other formats, by what reads each.
    for file in ["@shop.elf", "@shop.macho", "@shop.wasm", "@records.lib"] {
        for name in ["info", "size", "dump", "security", "resources", "recommend"] {
            out.push(command(&[name, "--json", file]));
        }
    }
    out.push(command(&[
        "size",
        "--json",
        "--debug",
        "@shop.macho.dwarf",
        "@shop.macho",
    ]));
    out
}

/// A request for an MCP tool.
fn call(tool: &str, arguments: &Value) -> Vec<u8> {
    let params = json!({"name": tool, "arguments": arguments});
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
        .to_string()
        .into_bytes()
}

/// A value for the property `name` of the tool `of`'s arguments, by its
/// `schema`.
fn property(name: &str, of: &str, schema: &Value) -> Value {
    if let Some(all) = schema["enum"].as_array() {
        return all[0].clone();
    }
    match schema["type"].as_str() {
        Some("integer") => return json!(3),
        Some("boolean") => return json!(true),
        _ => {}
    }
    json!(match name {
        "base-debug" => "@base.pdb",
        "debug" | "map" | "base-map" | "debug-file" | "base-debug-file" => "@shop.pdb",
        "source-map" => "shop.wasm.map=@shop.pdb",
        "sysroot" | "dotnet-root" | "L" => "@files",
        "importers" | "path" => "@shop.exe",
        "input" => "@link.log",
        "text" if of == "symbolize" => "crashed at 0x140001010 in shop.exe",
        "root" => "@root.cer",
        "show" => "VERSION/#1/1033",
        "why" => "purevirt.obj",
        "by" => "sections,symbols",
        "min" => "4k",
        "find" => "run",
        "lookup" | "debug-vmaddr" | "debug-fileoff" => return json!([4096, "0x1000"]),
        "addr" => "1:0",
        "options" => return json!(["--summary", "--headers"]),
        // (Its operands, as the command line's.)
        _ => argument(name, &of.replace('_', " ")),
    })
}

/// Seeds for [`mcp`]: every tool `tools/list` gives, with what it needs,
/// and with each other argument; the protocol's other methods; and
/// messages that are not requests.
pub fn mcp_seeds() -> Vec<Vec<u8>> {
    let list = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let mut out: Vec<Vec<u8>> = vec![
        list.to_vec(),
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":"two","method":"ping"}"#
            .to_vec(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1}\nnot JSON\n[]\n{\"result\":{}}".to_vec(),
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"size","arguments":{"file":"@shop.exe"},"_meta":{"progressToken":1}}}
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#
            .to_vec(),
    ];
    let listed = messages(&hexcavator::mcp_in_process(list));
    let tools = listed[0]["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for tool in &tools {
        let name = tool["name"].as_str().unwrap_or_default();
        let schema = &tool["inputSchema"];
        let Some(properties) = schema["properties"].as_object() else {
            continue;
        };
        let of = |p: &str| property(p, name, &properties[p]);
        let mut needed = serde_json::Map::new();
        for p in schema["required"].as_array().into_iter().flatten() {
            let p = p.as_str().unwrap_or_default();
            needed.insert(p.to_string(), of(p));
        }
        if name == "deps" {
            needed.insert("sysroot".into(), of("sysroot"));
        }
        out.push(call(name, &Value::Object(needed.clone())));
        for p in properties.keys().filter(|p| !needed.contains_key(*p)) {
            let mut with = needed.clone();
            with.insert(p.clone(), of(p));
            out.push(call(name, &Value::Object(with)));
        }
    }
    out
}
