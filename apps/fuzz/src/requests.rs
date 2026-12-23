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
    ("link.log", LINK_LOG),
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

/// The most lines of an input that are sent.
const MOST_LINES: usize = 64;

/// `hexcavator serve`.
pub fn serve(data: &[u8], s: &Scratch) {
    let directory = directory(s);
    let sent = confined_lines(data, &directory);
    let answers = hexcavator::serve_in_process(&sent.join(&b'\n'));
    let mut asked: Vec<String> = sent.iter().map(|l| id(l).to_string()).collect();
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
    let asked: Vec<Value> = sent
        .iter()
        .filter(|l| needs_answer(l))
        .map(|l| id(l))
        .collect();
    let answered: Vec<Value> = answers.iter().map(|v| v["id"].clone()).collect();
    assert_eq!(answered, asked, "each request is answered once, in order");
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
        let mut roots = args
            .windows(2)
            .filter(|w| is(&w[0], "-sysroot") || is(&w[0], "/sysroot"))
            .peekable();
        return roots.peek().is_some() && roots.all(|w| is(&w[1], &directory));
    }
    let call = &request["params"];
    !is(&call["name"], "dependencies") || is(&call["arguments"]["sysroot"], &directory)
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
    // The one option that writes.
    if matches!(s, "-save" | "/save") {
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
    let is_json = args.contains(&"-json");
    json!({"id": 1, "args": args, "json": is_json})
        .to_string()
        .into_bytes()
}

/// What stands for `what`, a parameter of a command as its help names it
/// (`<image>`), of the command `of`.
fn argument(what: &str, of: &str) -> &'static str {
    match what {
        "image" | "file" | "a" | "image or debug file" | "file or directory" | "files or dirs" => {
            match of {
                "ltcg" => "@records.obj",
                "resources" => "@resources.exe",
                "dwarf" => "@shop.elf",
                _ => "@shop.exe",
            }
        }
        "b" | "base image" | "base image or debug file" => "@base.exe",
        "path" => "@shop.pdb",
        "dir" => "@files",
        "log" | "base log" => "@link.log",
        "name" | "function" | "symbol" => "run",
        "query" => "kind=function sort by file desc limit 5",
        "address" | "addr" => "0x140001000",
        "sec:off" => "1:0",
        "sources" => "sections,symbols",
        "size" | "bytes" => "4k",
        "id" => "VERSION/#1/1033",
        "regex" | "text" => "shop",
        "member" => "purevirt.obj",
        "parts" => "bytes,headers",
        "by" => "size",
        "command" => "size",
        "vm|file|both" => "vm",
        "none|short|full" => "full",
        _ => "3",
    }
}

/// The parameters in `usage` (`[options] <image> [<name>]`), as arguments.
fn arguments(usage: &str, of: &str) -> Vec<&'static str> {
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
    ];
    for name in hexcavator::command_names() {
        let help = messages(&hexcavator::serve_in_process(&command(&["help", name])));
        let help = help[0]["stdout"].as_str().unwrap_or_default().to_string();
        let mut lines = help.lines();
        let usage = lines.next().unwrap_or_default();
        let usage = usage.split(" [-- ").next().unwrap_or_default();
        let given = arguments(usage, name);
        let mut add = |options: &[&str], after: &[&str]| {
            let mut args = vec![name];
            if name == "deps" {
                args.extend(["-sysroot", "@files"]);
            }
            args.extend(options);
            args.extend(&given);
            args.extend(after);
            out.push(command(&args));
        };
        add(&[], &[]);
        add(&["-json"], &[]);
        add(&["-json", "-n", "0"], &[]);
        for line in lines {
            // (`  -option <what>   what it does`)
            let Some(option) = line.strip_prefix("  -").filter(|o| !o.starts_with('-')) else {
                if line.starts_with("  -- ") {
                    add(&[], &["--", argument("base image", name)]);
                }
                continue;
            };
            let option = option.split("  ").next().unwrap_or(option);
            for one in option.split(", ") {
                let (flag, value) = one.split_once(' ').unwrap_or((one, ""));
                let flag = format!("-{}", flag.trim_start_matches('-'));
                let mut options = vec![flag.as_str()];
                options.extend(arguments(value, name));
                add(&options, &[]);
                options.push("-json");
                add(&options, &[]);
            }
        }
    }
    // The other formats, by what reads each.
    for file in ["@shop.elf", "@shop.macho", "@shop.wasm", "@records.lib"] {
        for name in ["info", "size", "dump", "checksec", "resources", "recommend"] {
            out.push(command(&[name, "-json", file]));
        }
    }
    out.push(command(&[
        "size",
        "-json",
        "-debug",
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

/// A value for the property `name` of a tool's arguments, by its `schema`.
fn property(name: &str, schema: &Value) -> Value {
    match (schema["type"].as_str(), name) {
        (Some("integer" | "number"), _) => json!(3),
        (Some("boolean"), _) => json!(true),
        (Some("array"), "addresses") => json!(["0x140001000", "0x140001010"]),
        (Some("array"), "sources") => json!(["sections", "symbols"]),
        (Some("array"), _) => json!(["@shop.exe"]),
        (_, "path") => json!("@shop.exe"),
        (_, "base") => json!("@base.exe"),
        (_, "debug") => json!("@shop.pdb"),
        (_, "base_debug") => json!("@base.pdb"),
        (_, "sysroot") => json!("@files"),
        (_, "log") => json!("@link.log"),
        (_, "why") => json!("purevirt.obj"),
        (_, "name") => json!("run"),
        (_, "query") => json!("limit 3"),
        (_, "address") => json!("0x1000"),
        (_, "text") => json!("crashed at 0x140001010 in shop.exe"),
        (_, "id") => json!("VERSION/#1/1033"),
        _ => json!("both"),
    }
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
        let of = |p: &str| match (name, p) {
            ("resources", "path") => json!("@resources.exe"),
            _ => property(p, &properties[p]),
        };
        let mut needed = serde_json::Map::new();
        for p in schema["required"].as_array().into_iter().flatten() {
            let p = p.as_str().unwrap_or_default();
            needed.insert(p.to_string(), of(p));
        }
        if properties.contains_key("path") {
            needed.insert("path".into(), of("path"));
        }
        if name == "dependencies" {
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
