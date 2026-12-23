//! `hexcavator mcp`: a Model Context Protocol server over stdio, so that LLM
//! agents can ask what the bytes of a binary are.
//!
//! Messages are JSON-RPC 2.0, one per line. The tools are hexcavator's
//! commands, from the same table as the command line's: each takes the
//! command's arguments and options by name, and gives what the command
//! prints, or, with `json`, its JSON.
//!
//! What is built from a binary is kept in memory for the session (see
//! [`turbonop_program::cache`]): the first question about a large image
//! reads its debug information, and later ones are fast, until its files
//! change. The files themselves are open only while a question about them
//! is answered, so that they can be built again between questions.

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use serde_json::{Map, Value, json};
use turbonop_macho::SliceChoice;

use crate::commands::{self, Command};
use crate::options::{Arguments, FAILED, Failure, MISUSED, Outcome};
use crate::out;

pub(crate) const ABOUT: &str = "\
Serves the Model Context Protocol on standard input and output (JSON-RPC
2.0, one message per line): each of the other commands that read a file is
a tool, its arguments and options by their names, so that a program can ask
what the bytes of a binary are, and why they are there.";

/// The protocol versions this server speaks, newest first.
const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

const INSTRUCTIONS: &str = "Hexcavator reports what the bytes of an executable, library, or object are, and why they're there: PE (Windows), ELF (Linux), Mach-O (macOS, iOS), and WebAssembly alike, with their debug information (a PDB, or DWARF: in the image, a separate debug file, or a dSYM), which is found from the image if it can be (else give it with `debug`). Start with `info` or `size` on the file (`sources`: sections; then symbols, compileunits, libraries, or several, separated by commas, for a breakdown). Use `symbols` to find the largest or a named symbol, `about` for all that is known of one, `why` for why it is there, `at` for what is at an address, `findings` for what wastes space and how to fix it, and `recommend` for build changes that would make it smaller. Give `base` to `size`, `findings`, `types`, or `about` to compare with another build, or use `diff`. For crash reports and stack traces, `symbolize` gives each address's function, source line, and inlined functions, or annotates a log's text. Sizes are in bytes. Answers are text; give `json` for structured ones, which are longer. Lists are cut at `limit` (20, mostly; 0: all) and say how many more there are; `symbols` gives them all unless its query has a limit (`sort by file desc limit 20`), and finds a name by `name~'text'`.";

/// A JSON-RPC error.
fn error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// The tools: the commands, but the servers and those about hexcavator
/// itself.
fn tools() -> impl Iterator<Item = &'static Command> {
    commands::all().filter(|c| c.reads_files())
}

/// A command's name as a tool's (`dump pdb`: `dump_pdb`).
fn tool_name(c: &Command) -> String {
    c.name().replace(' ', "_")
}

fn listed() -> Value {
    let tools: Vec<Value> = tools()
        .map(|c| {
            let (properties, required) = c.schema();
            json!({
                "name": tool_name(c),
                "description": c.description(),
                "inputSchema": {
                    "type": "object",
                    "properties": properties,
                    "required": required,
                    "additionalProperties": false,
                },
                "annotations": { "readOnlyHint": true },
            })
        })
        .collect();
    json!({ "tools": tools })
}

/// What the tool `c` answers `arguments` with.
fn call(c: &Command, arguments: &Map<String, Value>, slice: SliceChoice) -> Value {
    let json = arguments.get("json") == Some(&Value::Bool(true));
    // (A bug in one tool fails its call, not the session.)
    let ran = std::panic::catch_unwind(|| out::capture(|| c.answer(arguments, slice)));
    let (text, failed) = match ran {
        Err(_) => ("internal error (a bug: please report it)".to_string(), true),
        Ok((outcome, written)) => said(outcome, &written, json),
    };
    let (text, failed) = within_bounds(text, failed, arguments);
    let mut result = json!({
        "content": [{ "type": "text", "text": text }],
        "isError": failed,
    });
    if !failed
        && arguments.get("json") == Some(&Value::Bool(true))
        && let Ok(v) = serde_json::from_str::<Value>(&text)
    {
        // (The protocol has it an object.)
        let v = if v.is_object() {
            v
        } else {
            json!({ "result": v })
        };
        result["structuredContent"] = v;
    }
    result
}

/// The most bytes of an answer: more is no use to a model, and says that
/// the question is too wide.
const MOST_BYTES: usize = 200_000;

/// An answer of at most [`MOST_BYTES`] or so: text cut at a line, saying
/// what was left out; and in the place of JSON, which cut isn't JSON, an
/// error that says so.
fn within_bounds(mut text: String, failed: bool, arguments: &Map<String, Value>) -> (String, bool) {
    let size = text.len();
    if size <= MOST_BYTES {
        return (text, failed);
    }
    let narrow = "ask for less: a `limit`, a filter, or one item by its name";
    if !failed && arguments.get("json") == Some(&Value::Bool(true)) {
        let e =
            format!("the answer is {size} bytes of JSON, over the most, {MOST_BYTES}; {narrow}");
        return (e, true);
    }
    let mut end = MOST_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let end = text[..end].rfind('\n').map_or(end, |n| n + 1);
    let left = text[end..].lines().count();
    text.truncate(end);
    text.push_str(&format!(
        "... and {left} more lines ({size} bytes in all); {narrow}\n"
    ));
    (text, failed)
}

/// What a command that ended with `outcome` said (as JSON, if `json`), and whether it failed.
fn said(outcome: Outcome, written: &out::Captured, json: bool) -> (String, bool) {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let (output, errors) = (text(&written.stdout), text(&written.stderr));
    match outcome {
        Err(Failure::Misused(e) | Failure::Failed(e)) => (e, true),
        // (What it said first, then what it couldn't do.)
        Err(Failure::Said) => (output + errors.trim_end(), true),
        Ok(code) if code == ExitCode::from(FAILED) || code == ExitCode::from(MISUSED) => {
            (output + errors.trim_end(), true)
        }
        // (An answer, whatever it is; first what is to be said of it, which
        // has no place beside JSON.)
        Ok(_) if !json => (errors + &output, false),
        Ok(_) => (output, false),
    }
}

/// The response to one message, if it needs one.
fn handle(message: &Value, slice: SliceChoice) -> Option<Value> {
    if !message.is_object() {
        // (A batch too: only the protocol's version of 2025-03-26 has
        // them.)
        let e = "invalid request: a message is one JSON object";
        return Some(error(Value::Null, -32600, e));
    }
    let id = message.get("id").cloned();
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        // A response, which needs no answer; or garbage.
        let response = message.get("result").or(message.get("error"));
        return (id.is_some() || response.is_none()).then(|| {
            let e = "invalid request: no `method`";
            error(id.unwrap_or(Value::Null), -32600, e)
        });
    };
    // Notifications get no response.
    let id = id?;
    let params = &message["params"];
    let result = match method {
        "initialize" => {
            let version = params["protocolVersion"]
                .as_str()
                .filter(|v| PROTOCOL_VERSIONS.contains(v))
                .unwrap_or(PROTOCOL_VERSIONS[0]);
            json!({
                "protocolVersion": version,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "hexcavator", "version": env!("CARGO_PKG_VERSION") },
                "instructions": INSTRUCTIONS,
            })
        }
        "ping" => json!({}),
        "tools/list" => listed(),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("");
            let Some(c) = tools().find(|c| tool_name(c) == name) else {
                return Some(error(id, -32602, &format!("unknown tool '{name}'")));
            };
            match &params["arguments"] {
                Value::Object(arguments) => call(c, arguments, slice),
                Value::Null => call(c, &Map::new(), slice),
                _ => return Some(error(id, -32602, "`arguments` must be an object")),
            }
        }
        other => return Some(error(id, -32601, &format!("method not found: {other}"))),
    };
    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

/// Serves `input` until it ends, writing responses to `output`.
pub fn serve(
    mut input: impl BufRead,
    mut output: impl Write,
    slice: SliceChoice,
) -> io::Result<()> {
    let mut line = Vec::new();
    while crate::serve::next_line(&mut input, &mut line)? {
        let response = match serde_json::from_slice::<Value>(&line) {
            Ok(message) => handle(&message, slice),
            Err(e) => Some(error(Value::Null, -32700, &format!("parse error: {e}"))),
        };
        if let Some(r) = response {
            writeln!(output, "{r}")?;
            output.flush()?;
        }
    }
    Ok(())
}

pub(crate) fn run(args: &Arguments, slice: SliceChoice) -> Outcome {
    args.none()?;
    turbonop_program::cache::keep_in_memory(true);
    let stdin = io::stdin().lock();
    let stdout = io::stdout().lock();
    serve(stdin, stdout, slice).map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(input: &[u8]) -> Vec<Value> {
        let mut out = Vec::new();
        serve(input, &mut out, SliceChoice::Host).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect()
    }

    #[test]
    fn protocol() {
        let r = exchange(
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":"two","method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"ping"}
{"jsonrpc":"2.0","id":4,"method":"bogus"}
not json
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"serve"}}
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"size","arguments":[]}}
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"why","arguments":{}}}
{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"size","arguments":{"file":"x","domian":"vm"}}}"#,
        );
        assert_eq!(r.len(), 9);
        assert_eq!(r[0]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(r[1]["id"], "two");
        assert_eq!(r[2]["result"], json!({}));
        let codes: Vec<_> = r.iter().map(|v| v["error"]["code"].as_i64()).collect();
        assert_eq!(
            codes[3..7],
            [Some(-32601), Some(-32700), Some(-32602), Some(-32602)]
        );
        // A tool's failure is its result, and says what was wrong.
        for (r, what) in [
            (&r[7], "`image` is needed"),
            (&r[8], "(did you mean 'domain'?)"),
        ] {
            assert_eq!(r["result"]["isError"], true);
            let text = r["result"]["content"][0]["text"].as_str().unwrap();
            assert!(text.contains(what), "{text}");
        }
    }

    /// Every command that reads a file is a tool, described, with a schema
    /// of what it takes; nothing that writes one is offered.
    #[test]
    fn tools_are_the_commands() {
        let list = listed();
        let list = list["tools"].as_array().unwrap();
        assert!(list.len() > 25, "{}", list.len());
        for t in list {
            let name = t["name"].as_str().unwrap();
            assert!(!t["description"].as_str().unwrap().is_empty(), "{name}");
            let properties = t["inputSchema"]["properties"].as_object().unwrap();
            assert!(!properties.contains_key("save"), "{name}");
            for (p, schema) in properties {
                assert!(
                    !schema["description"].as_str().unwrap().is_empty(),
                    "{name}: {p}"
                );
            }
            for r in t["inputSchema"]["required"].as_array().unwrap() {
                assert!(properties.contains_key(r.as_str().unwrap()), "{name}: {r}");
            }
        }
        let size = list.iter().find(|t| t["name"] == "size").unwrap();
        let p = &size["inputSchema"]["properties"];
        assert_eq!(p["sort"]["enum"], json!(["vm", "file", "both"]));
        assert_eq!(p["limit"]["type"], "integer");
        assert_eq!(p["json"]["type"], "boolean");
        assert!(list.iter().any(|t| t["name"] == "dump_pdb"));
        for not in ["serve", "mcp", "help", "completions"] {
            assert!(!list.iter().any(|t| t["name"] == not), "{not}");
        }
    }

    #[test]
    fn long_answers_are_cut_and_say_so() {
        let json = json!({"json": true});
        let (text, json) = (Map::new(), json.as_object().unwrap());
        let long = "é line\n".repeat(MOST_BYTES / 8 + 100);
        assert_eq!(
            within_bounds("a".into(), false, json),
            ("a".to_string(), false)
        );
        let (cut, failed) = within_bounds(long.clone(), false, &text);
        assert!(!failed && cut.len() < MOST_BYTES + 200);
        let last = cut.lines().next_back().unwrap();
        assert!(last.starts_with("... and 100 more lines ("), "{last}");
        // (One line, a character across the bound.)
        let (cut, _) = within_bounds("é".repeat(MOST_BYTES) + "\n", false, &text);
        assert!(cut.len() < MOST_BYTES + 200);
        let (e, failed) = within_bounds(long, false, json);
        assert!(failed && e.contains("over the most"), "{e}");
    }

    #[test]
    fn what_is_not_a_request_is_answered_and_the_next_read() {
        let all = exchange(b"\xFF\n5\n[]\n{}\n{\"result\":{}}\n{\"id\":1,\"method\":\"ping\"}\n");
        let codes: Vec<Option<i64>> = all.iter().map(|v| v["error"]["code"].as_i64()).collect();
        assert_eq!(
            codes,
            [Some(-32700), Some(-32600), Some(-32600), Some(-32600), None]
        );
        assert_eq!(all[4]["id"], 1);
    }
}
