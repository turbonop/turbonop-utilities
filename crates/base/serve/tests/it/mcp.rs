//! The Model Context Protocol.

use std::time::Instant;

use serde_json::{Map, Value, json};
use turbonop_serve::mcp::{About, Answer, Call, Refusal, Tool, Tools, serve};
use turbonop_serve::{Limits, Output};

use crate::{Client, connect};

struct Echo;

impl Tools for Echo {
    fn about(&self) -> About<'_> {
        About {
            name: "echo",
            version: "1.2",
            instructions: "Say something.",
        }
    }

    fn tools(&self) -> Vec<Tool> {
        vec![Tool {
            name: "echo".into(),
            description: "What it is given.".into(),
            schema: json!({ "type": "object" }),
            is_read_only: true,
        }]
    }

    fn call(
        &self,
        name: &str,
        arguments: &Map<String, Value>,
        call: &Call<'_>,
    ) -> Result<Answer, Refusal> {
        match name {
            "echo" => Ok(Answer {
                structured: Some(Value::Object(arguments.clone())),
                ..Answer::text("echo")
            }),
            "list" => Ok(Answer {
                structured: Some(json!([1, 2])),
                ..Answer::text("[1, 2]")
            }),
            "fail" => Ok(Answer::error("it failed")),
            "refuse" => Err(Refusal::Arguments("`x` is needed".into())),
            "panic" => panic!("asked to"),
            "steps" => {
                for (done, total) in [(1, None), (1, None), (3, Some(4)), (2, Some(4))] {
                    call.progress(done, total, if done == 3 { "nearly" } else { "" });
                }
                Ok(Answer::text("done"))
            }
            "until cancelled" => {
                call.progress(1, None, "waiting");
                let started = Instant::now();
                while !call.cancellation.is_cancelled() {
                    assert!(started.elapsed().as_secs() < 60, "never cancelled");
                    std::thread::yield_now();
                }
                Ok(Answer::text("too late"))
            }
            _ => Err(Refusal::UnknownTool),
        }
    }
}

fn with(at_once: usize, client: impl FnOnce(&mut Client)) {
    let (c, input, output) = connect();
    std::thread::scope(|s| {
        // (Dropped if a check fails: the server ends then too.)
        let mut c = c;
        s.spawn(|| {
            let limits = Limits {
                at_once,
                longest_line: 100_000,
                ..Limits::default()
            };
            serve(input, &Output::new(output), &Echo, &limits).unwrap();
        });
        client(&mut c);
        c.end();
        assert_eq!(c.rest(), [] as [Value; 0], "more than was asked for");
    });
}

fn call(id: u64, tool: &str) -> String {
    let params = json!({ "name": tool, "arguments": { "a": 1 }, "_meta": { "progressToken": id } });
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params }).to_string()
}

#[test]
fn a_session() {
    with(1, |c| {
        c.send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}"#);
        assert_eq!(
            c.next(),
            json!({ "jsonrpc": "2.0", "id": 1, "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "echo", "version": "1.2" },
                "instructions": "Say something.",
            }})
        );
        // (A version it doesn't know: its newest.)
        c.send(r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#);
        assert_eq!(c.next()["result"]["protocolVersion"], "2025-06-18");
        c.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        c.send(r#"{"jsonrpc":"2.0","id":"three","method":"tools/list"}"#);
        assert_eq!(
            c.next(),
            json!({ "jsonrpc": "2.0", "id": "three", "result": { "tools": [{
                "name": "echo",
                "description": "What it is given.",
                "inputSchema": { "type": "object" },
                "annotations": { "readOnlyHint": true },
            }]}})
        );
        c.send(r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#);
        assert_eq!(c.next()["result"], json!({}));
        c.send(&call(5, "echo"));
        assert_eq!(
            c.next(),
            json!({ "jsonrpc": "2.0", "id": 5, "result": {
                "content": [{ "type": "text", "text": "echo" }],
                "isError": false,
                "structuredContent": { "a": 1 },
            }})
        );
        c.send(&call(6, "list"));
        assert_eq!(
            c.next()["result"]["structuredContent"],
            json!({ "result": [1, 2] })
        );
    });
}

#[test]
fn what_is_wrong_is_said() {
    with(1, |c| {
        for (line, id, code) in [
            ("not json", json!(null), -32700),
            ("5", json!(null), -32600),
            ("[]", json!(null), -32600),
            ("{}", json!(null), -32600),
            (r#"{"id":1}"#, json!(1), -32600),
            (r#"{"id":2,"method":"bogus"}"#, json!(2), -32601),
            (r#"{"id":3,"method":"tools/call"}"#, json!(3), -32602),
            (
                r#"{"id":4,"method":"tools/call","params":[]}"#,
                json!(4),
                -32602,
            ),
            (
                r#"{"id":5,"method":"tools/call","params":{"name":"echo","arguments":[]}}"#,
                json!(5),
                -32602,
            ),
            (&call(6, "nonesuch"), json!(6), -32602),
            (&call(7, "refuse"), json!(7), -32602),
            (&call(8, &"x".repeat(200_000)), json!(8), -32600),
        ] {
            c.send(line);
            let v = c.next();
            assert_eq!((&v["id"], &v["error"]["code"]), (&id, &json!(code)), "{v}");
            assert!(v["error"]["message"].is_string(), "{v}");
        }
        // What goes wrong in a tool is its answer.
        for (tool, text) in [("fail", "it failed"), ("panic", "internal error")] {
            c.send(&call(9, tool));
            let v = c.next();
            assert_eq!(v["result"]["isError"], true, "{v}");
            let said = v["result"]["content"][0]["text"].as_str().unwrap();
            assert!(said.starts_with(text), "{v}");
        }
        // Responses, and notifications it doesn't know: no answer.
        c.send(r#"{"result":{}}"#);
        c.send(r#"{"method":"notifications/nonesuch","params":{"requestId":1}}"#);
        c.send(r#"{"method":"notifications/cancelled"}"#);
    });
}

#[test]
fn progress_is_told_to_who_asked() {
    with(1, |c| {
        c.send(&call(1, "steps"));
        let progress = |done: u64| json!({ "progressToken": 1, "progress": done });
        let first = c.next();
        assert_eq!(first["method"], "notifications/progress");
        assert_eq!(first["params"], progress(1));
        let mut last = progress(3);
        last["total"] = json!(4);
        last["message"] = json!("nearly");
        assert_eq!(c.next()["params"], last);
        assert_eq!(c.next()["id"], 1);
        // No token: no progress.
        c.send(r#"{"id":2,"method":"tools/call","params":{"name":"steps"}}"#);
        assert_eq!(c.next()["id"], 2);
    });
}

#[test]
fn a_call_is_cancelled_while_as_many_run_as_may() {
    with(1, |c| {
        let cancel = |id: u64| {
            json!({ "method": "notifications/cancelled", "params": { "requestId": id } })
                .to_string()
        };
        c.send(&call(1, "until cancelled"));
        assert_eq!(c.next()["params"]["message"], "waiting");
        c.send(&call(2, "echo"));
        c.send(&call(3, "echo"));
        // The server itself still answers.
        c.send(r#"{"id":4,"method":"ping"}"#);
        assert_eq!(c.next()["id"], 4);
        c.send(&cancel(2));
        c.send(&cancel(1));
        // (Neither cancelled has an answer.)
        assert_eq!(c.next()["id"], 3);
    });
}
