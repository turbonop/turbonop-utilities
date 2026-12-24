//! The Model Context Protocol, over standard input and output: JSON-RPC 2.0,
//! a message a line, for a program whose tools a model may call.
//!
//! What is asked of the server itself (`initialize`, `ping`, `tools/list`)
//! is answered at once, whatever runs. Calls of tools run at once, as many as
//! [`Limits`] says, and are answered as they finish; one is cancelled by the
//! client's `notifications/cancelled`, and then has no answer, as the
//! protocol asks. A call whose client gave a token for it can say how far it
//! is ([`Call::progress`]).

use std::io::{self, BufRead, Write};
use std::sync::{Mutex, PoisonError};

use serde_json::{Map, Value, json};

use crate::{Asked, Cancellation, Failure, Limits, Output, Service};

/// The protocol versions spoken, newest first.
const VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

// JSON-RPC's errors.
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL_ERROR: i64 = -32603;
/// (Of those left to a server: it can't take the request now.)
const BUSY: i64 = -32000;

/// What a server says of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct About<'a> {
    /// The program's name.
    pub name: &'a str,
    /// Its version.
    pub version: &'a str,
    /// What a model should know before it calls a tool.
    pub instructions: &'a str,
}

/// A tool, as a model is told of it.
#[derive(Clone, Debug, PartialEq)]
pub struct Tool {
    /// What it is called by.
    pub name: String,
    /// What it does.
    pub description: String,
    /// The JSON schema of its arguments, an object's.
    pub schema: Value,
    /// Whether it changes nothing.
    pub is_read_only: bool,
}

/// What a tool answers.
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    /// The answer, as a model reads it; or what went wrong.
    pub text: String,
    /// The same as a value, if it has one.
    pub structured: Option<Value>,
    /// Whether it is what went wrong.
    pub is_error: bool,
}

impl Answer {
    /// An answer in words.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            structured: None,
            is_error: false,
        }
    }

    /// What went wrong.
    pub fn error(error: impl Into<String>) -> Self {
        Self {
            is_error: true,
            ..Self::text(error)
        }
    }

    fn into_json(self) -> Value {
        let mut result = json!({
            "content": [{ "type": "text", "text": self.text }],
            "isError": self.is_error,
        });
        if let Some(value) = self.structured {
            // (The protocol has it an object.)
            result["structuredContent"] = if value.is_object() {
                value
            } else {
                json!({ "result": value })
            };
        }
        result
    }
}

/// Why a call isn't one of a tool there is. (What goes wrong in a tool is an
/// [`Answer::error`], which the model sees and can mend.)
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// There is no tool of that name.
    UnknownTool,
    /// Its arguments aren't what the tool takes: why.
    Arguments(String),
}

/// A program's tools.
pub trait Tools: Sync {
    /// What it says of itself.
    fn about(&self) -> About<'_>;

    /// Every tool.
    fn tools(&self) -> Vec<Tool>;

    /// What the tool `name` answers `arguments` with.
    ///
    /// # Errors
    ///
    /// If there is no such tool, or those aren't its arguments.
    fn call(
        &self,
        name: &str,
        arguments: &Map<String, Value>,
        call: &Call<'_>,
    ) -> Result<Answer, Refusal>;
}

/// A call of a tool, while it runs.
pub struct Call<'a> {
    /// Whether its answer is still wanted.
    pub cancellation: &'a Cancellation,
    progress: Option<Progress<'a>>,
}

/// Where a call says how far it is.
struct Progress<'a> {
    token: Value,
    send: &'a (dyn Fn(&Value) + Sync),
    /// How far it last said it was.
    last: Mutex<Option<u64>>,
}

impl Call<'_> {
    /// Says that `done` of `total` (if that is known) is done, if the client
    /// asked to hear of it. (Only what is further than the last: the
    /// protocol has it always increase.)
    pub fn progress(&self, done: u64, total: Option<u64>, message: &str) {
        let Some(progress) = &self.progress else {
            return;
        };
        let mut last = progress.last.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|last| done <= last) {
            return;
        }
        *last = Some(done);
        let mut params = json!({ "progressToken": progress.token, "progress": done });
        if let Some(total) = total {
            params["total"] = json!(total);
        }
        if !message.is_empty() {
            params["message"] = json!(message);
        }
        (progress.send)(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": params,
        }));
    }
}

/// Serves `tools` to the client that writes to `input`, answering on
/// `output`, until the input ends and what was asked is answered.
///
/// # Errors
///
/// If the input can't be read, or an answer can't be written.
pub fn serve<W: Write + Send + ?Sized>(
    input: impl BufRead,
    output: &Output<W>,
    tools: &impl Tools,
    limits: &Limits,
) -> io::Result<()> {
    let send = |message: &Value| output.send(message);
    let server = Server { tools, send: &send };
    crate::serve(input, output, &server, limits)
}

struct Server<'a, T> {
    tools: &'a T,
    send: &'a (dyn Fn(&Value) + Sync),
}

/// A call of a tool, to be run.
struct ToolCall {
    name: String,
    arguments: Map<String, Value>,
    /// What the client knows its progress by, if it wants to hear of it.
    token: Option<Value>,
}

fn error(id: &Value, code: i64, message: &str) -> Vec<u8> {
    line(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    }))
}

fn result(id: &Value, result: &Value) -> Vec<u8> {
    line(&json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

fn line(message: &Value) -> Vec<u8> {
    message.to_string().into_bytes()
}

impl<T: Tools> Server<'_, T> {
    fn initialized(&self, params: &Value) -> Value {
        let version = params["protocolVersion"]
            .as_str()
            .filter(|v| VERSIONS.contains(v))
            .unwrap_or(VERSIONS[0]);
        let about = self.tools.about();
        json!({
            "protocolVersion": version,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": about.name, "version": about.version },
            "instructions": about.instructions,
        })
    }

    fn listed(&self) -> Value {
        let listed = |t: Tool| {
            json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": t.schema,
                "annotations": { "readOnlyHint": t.is_read_only },
            })
        };
        let tools: Vec<Value> = self.tools.tools().into_iter().map(listed).collect();
        json!({ "tools": tools })
    }
}

impl<T: Tools> Service for Server<'_, T> {
    type Request = ToolCall;

    fn read(&self, line: &[u8]) -> Asked<ToolCall> {
        let mut message: Value = match serde_json::from_slice(line) {
            Ok(message) => message,
            Err(e) => {
                let e = format!("parse error: {e}");
                return Asked::Answer(error(&Value::Null, PARSE_ERROR, &e));
            }
        };
        if !message.is_object() {
            // (A batch too: only the protocol's version of 2025-03-26 has
            // them.)
            let e = "invalid request: a message is one JSON object";
            return Asked::Answer(error(&Value::Null, INVALID_REQUEST, e));
        }
        let id = message.get("id").cloned();
        let mut params = message
            .get_mut("params")
            .map(Value::take)
            .unwrap_or_default();
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            // A response, which needs no answer; or garbage.
            let is_response = message.get("result").or(message.get("error")).is_some();
            if id.is_none() && is_response {
                return Asked::Nothing;
            }
            let e = "invalid request: no `method`";
            return Asked::Answer(error(&id.unwrap_or_default(), INVALID_REQUEST, e));
        };
        let Some(id) = id else {
            // Notifications get no response.
            return match params.get_mut("requestId") {
                Some(id) if method == "notifications/cancelled" => Asked::Cancel(id.take()),
                _ => Asked::Nothing,
            };
        };
        Asked::Answer(match method {
            "initialize" => result(&id, &self.initialized(&params)),
            "ping" => result(&id, &json!({})),
            "tools/list" => result(&id, &self.listed()),
            "tools/call" => {
                let arguments = match params.get_mut("arguments").map(Value::take) {
                    Some(Value::Object(arguments)) => arguments,
                    None | Some(Value::Null) => Map::new(),
                    Some(_) => {
                        let e = "`arguments` must be an object";
                        return Asked::Answer(error(&id, INVALID_PARAMS, e));
                    }
                };
                let token = params["_meta"].get("progressToken").cloned();
                let request = ToolCall {
                    name: params["name"].as_str().unwrap_or("").to_owned(),
                    arguments,
                    token: token.filter(|t| t.is_string() || t.is_number()),
                };
                return Asked::Run { id, request };
            }
            other => error(&id, METHOD_NOT_FOUND, &format!("method not found: {other}")),
        })
    }

    fn run(&self, id: &Value, asked: ToolCall, cancellation: &Cancellation) -> Option<Vec<u8>> {
        let call = Call {
            cancellation,
            progress: asked.token.map(|token| Progress {
                token,
                send: self.send,
                last: Mutex::new(None),
            }),
        };
        let answer = self.tools.call(&asked.name, &asked.arguments, &call);
        (!cancellation.is_cancelled()).then(|| match answer {
            Ok(answer) => result(id, &answer.into_json()),
            Err(Refusal::UnknownTool) => error(
                id,
                INVALID_PARAMS,
                &format!("unknown tool '{}'", asked.name),
            ),
            Err(Refusal::Arguments(e)) => error(id, INVALID_PARAMS, &e),
        })
    }

    fn failed(&self, id: &Value, why: &Failure) -> Option<Vec<u8>> {
        let e = why.to_string();
        Some(match why {
            // (The protocol has no answer to what was cancelled.)
            Failure::Cancelled => return None,
            Failure::Panicked => result(id, &Answer::error(e).into_json()),
            Failure::TooLong(_) => error(id, INVALID_REQUEST, &e),
            Failure::TooMany => error(id, BUSY, &e),
            Failure::NoThread(_) => error(id, INTERNAL_ERROR, &e),
        })
    }
}
