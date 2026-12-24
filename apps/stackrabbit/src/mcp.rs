//! `stackrabbit mcp`: a Model Context Protocol server on standard input
//! and output, for AI assistants and other MCP clients: tools to open
//! traces and ask them any of the session protocol's requests (the same
//! engine and answers the extension gets; see [`crate::serve`]).
//!
//! Messages are JSON-RPC 2.0, one per line (see [`turbonop_serve::mcp`]).
//! Calls run one after another, as they come: one may need the trace the one
//! before it opened. The tools:
//!
//! - `open_trace` `{path, symbols?}`: opens a trace (from its saved index,
//!   when there is one); with `symbols`, downloads the PDBs its stacks need
//!   first (telling the client how that goes, if it asked to hear). Answers
//!   its `trace` number and summary.
//! - `query` `{trace, method, params?}`: one request of the protocol.
//! - `close_trace` `{trace}`.
//! - `protocol`: the protocol's reference (its requests and answers).
//!
//! What a tool answers is what the trace holds (process names, paths,
//! ...): it goes to the client, which may send it elsewhere.

use std::io::{self, PipeReader, PipeWriter};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use serde_json::{Map, Value, json};
use turbonop_serve::Limits;
use turbonop_serve::mcp::{About, Answer, Call, Refusal, Tool, Tools};

use crate::protocol::{Frame, read_frame, write_frame};
use crate::serve::{Output, serve};

const USAGE: &str = "\
usage: stackrabbit mcp

A Model Context Protocol server on standard input and output (JSON-RPC, a
message a line): tools to open traces and query them, for AI assistants and
other MCP clients. Configure a client to run this command.";

const INSTRUCTIONS: &str = "\
Stackrabbit reads Windows performance traces (.etl): open one with open_trace, then ask it requests \
with query (protocol lists them).";

/// The session protocol's reference: `serve`'s module documentation.
fn reference() -> String {
    include_str!("serve.rs")
        .lines()
        .take_while(|l| l.starts_with("//!"))
        .map(|l| {
            l.strip_prefix("//! ")
                .unwrap_or(l.trim_start_matches("//!"))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Runs `stackrabbit mcp`.
pub fn run(args: &[String]) -> ExitCode {
    if !args.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    match serve_tools() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("stackrabbit mcp: {e}");
            ExitCode::FAILURE
        }
    }
}

fn serve_tools() -> io::Result<()> {
    let server = Server(Mutex::new(Session::start()?));
    let limits = Limits {
        at_once: 1,
        ..Limits::default()
    };
    let output = turbonop_serve::Output::new(io::stdout());
    let served = turbonop_serve::mcp::serve(io::stdin().lock(), &output, &server, &limits);
    server.session().stop();
    served
}

/// The tools, and the session they ask.
struct Server(Mutex<Session>);

impl Server {
    fn session(&self) -> std::sync::MutexGuard<'_, Session> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Tools for Server {
    fn about(&self) -> About<'_> {
        About {
            name: "stackrabbit",
            version: env!("CARGO_PKG_VERSION"),
            instructions: INSTRUCTIONS,
        }
    }

    fn tools(&self) -> Vec<Tool> {
        tools()
    }

    fn call(
        &self,
        name: &str,
        arguments: &Map<String, Value>,
        call: &Call<'_>,
    ) -> Result<Answer, Refusal> {
        let answer = self.session().call(name, arguments, call)?;
        Ok(match answer {
            Ok(Value::String(s)) => Answer::text(s),
            Ok(v) => Answer::text(v.to_string()),
            Err(e) => Answer::error(e),
        })
    }
}

/// A session of the protocol, in this process.
struct Session {
    to_session: Option<PipeWriter>,
    from_session: PipeReader,
    session: Option<JoinHandle<()>>,
    next: u64,
}

impl Session {
    /// Starts the session.
    fn start() -> io::Result<Self> {
        let (session_in, to_session) = io::pipe()?;
        let (from_session, session_out) = io::pipe()?;
        let out: Output = Arc::new(Mutex::new(session_out));
        let session = std::thread::spawn(move || {
            let _ = serve(session_in, &out);
        });
        Ok(Self {
            to_session: Some(to_session),
            from_session,
            session: Some(session),
            next: 1,
        })
    }

    /// Ends the session.
    fn stop(&mut self) {
        let _ = self.ask("shutdown", json!({}), &|_| {});
        self.to_session = None;
        if let Some(s) = self.session.take() {
            let _ = s.join();
        }
    }

    /// One request of the session: its answer (`Err`: its error). `heard`
    /// is given each notification that comes before it.
    fn ask(
        &mut self,
        method: &str,
        params: Value,
        heard: &dyn Fn(&Value),
    ) -> Result<Value, String> {
        let id = self.next;
        self.next += 1;
        let to = self.to_session.as_mut().ok_or("the session has ended")?;
        write_frame(
            to,
            &Frame::new(json!({"id": id, "method": method, "params": params})),
        )
        .map_err(|e| e.to_string())?;
        // (Notifications, and nothing else, come between.)
        loop {
            let frame = read_frame(&mut self.from_session)
                .map_err(|e| e.to_string())?
                .ok_or("the session has ended")?;
            if frame.header.get("id").and_then(Value::as_u64) != Some(id) {
                heard(&frame.header);
                continue;
            }
            if let Some(e) = frame.header.get("error") {
                return Err(e.as_str().map_or_else(|| e.to_string(), str::to_string));
            }
            return Ok(frame.header.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    /// A tool's answer (`Err`: what went wrong in it).
    fn call(
        &mut self,
        name: &str,
        args: &Map<String, Value>,
        call: &Call<'_>,
    ) -> Result<Result<Value, String>, Refusal> {
        Ok(match name {
            "open_trace" => self.open(args, call),
            "query" => (|| {
                let trace = args
                    .get("trace")
                    .and_then(Value::as_u64)
                    .ok_or("trace: expected a number")?;
                let method = args
                    .get("method")
                    .and_then(Value::as_str)
                    .ok_or("method: expected a name")?;
                if matches!(method, "open" | "close" | "shutdown" | "hello") {
                    return Err(format!("{method}: use open_trace or close_trace"));
                }
                let mut p = match args.get("params") {
                    None | Some(Value::Null) => json!({}),
                    Some(Value::Object(o)) => Value::Object(o.clone()),
                    // (Some clients send objects as JSON text.)
                    Some(Value::String(s)) => serde_json::from_str(s)
                        .ok()
                        .filter(Value::is_object)
                        .ok_or("params: expected an object")?,
                    Some(_) => return Err("params: expected an object".to_string()),
                };
                p["trace"] = json!(trace);
                self.ask(method, p, &|_| {})
            })(),
            "close_trace" => match args.get("trace").and_then(Value::as_u64) {
                Some(t) => self.ask("close", json!({"trace": t}), &|_| {}),
                None => Err("trace: expected a number".to_string()),
            },
            "protocol" => Ok(Value::String(reference())),
            _ => return Err(Refusal::UnknownTool),
        })
    }

    /// `open_trace`: the trace opened (and with `symbols`, its PDBs).
    fn open(&mut self, args: &Map<String, Value>, call: &Call<'_>) -> Result<Value, String> {
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .ok_or("path: expected a trace's path")?;
        let symbols = args
            .get("symbols")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let opened = self.ask(
            "open",
            json!({"path": path, "useIndex": true, "downloadSymbols": symbols}),
            &|_| {},
        )?;
        let trace = opened.get("trace").cloned().unwrap_or(Value::Null);
        if symbols && !call.cancellation.is_cancelled() {
            let wait = json!({"trace": trace, "wait": true});
            self.ask("symbols", wait, &|note| downloaded(note, call))?;
        }
        // (Nobody would hear its number, and so close it.)
        if call.cancellation.is_cancelled() {
            self.ask("close", json!({"trace": trace}), &|_| {})?;
        }
        Ok(json!({"trace": trace, "summary": opened.get("summary")}))
    }
}

/// Tells `call`'s client how the download of a trace's PDBs goes, if that is
/// what the session's `note` says.
fn downloaded(note: &Value, call: &Call<'_>) {
    let params = &note["params"];
    let count = |name: &str| params[name].as_u64();
    let (Some(wanted), Some(cached), Some(downloaded), Some(missing)) = (
        count("wanted"),
        count("cached"),
        count("downloaded"),
        count("missing"),
    ) else {
        return;
    };
    let done = cached + downloaded + missing;
    let said = format!("{done} of {wanted} PDBs looked for, {downloaded} downloaded");
    call.progress(done, Some(wanted), &said);
}

/// The tools, as a client is told of them.
fn tools() -> Vec<Tool> {
    let tool = |name: &str, description: &str, is_read_only: bool, schema: Value| Tool {
        name: name.to_string(),
        description: description.to_string(),
        schema,
        is_read_only,
    };
    vec![
        // (It saves the trace's index beside it.)
        tool(
            "open_trace",
            "Open a Windows performance trace (.etl). Answers its trace number (for query) and a \
                summary: duration, processors, processes, threads, samples, events lost.",
            false,
            json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "The trace file's path."},
                    "symbols": {"type": "boolean", "description": "Download the PDBs its stacks \
                        need first, so functions are named (slower the first time)."},
                },
                "required": ["path"],
            }),
        ),
        tool(
            "query",
            "Ask an open trace one request: e.g. processes, threads, functions (hot functions), \
                graph, tree.create, events (event kinds), events.list, disk, fileio, dpc, \
                registry, hardfaults, vmem, heap, pool, memory, regions. Time ranges are \
                [startNs, endNs] from the trace's start. The protocol tool has every request's \
                parameters and answer.",
            true,
            json!({
                "type": "object",
                "properties": {
                    "trace": {"type": "integer", "description": "From open_trace."},
                    "method": {"type": "string", "description": "The request, e.g. \"disk\"."},
                    "params": {"type": "object", "description": "Its parameters, e.g. \
                        {\"by\": \"file\", \"time\": [0, 5000000000]}."},
                },
                "required": ["trace", "method"],
            }),
        ),
        tool(
            "close_trace",
            "Close an open trace.",
            true,
            json!({
                "type": "object",
                "properties": {"trace": {"type": "integer"}},
                "required": ["trace"],
            }),
        ),
        tool(
            "protocol",
            "The reference for query: every request, its parameters and its answer.",
            true,
            json!({"type": "object", "properties": {}}),
        ),
    ]
}
