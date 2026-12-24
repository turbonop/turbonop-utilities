//! `dump-analyzer mcp`: a Model Context Protocol server (JSON-RPC 2.0 over
//! standard input and output, one message per line), so that an agent can
//! triage a crash dump: its summary, stacks, locals, registers, memory,
//! code, modules, and rebuilt stacks. Each tool is a `dump-analyzer`
//! command; its answer is the command's JSON. (See [`turbonop_serve::mcp`].)

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use serde_json::{Map, Value, json};
use turbonop_serve::Output;
use turbonop_serve::mcp::{About, Answer, Call, Refusal, Tool, Tools};
use turbonop_target::load::Hints;

const INSTRUCTIONS: &str = "Dump Analyzer reads crash dumps (Windows, Linux, and macOS minidumps; Linux core files) without a debugger. Start with crash_summary (the exception and the frame it happened in), then stack (the exception's thread, or any thread's), then locals and registers of the frames that matter. Every value says where it came from; a frame found by a heuristic (the frame pointer chain, a stack scan) is 'likely', not certain, and a variable that can't be read says why. reconstruct rebuilds probable stacks from a corrupt stack's memory.";

/// The tools, each with its arguments' schema.
fn tools() -> Vec<Tool> {
    let dump = json!({ "type": "string", "description": "The dump's path." });
    let thread = json!({ "type": "integer", "description": "The thread's ID (else the exception's thread)." });
    let frame =
        json!({ "type": "integer", "description": "The frame's index (0 is the innermost)." });
    let tool = |name: &str, description: &str, props: Value, required: &[&str]| Tool {
        name: name.to_string(),
        description: description.to_string(),
        schema: json!({ "type": "object", "properties": props, "required": required }),
        is_read_only: true,
    };
    vec![
        tool(
            "crash_summary",
            "The dump's exception, the frame it happened in, and how many of its modules' files were found.",
            json!({ "dump": dump }),
            &["dump"],
        ),
        tool(
            "threads",
            "Every thread, and the frame it's in.",
            json!({ "dump": dump }),
            &["dump"],
        ),
        tool(
            "stack",
            "A thread's frames: each one's function, source line, inlined calls, and how it was found (certain or likely).",
            json!({ "dump": dump, "thread": thread }),
            &["dump"],
        ),
        tool(
            "locals",
            "A frame's parameters and locals, as their types say, or why each can't be read.",
            json!({ "dump": dump, "thread": thread, "frame": frame }),
            &["dump"],
        ),
        tool(
            "registers",
            "A frame's registers, each with where its value came from (or clobbered by a call).",
            json!({ "dump": dump, "thread": thread, "frame": frame }),
            &["dump"],
        ),
        tool(
            "memory",
            "Memory at an address, and where each byte came from (the dump, or a module's file).",
            json!({ "dump": dump, "address": { "type": "string" }, "length": { "type": "integer" } }),
            &["dump", "address"],
        ),
        tool(
            "disassembly",
            "A frame's code around its PC, the PC marked.",
            json!({ "dump": dump, "thread": thread, "frame": frame, "count": { "type": "integer" } }),
            &["dump"],
        ),
        tool(
            "modules",
            "Every module, and where its image and debug information were found or looked for.",
            json!({ "dump": dump }),
            &["dump"],
        ),
        tool(
            "reconstruct",
            "Probable stacks rebuilt from a thread's stack memory, for a stack the walk couldn't finish.",
            json!({ "dump": dump, "thread": thread }),
            &["dump"],
        ),
    ]
}

/// A tool call as a command line.
fn command_line(name: &str, a: &Map<String, Value>) -> Option<Vec<String>> {
    let dump = a.get("dump")?.as_str()?.to_string();
    let command = match name {
        "crash_summary" => "summary",
        "threads" | "stack" | "locals" | "registers" | "memory" | "modules" | "reconstruct" => name,
        "disassembly" => "disasm",
        _ => return None,
    };
    let mut args = vec![command.to_string(), dump];
    if command == "memory" {
        args.push(a.get("address")?.as_str()?.to_string());
        args.push(
            a.get("length")
                .and_then(Value::as_u64)
                .unwrap_or(64)
                .to_string(),
        );
    }
    for (key, flag) in [
        ("thread", "-thread"),
        ("frame", "-frame"),
        ("count", "-count"),
    ] {
        if let Some(v) = a.get(key).and_then(Value::as_u64) {
            args.push(flag.into());
            args.push(v.to_string());
        }
    }
    Some(args)
}

/// The commands, as tools.
struct Commands<'a> {
    hints: &'a Hints,
}

impl Tools for Commands<'_> {
    fn about(&self) -> About<'_> {
        About {
            name: "dump-analyzer",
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
        _: &Call<'_>,
    ) -> Result<Answer, Refusal> {
        let known = tools().into_iter().find(|t| t.name == name);
        let known = known.ok_or(Refusal::UnknownTool)?;
        let line = command_line(name, arguments).ok_or_else(|| {
            let needed = &known.schema["required"];
            Refusal::Arguments(format!(
                "'{name}' needs its arguments: {needed}, as strings"
            ))
        })?;
        Ok(match crate::command(&line, self.hints) {
            Ok(answer) => Answer {
                structured: Some(answer.clone()),
                ..Answer::text(serde_json::to_string_pretty(&answer).unwrap_or_default())
            },
            Err(e) => Answer::error(e),
        })
    }
}

/// Answers the messages read from `input` on `output`, until it ends.
///
/// # Errors
///
/// If the input can't be read, or an answer can't be written.
pub fn serve<W: Write + Send>(
    input: impl BufRead,
    output: &Output<W>,
    hints: &Hints,
) -> io::Result<()> {
    turbonop_serve::mcp::serve(input, output, &Commands { hints }, &crate::serve::limits())
}

pub fn run(hints: &Hints) -> ExitCode {
    match serve(io::stdin().lock(), &Output::new(io::stdout()), hints) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dump-analyzer mcp: {e}");
            ExitCode::FAILURE
        }
    }
}
