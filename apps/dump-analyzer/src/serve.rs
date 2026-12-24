//! `dump-analyzer serve`: commands for an editor, from one process that
//! keeps each dump it opens.
//!
//! Requests come on standard input and answers go to standard output, one
//! JSON object per line. A request is a command line:
//!
//! ```text
//! {"id": 1, "args": ["stack", "crash.dmp", "-thread", "4"]}
//! ```
//!
//! and its answer is the command's JSON, `{"id": 1, "json": ...}`, or
//! `{"id": 1, "error": "..."}`. Requests run at once, each on its own
//! thread (so many at most), and are answered as they finish (in any
//! order). One that waits for its turn is cancelled by `{"cancel": 1}`
//! (see [`turbonop_serve`]). A dump is opened once, by the first request on
//! it; the rest share it.

use std::io;
use std::process::ExitCode;

use serde_json::{Value, json};
use turbonop_serve::{Asked, Cancellation, Failure, Limits, Output, Service, editor};
use turbonop_target::load::Hints;

/// How requests run, here and as an agent's (`mcp`): with the stack that
/// walking and naming a hostile dump's frames may take.
pub fn limits() -> Limits {
    Limits {
        stack: 16 << 20,
        ..Limits::default()
    }
}

pub fn run(hints: &Hints) -> ExitCode {
    let output = Output::new(io::stdout());
    let commands = Commands { hints };
    match turbonop_serve::serve(io::stdin().lock(), &output, &commands, &limits()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dump-analyzer serve: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The commands, as requests ask for them.
struct Commands<'a> {
    hints: &'a Hints,
}

impl Service for Commands<'_> {
    type Request = Vec<String>;

    fn read(&self, line: &[u8]) -> Asked<Vec<String>> {
        editor::read(line, |message| {
            editor::arguments(message, &["serve", "mcp"])
        })
    }

    fn run(&self, id: &Value, args: Vec<String>, _: &Cancellation) -> Option<Vec<u8>> {
        Some(match crate::command(&args, self.hints) {
            Ok(answer) => json!({ "id": id, "json": answer }).to_string().into_bytes(),
            Err(e) => editor::error(id, &e),
        })
    }

    fn failed(&self, id: &Value, why: &Failure) -> Option<Vec<u8>> {
        Some(editor::error(id, &why.to_string()))
    }
}
