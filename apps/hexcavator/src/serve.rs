//! `hexcavator serve`: hexcavator's commands, for an editor, from one process that
//! keeps what they read.
//!
//! Requests come on standard input and responses go to standard output,
//! one JSON object per line. A request is a command line, as hexcavator would be
//! given it:
//!
//! ```text
//! {"id": 1, "args": ["size", "-d", "symbols", "app.exe"]}
//! ```
//!
//! and its response is what the command printed and its exit code:
//!
//! ```text
//! {"id": 1, "code": 0, "stdout": "...", "stderr": ""}
//! ```
//!
//! or, for a request that isn't one, `{"id": ..., "error": "..."}`.
//!
//! A request whose answer isn't wanted any more is cancelled by its id:
//!
//! ```text
//! {"cancel": 1}
//! ```
//!
//! It ends at the next step of its work, and its answer is the error
//! `"cancelled"` (or what it is, if it was too late). The cancelling line
//! itself has no answer.
//!
//! A request with `"json": true` (for a command whose output is JSON, as
//! `-json` makes it) has that output in its response as a value, `"json":
//! {...}`, in place of `"stdout"`'s string, if it succeeded and its output
//! is JSON: the editor parses the response once, rather than the response
//! and then the string in it (megabytes of escaped quotes, twice).
//!
//! A command that would write a file (`-save`, `-xlsx`) does only for a
//! request with `"writes": true`: an editor asks of names that come from
//! files, and one that looks like an option is not to write anything.
//!
//! Requests run at once, each on its own thread (so many at most: the rest
//! wait their turn, and can be cancelled meanwhile), and are answered as
//! they finish, in any order. Each gets one answer, whatever is in it: a
//! line that isn't JSON, isn't text, or is too long, is answered with an
//! error, and the next is read (see [`turbonop_serve`]). What commands build
//! from a program (its model and symbols) is kept in memory, so that the
//! next command on it starts from there, until its files change (see
//! `turbonop_program::cache`). At the end of input, the requests asked by
//! then finish and are answered.

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use serde_json::Value;
use turbonop_explore::Session;
use turbonop_macho::SliceChoice;
use turbonop_serve::{Asked as Message, Cancellation, Failure, Limits, Output, Service, editor};

use crate::options::{Arguments, Outcome};

pub(crate) const ABOUT: &str = "\
Runs hexcavator's commands for an editor, keeping what they read from each
binary (its model and symbols) in memory for the next. Requests on standard
input, one JSON object per line: {\"id\": 1, \"args\": [\"size\",
\"app.exe\"]}. Responses on standard output, one per line, as each
finishes: {\"id\": 1, \"code\": 0, \"stdout\": \"...\", \"stderr\":
\"...\"}. With \"json\": true in the request, a command's JSON output is a
value in the response, \"json\": {...}, in place of the string \"stdout\".
{\"cancel\": 1} ends a request that isn't wanted any more. A command
writes a file only for a request with \"writes\": true.";

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    args.none()?;
    turbonop_program::cache::keep_in_memory(true);
    let output = Output::new(io::stdout());
    serve(io::stdin().lock(), &output, session.slice()).map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

/// Answers the requests read from `input` on `output`, then waits for the
/// last to be answered.
pub(crate) fn serve<W: Write + Send>(
    input: impl BufRead,
    output: &Output<W>,
    slice: SliceChoice,
) -> io::Result<()> {
    // (The default stack is as the command line's main thread may have:
    // commands recurse into what files hold, within bounds.)
    turbonop_serve::serve(input, output, &Commands { slice }, &Limits::default())
}

/// The commands, as requests ask for them.
struct Commands {
    slice: SliceChoice,
}

impl Service for Commands {
    type Request = Asked;

    fn read(&self, line: &[u8]) -> Message<Asked> {
        editor::read(line, |message| {
            let is = |name: &str| message.get(name).and_then(Value::as_bool) == Some(true);
            Ok(Asked {
                args: editor::arguments(message, &["serve", "mcp"])?,
                json: is("json"),
                writes: is("writes"),
            })
        })
    }

    fn run(&self, id: &Value, asked: Asked, cancellation: &Cancellation) -> Option<Vec<u8>> {
        let session = Session::new(self.slice).cancelled_by(cancellation.flag());
        Some(answer(id, &asked, &session))
    }

    fn failed(&self, id: &Value, why: &Failure) -> Option<Vec<u8>> {
        Some(editor::error(id, &why.to_string()))
    }
}

/// A command a request asks for.
struct Asked {
    args: Vec<String>,
    /// Whether its JSON output is wanted as a value.
    json: bool,
    /// Whether it may write a file.
    writes: bool,
}

/// Runs the command `asked` for, and its response to request `id`: a line of
/// JSON. (Written as it is made: a command's output can be hundreds of
/// megabytes, which a JSON value would copy and copy again.)
fn answer(id: &Value, asked: &Asked, session: &Session) -> Vec<u8> {
    let (code, out) = crate::out::capture(|| {
        std::panic::catch_unwind(|| crate::command(&asked.args, session, asked.writes))
            .unwrap_or_else(|_| {
                ereport!("hexcavator: internal error (a bug: please report it)");
                ExitCode::from(101)
            })
    });
    let code = code_of(code);
    if code > crate::options::NO && session.check().is_err() {
        return editor::error(id, &Failure::Cancelled.to_string());
    }
    let mut line = Vec::with_capacity(out.stdout.len() + out.stderr.len() + 64);
    line.extend_from_slice(b"{\"id\":");
    let _ = serde_json::to_writer(&mut line, id);
    line.extend_from_slice(format!(",\"code\":{code}").as_bytes());
    // JSON output, as a value: checked first (it goes into the line as it
    // is); its line breaks, between tokens only in valid JSON, as spaces.
    let as_value = asked.json
        && code <= crate::options::NO
        && serde_json::from_slice::<serde::de::IgnoredAny>(&out.stdout).is_ok();
    if as_value {
        line.extend_from_slice(b",\"json\":");
        line.extend(out.stdout.iter().map(|&b| match b {
            b'\n' | b'\r' => b' ',
            b => b,
        }));
        line.extend_from_slice(b",\"stdout\":\"\"");
    } else {
        line.extend_from_slice(b",\"stdout\":");
        let _ = serde_json::to_writer(&mut line, &String::from_utf8_lossy(&out.stdout));
    }
    line.extend_from_slice(b",\"stderr\":");
    let _ = serde_json::to_writer(&mut line, &String::from_utf8_lossy(&out.stderr));
    line.push(b'}');
    line
}

/// `code` as a number. (An exit code says only whether it equals another.)
fn code_of(code: ExitCode) -> u8 {
    (0..=u8::MAX)
        .find(|&n| ExitCode::from(n) == code)
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn exchange(input: &str, slice: SliceChoice) -> Vec<Value> {
        let out = Output::new(Vec::new());
        serve(input.as_bytes(), &out, slice).unwrap();
        let mut all: Vec<Value> = String::from_utf8(out.into_inner())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        // (Answered as they finish: put them in order.)
        all.sort_by_key(|v| v["id"].as_i64().unwrap_or(-1));
        all
    }

    #[test]
    fn commands_answer_with_their_output_and_code() {
        let slice = SliceChoice::Host;
        let all = exchange(
            concat!(
                "{\"id\": 1, \"args\": [\"version\"]}\n",
                "\n",
                "{\"id\": 2, \"args\": [\"nonesuch\"]}\n",
            ),
            slice,
        );
        assert_eq!(all.len(), 2);
        assert_eq!(all[0]["code"], 0);
        assert_eq!(
            all[0]["stdout"],
            format!("hexcavator {}\n", env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(all[0]["stderr"], "");
        assert_eq!(all[1]["code"], 2);
        assert_eq!(all[1]["stdout"], "");
        assert!(
            all[1]["stderr"]
                .as_str()
                .unwrap()
                .starts_with("hexcavator: unknown command 'nonesuch'")
        );
    }

    #[test]
    fn requests_that_are_not_are_errors() {
        let slice = SliceChoice::Host;
        let all = exchange(
            concat!(
                "not json\n",
                "{\"id\": 3}\n",
                "{\"id\": 4, \"args\": [\"size\", 5]}\n",
                "{\"id\": 5, \"args\": [\"serve\"]}\n",
                "{\"id\": 6, \"args\": [\"mcp\"]}\n",
            ),
            slice,
        );
        assert_eq!(all.len(), 5);
        assert!(all[0]["id"].is_null());
        for (v, id) in all[1..].iter().zip(3..) {
            assert_eq!(v["id"], id);
            assert!(v["error"].is_string(), "{v}");
            assert!(v.get("code").is_none());
        }
    }

    #[test]
    fn a_line_that_is_not_text_does_not_end_the_session() {
        let mut input = b"{\"id\": \xFF}\n".to_vec();
        input.extend_from_slice(b"{\"id\": 1, \"args\": [\"version\"]}\n");
        let out = Output::new(Vec::new());
        serve(&input[..], &out, SliceChoice::Host).unwrap();
        let bytes = out.into_inner();
        let mut lines = bytes.split(|&b| b == b'\n');
        let mut next = || serde_json::from_slice::<Value>(lines.next().unwrap()).unwrap();
        assert!(next()["error"].is_string());
        assert_eq!(next()["code"], 0);
    }

    #[test]
    fn more_requests_than_run_at_once_are_all_answered() {
        let count = Limits::default().at_once as u64 * 5;
        let input: String = (0..count)
            .map(|i| format!("{{\"id\": {i}, \"args\": [\"version\"]}}\n"))
            .collect();
        let all = exchange(&input, SliceChoice::Host);
        assert!(all.iter().map(|v| v["id"].as_u64().unwrap()).eq(0..count));
    }

    #[test]
    fn a_cancelled_request_says_so() {
        let sessions = [Session::default(), Session::default()];
        sessions[1].canceller().cancel();
        let image = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../testdata/lines/lines.exe"
        );
        let asked = Asked {
            args: ["size", "--json", image].map(String::from).to_vec(),
            json: true,
            writes: false,
        };
        let line = answer(&json!(2), &asked, &sessions[1]);
        let v: Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(v, json!({ "id": 2, "error": "cancelled" }));
        let line = answer(&json!(1), &asked, &sessions[0]);
        let v: Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(v["code"], 0);
        // To cancel what isn't running does nothing, and has no answer.
        let input = "{\"cancel\": 7}\n{\"id\": 7, \"args\": [\"version\"]}\n";
        let all = exchange(input, SliceChoice::Host);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0]["code"], 0);
    }

    #[test]
    fn exit_codes_are_numbers() {
        assert_eq!(code_of(ExitCode::SUCCESS), 0);
        assert_eq!(code_of(ExitCode::FAILURE), 1);
        assert_eq!(code_of(ExitCode::from(2)), 2);
        assert_eq!(code_of(ExitCode::from(255)), 255);
    }
}
