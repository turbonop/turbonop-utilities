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
//! Requests run at once, each on its own thread (so many at most: the next
//! waits for one to finish), and are answered as they finish (in any
//! order). Each gets one answer, whatever is in it: a line that isn't
//! JSON, or isn't text, is answered with an error, and the next is read. What commands build from a program (its model
//! and symbols) is kept in memory, so that the next command on it starts
//! from there, until its files change (see `turbonop_program::cache`).
//! At the end of input, the requests running finish and are answered.

use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};
use turbonop_explore::{Canceller, Session};
use turbonop_macho::SliceChoice;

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

/// The stack each request runs on: as the command line's main thread may
/// have (commands recurse into what files hold, within bounds).
const STACK: usize = 8 << 20;

/// The most requests run at once: more than an editor asks at a time, and
/// few enough that a flood of them doesn't make as many threads, each
/// building what it needs.
const AT_ONCE: usize = 64;

/// The requests that are running.
#[derive(Default)]
struct Running {
    /// Each one's id, and what cancels it.
    requests: Mutex<Vec<(Value, Canceller)>>,
    /// Told as each finishes.
    finished: Condvar,
}

impl Running {
    fn requests(&self) -> MutexGuard<'_, Vec<(Value, Canceller)>> {
        self.requests.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until fewer than [`AT_ONCE`] are running, and counts request
    /// `id`, run in `session`, as another: until what this returns is
    /// dropped.
    fn start(self: &Arc<Self>, id: Value, session: &Session) -> Started {
        let mut requests = self
            .finished
            .wait_while(self.requests(), |r| r.len() >= AT_ONCE)
            .unwrap_or_else(PoisonError::into_inner);
        let canceller = session.canceller();
        requests.push((id, canceller.clone()));
        Started {
            running: Arc::clone(self),
            canceller,
        }
    }

    /// Cancels request `id`, if it is running.
    fn cancel(&self, id: &Value) {
        for (_, canceller) in self.requests().iter().filter(|(i, _)| i == id) {
            canceller.cancel();
        }
    }

    /// Waits until none is running.
    fn wait(&self) {
        let _none = self
            .finished
            .wait_while(self.requests(), |r| !r.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// A request that is running (see [`Running::start`]).
struct Started {
    running: Arc<Running>,
    /// What cancels it, and no other (ids may repeat).
    canceller: Canceller,
}

impl Drop for Started {
    fn drop(&mut self) {
        self.running
            .requests()
            .retain(|(_, c)| !c.same(&self.canceller));
        self.running.finished.notify_all();
    }
}

/// Reads the next line of `input` that isn't blank into `line`: whether
/// there was one. (As bytes: one that isn't text is a request answered with
/// an error, not the end of the input.)
pub(crate) fn next_line(input: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<bool> {
    loop {
        line.clear();
        if input.read_until(b'\n', line)? == 0 {
            return Ok(false);
        }
        if !line.trim_ascii().is_empty() {
            return Ok(true);
        }
    }
}

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    args.none()?;
    turbonop_program::cache::keep_in_memory(true);
    let stdout = Arc::new(Mutex::new(io::stdout()));
    serve(io::stdin().lock(), &stdout, session.slice()).map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

/// Answers the requests read from `input` on `output`, then waits for the
/// last to be answered.
pub(crate) fn serve<W: Write + Send + 'static>(
    mut input: impl BufRead,
    output: &Arc<Mutex<W>>,
    slice: SliceChoice,
) -> io::Result<()> {
    let running = Arc::<Running>::default();
    let mut line = Vec::new();
    while next_line(&mut input, &mut line)? {
        let (id, asked) = match request(&line) {
            Ok(Line::Run { id, asked }) => (id, asked),
            Ok(Line::Cancel(id)) => {
                running.cancel(&id);
                continue;
            }
            Err((id, e)) => {
                send(output, &json!({ "id": id, "error": e }))?;
                continue;
            }
        };
        let session = Session::new(slice);
        let started = running.start(id.clone(), &session);
        let to = Arc::clone(output);
        let its = id.clone();
        let spawned = std::thread::Builder::new()
            .name("hexcavator serve".into())
            .stack_size(STACK)
            .spawn(move || {
                let _started = started;
                let _ = send_line(&to, answer(&id, &asked, &session));
            });
        if let Err(e) = spawned {
            let e = format!("no thread to run it on: {e}");
            send(output, &json!({ "id": its, "error": e }))?;
        }
    }
    running.wait();
    Ok(())
}

/// A line of input.
enum Line {
    /// A command to run.
    Run { id: Value, asked: Asked },
    /// The id of a request to cancel.
    Cancel(Value),
}

/// A command a request asks for.
struct Asked {
    args: Vec<String>,
    /// Whether its JSON output is wanted as a value.
    json: bool,
    /// Whether it may write a file.
    writes: bool,
}

/// What `line` asks for; or its id (if it has one) and what is wrong with
/// it.
fn request(line: &[u8]) -> Result<Line, (Value, String)> {
    let v: Value =
        serde_json::from_slice(line).map_err(|e| (Value::Null, format!("not JSON: {e}")))?;
    if let Some(id) = v.get("cancel") {
        return Ok(Line::Cancel(id.clone()));
    }
    let id = v.get("id").cloned().unwrap_or(Value::Null);
    let args = v
        .get("args")
        .and_then(Value::as_array)
        .and_then(|a| {
            a.iter()
                .map(|x| x.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| (id.clone(), "`args` must be an array of strings".to_owned()))?;
    match args.first().map(String::as_str) {
        Some(c @ ("serve" | "mcp")) => Err((id, format!("'{c}' is not a command to serve"))),
        _ => {
            let is = |name: &str| v.get(name).and_then(Value::as_bool) == Some(true);
            let asked = Asked {
                args,
                json: is("json"),
                writes: is("writes"),
            };
            Ok(Line::Run { id, asked })
        }
    }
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
        return format!("{}\n", json!({ "id": id, "error": "cancelled" })).into_bytes();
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
    line.extend_from_slice(b"}\n");
    line
}

/// `code` as a number. (An exit code says only whether it equals another.)
fn code_of(code: ExitCode) -> u8 {
    (0..=u8::MAX)
        .find(|&n| ExitCode::from(n) == code)
        .unwrap_or(1)
}

/// Writes `line` (a message and its newline), whole.
fn send_line<W: Write>(output: &Mutex<W>, line: Vec<u8>) -> io::Result<()> {
    let mut out = output.lock().unwrap_or_else(PoisonError::into_inner);
    out.write_all(&line)?;
    out.flush()
}

/// Writes `message`, a line, whole.
fn send<W: Write>(output: &Mutex<W>, message: &Value) -> io::Result<()> {
    let mut line = message.to_string();
    line.push('\n');
    let mut out = output.lock().unwrap_or_else(PoisonError::into_inner);
    out.write_all(line.as_bytes())?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(input: &str, slice: SliceChoice) -> Vec<Value> {
        let out = Arc::new(Mutex::new(Vec::new()));
        serve(input.as_bytes(), &out, slice).unwrap();
        let bytes = std::mem::take(&mut *out.lock().unwrap());
        let mut all: Vec<Value> = String::from_utf8(bytes)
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
        let slice = SliceChoice::Host;
        let mut input = b"{\"id\": \xFF}\n".to_vec();
        input.extend_from_slice(b"{\"id\": 1, \"args\": [\"version\"]}\n");
        let out = Arc::new(Mutex::new(Vec::new()));
        serve(&input[..], &out, slice).unwrap();
        let bytes = std::mem::take(&mut *out.lock().unwrap());
        let mut lines = bytes.split(|&b| b == b'\n');
        let mut next = || serde_json::from_slice::<Value>(lines.next().unwrap()).unwrap();
        assert!(next()["error"].is_string());
        assert_eq!(next()["code"], 0);
    }

    #[test]
    fn more_requests_than_run_at_once_are_all_answered() {
        let slice = SliceChoice::Host;
        let count = AT_ONCE as u64 * 5;
        let input: String = (0..count)
            .map(|i| format!("{{\"id\": {i}, \"args\": [\"version\"]}}\n"))
            .collect();
        let all = exchange(&input, slice);
        assert!(all.iter().map(|v| v["id"].as_u64().unwrap()).eq(0..count));
    }

    #[test]
    fn a_cancelled_request_says_so() {
        let running = Arc::<Running>::default();
        let sessions = [Session::default(), Session::default(), Session::default()];
        // (Two of one id: each ends alone, and both are cancelled.)
        let [a, b, c] =
            [(1, 0), (2, 1), (2, 2)].map(|(id, i)| running.start(json!(id), &sessions[i]));
        running.cancel(&json!(3));
        assert!(sessions.iter().all(|s| s.check().is_ok()));
        running.cancel(&json!(2));
        let cancelled = sessions.each_ref().map(|s| s.check().is_err());
        assert_eq!(cancelled, [false, true, true]);
        drop(b);
        assert_eq!(running.requests().len(), 2);
        drop((a, c));
        running.wait();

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
