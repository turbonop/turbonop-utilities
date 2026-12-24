//! The messages of an editor's extension: a request is an object with an
//! `id`, and its answer an object with the same one and either what was
//! asked for or an `error`.
//!
//! ```text
//! {"id": 1, "args": ["size", "app.exe"]}
//! {"id": 1, "error": "..."}
//! ```
//!
//! A request whose answer isn't wanted any more is cancelled by its id,
//! `{"cancel": 1}`: its answer is the error `"cancelled"` (or what it is, if
//! it was too late). The cancelling line has no answer.

use serde_json::{Value, json};

use crate::Asked;

/// What `line` asks, its request as `request` reads it from the message
/// (or says what is wrong with it).
pub fn read<T>(line: &[u8], request: impl FnOnce(&Value) -> Result<T, String>) -> Asked<T> {
    let message: Value = match serde_json::from_slice(line) {
        Ok(message) => message,
        Err(e) => return Asked::Answer(error(&Value::Null, &format!("not JSON: {e}"))),
    };
    if let Some(id) = message.get("cancel") {
        return Asked::Cancel(id.clone());
    }
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    match request(&message) {
        Ok(request) => Asked::Run { id, request },
        Err(e) => Asked::Answer(error(&id, &e)),
    }
}

/// The command line a message holds: its `args`, which must not name one of
/// `servers` (a program that answers requests runs no other).
///
/// # Errors
///
/// What is wrong with them.
pub fn arguments(message: &Value, servers: &[&str]) -> Result<Vec<String>, String> {
    let args = message
        .get("args")
        .and_then(Value::as_array)
        .and_then(|a| {
            a.iter()
                .map(|x| x.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or("`args` must be an array of strings")?;
    match args.first() {
        Some(command) if servers.contains(&command.as_str()) => {
            Err(format!("'{command}' is not a command to serve"))
        }
        _ => Ok(args),
    }
}

/// The answer to `id` that says what went wrong.
pub fn error(id: &Value, error: &str) -> Vec<u8> {
    json!({ "id": id, "error": error }).to_string().into_bytes()
}
