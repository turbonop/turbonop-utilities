//! Requests in an editor's form.

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use turbonop_serve::{
    Asked, Cancellation, Failure, Limits, Line, Lines, Output, Service, editor, serve,
};

use crate::{Client, connect};

/// Its requests: `{"id", "do", ...}`.
#[derive(Default)]
struct Program {
    /// The gates that are open: `wait` ends when its own is.
    open: Mutex<HashSet<String>>,
    opened: Condvar,
    started: AtomicUsize,
}

impl Program {
    /// Waits until `count` requests have been started.
    fn started(&self, count: usize) {
        let since = Instant::now();
        while self.started.load(Ordering::Relaxed) < count {
            assert!(since.elapsed().as_secs() < 60, "never started");
            std::thread::yield_now();
        }
    }

    fn open(&self, gate: &str) {
        self.open.lock().unwrap().insert(gate.to_owned());
        self.opened.notify_all();
    }
}

impl Service for Program {
    type Request = Value;

    fn read(&self, line: &[u8]) -> Asked<Value> {
        assert!(!line.ends_with(b"panic in read"), "asked to");
        editor::read(line, |m| {
            m.get("do").map(|_| m.clone()).ok_or("no `do`".to_owned())
        })
    }

    fn run(&self, id: &Value, request: Value, cancellation: &Cancellation) -> Option<Vec<u8>> {
        self.started.fetch_add(1, Ordering::Relaxed);
        let answer = match request["do"].as_str() {
            Some("panic") => panic!("asked to"),
            Some("nothing") => return None,
            Some("until cancelled") => {
                let started = Instant::now();
                while !cancellation.is_cancelled() {
                    assert!(started.elapsed().as_secs() < 60, "never cancelled");
                    std::thread::yield_now();
                }
                "was cancelled"
            }
            Some("wait") => {
                let gate = request["gate"].as_str().unwrap();
                let open = self.open.lock().unwrap();
                let most = Duration::from_secs(60);
                let closed = |o: &mut HashSet<String>| !o.contains(gate);
                drop(self.opened.wait_timeout_while(open, most, closed).unwrap());
                "waited"
            }
            _ => "done",
        };
        Some(
            json!({ "id": id, "answer": answer })
                .to_string()
                .into_bytes(),
        )
    }

    fn failed(&self, id: &Value, why: &Failure) -> Option<Vec<u8>> {
        Some(editor::error(id, &why.to_string()))
    }
}

/// Runs `client` against a server of `limits`, which must then end well.
fn with(limits: &Limits, client: impl FnOnce(&mut Client, &Program)) {
    let program = Program::default();
    let (c, input, output) = connect();
    std::thread::scope(|s| {
        // (Dropped if a check fails: the server ends then too.)
        let mut c = c;
        s.spawn(|| {
            let output = Output::new(output);
            serve(input, &output, &program, limits).unwrap();
        });
        client(&mut c, &program);
        c.end();
        assert_eq!(c.rest(), [] as [Value; 0], "more than was asked for");
    });
}

fn at_once(at_once: usize) -> Limits {
    Limits {
        at_once,
        ..Limits::default()
    }
}

fn done(id: u64) -> Value {
    json!({ "id": id, "answer": "done" })
}

fn waited(id: u64) -> Value {
    json!({ "id": id, "answer": "waited" })
}

#[test]
fn requests_are_answered_as_they_finish() {
    with(&at_once(3), |c, program| {
        c.send(r#"{"id": 1, "do": "wait", "gate": "a"}"#);
        c.send(r#"{"id": 2, "do": "wait", "gate": "b"}"#);
        c.send(r#"{"id": 3, "do": "it"}"#);
        assert_eq!(c.next(), done(3));
        program.open("b");
        assert_eq!(c.next(), waited(2));
        c.nothing();
        program.open("a");
        assert_eq!(c.next(), waited(1));
    });
}

#[test]
fn one_at_a_time_they_are_answered_in_order() {
    with(&at_once(1), |c, program| {
        c.send(r#"{"id": 0, "do": "wait", "gate": "a"}"#);
        for id in 1..500 {
            c.send(&json!({ "id": id, "do": "it" }).to_string());
        }
        program.open("a");
        assert_eq!(c.next(), waited(0));
        for id in 1..500 {
            assert_eq!(c.next(), done(id));
        }
    });
}

#[test]
fn more_than_run_at_once_are_all_answered() {
    with(&at_once(4), |c, _| {
        for id in 0..2000 {
            c.send(&json!({ "id": id, "do": "it" }).to_string());
        }
        let mut ids: Vec<u64> = (0..2000)
            .map(|_| c.next()["id"].as_u64().unwrap())
            .collect();
        ids.sort_unstable();
        assert!(ids.into_iter().eq(0..2000));
    });
}

/// What Hexcavator's own did not do: while as many ran as may, it read no
/// more, so nothing could cancel them.
#[test]
fn a_cancellation_is_seen_however_many_are_before_it() {
    with(&at_once(2), |c, program| {
        c.send(r#"{"id": 1, "do": "until cancelled"}"#);
        c.send(r#"{"id": 2, "do": "until cancelled"}"#);
        program.started(2);
        for id in 3..100 {
            c.send(&json!({ "id": id, "do": "it" }).to_string());
        }
        // One that waits is answered now, and never runs.
        c.send(r#"{"cancel": 50}"#);
        assert_eq!(c.next(), json!({ "id": 50, "error": "cancelled" }));
        c.nothing();
        // One that isn't there: nothing.
        c.send(r#"{"cancel": 5000}"#);
        c.send(r#"{"cancel": 1}"#);
        assert_eq!(c.next(), json!({ "id": 1, "answer": "was cancelled" }));
        for id in (3..100).filter(|&id| id != 50) {
            assert_eq!(c.next(), done(id));
        }
        c.nothing();
        c.send(r#"{"cancel": 2}"#);
        assert_eq!(c.next(), json!({ "id": 2, "answer": "was cancelled" }));
    });
}

#[test]
fn every_request_of_an_id_is_cancelled() {
    with(&at_once(2), |c, _| {
        for _ in 0..3 {
            c.send(r#"{"id": "a", "do": "until cancelled"}"#);
        }
        c.send(r#"{"cancel": "a"}"#);
        let mut all = [c.next(), c.next(), c.next()].map(|v| v.to_string());
        all.sort();
        // (The two that ran, however they ended; and the one that waited.)
        let ran = json!({ "id": "a", "answer": "was cancelled" }).to_string();
        let waited = json!({ "id": "a", "error": "cancelled" }).to_string();
        assert!(all.iter().all(|a| *a == ran || *a == waited), "{all:?}");
        assert!(all.contains(&waited), "{all:?}");
    });
}

#[test]
fn what_is_not_a_request_is_answered_and_the_next_read() {
    with(&at_once(1), |c, _| {
        for (line, id) in [
            (&b"not json"[..], json!(null)),
            (b"{\"id\": \xFF}", json!(null)),
            (b"{\"id\": 3, \"do\": ", json!(null)),
            (b"5", json!(null)),
            (b"[]", json!(null)),
            (b"{}", json!(null)),
            (b"{\"id\": 4}", json!(4)),
            (b"{\"id\": 5} panic in read", json!(5)),
            (&[b'['; 100_000], json!(null)),
        ] {
            c.send_bytes(line);
            let v = c.next();
            assert_eq!(v["id"], id, "{v}");
            assert!(v["error"].is_string(), "{v}");
        }
        c.send("");
        c.send(" \t\r");
        c.send(r#"{"id": 6, "do": "nothing"}"#);
        c.send(r#"{"id": 7, "do": "it"}"#);
        assert_eq!(c.next(), done(7));
    });
}

#[test]
fn a_line_too_long_is_refused_by_its_id_and_the_next_read() {
    let limits = Limits {
        longest_line: 10_000,
        ..at_once(1)
    };
    with(&limits, |c, _| {
        let long = |id: &str, length: usize| {
            let start = format!("{{\"id\": {id}, \"do\": \"");
            let rest = length - start.len() - 2;
            format!("{start}{}\"}}", "x".repeat(rest))
        };
        c.send(&long("1", 10_000));
        assert_eq!(c.next(), done(1));
        for length in [10_001, 5_000_000] {
            c.send(&long("2", length));
            let v = c.next();
            assert_eq!(v["id"], 2);
            assert!(v["error"].as_str().unwrap().contains("10000 bytes"), "{v}");
        }
        c.send(r#"{"id": 3, "do": "it"}"#);
        assert_eq!(c.next(), done(3));
    });
}

/// A line of 64 MiB is read without being kept.
#[test]
fn a_huge_line_is_not_kept() {
    struct Endless(u64);
    impl std::io::Read for Endless {
        fn read(&mut self, to: &mut [u8]) -> std::io::Result<usize> {
            let n = to.len().min(usize::try_from(self.0).unwrap());
            to[..n].fill(b' ');
            self.0 -= n as u64;
            Ok(n)
        }
    }
    let input = std::io::BufReader::with_capacity(1 << 20, Endless(1 << 26));
    let mut lines = Lines::new(input, 100);
    match lines.next_line().unwrap() {
        Some(Line::TooLong(start)) => assert_eq!(start.len(), 4096),
        other => panic!("{other:?}"),
    }
    assert_eq!(lines.next_line().unwrap(), None);
}

#[test]
fn lines_are_what_they_are_however_they_are_read() {
    let input = b"\n one\r\n\n  \ntwo\nlonger than ten\nten bytes!\nlast";
    for buffer in 1..50 {
        let mut lines = Lines::new(std::io::BufReader::with_capacity(buffer, &input[..]), 10);
        let mut all = Vec::new();
        while let Some(line) = lines.next_line().unwrap() {
            all.push(match line {
                Line::Whole(l) => String::from_utf8(l.to_vec()).unwrap(),
                Line::TooLong(l) => format!("too long: {}", String::from_utf8_lossy(l)),
            });
        }
        let want = [
            " one\r",
            "two",
            "too long: longer than ten",
            "ten bytes!",
            "last",
        ];
        assert_eq!(all, want, "{buffer}");
    }
}

#[test]
fn a_request_that_panics_is_answered_and_the_next_run() {
    with(&at_once(1), |c, _| {
        for id in 1..4 {
            c.send(&json!({ "id": id, "do": "panic" }).to_string());
        }
        c.send(r#"{"id": 4, "do": "it"}"#);
        for id in 1..4 {
            let v = c.next();
            assert_eq!(v["id"], id);
            assert!(v["error"].as_str().unwrap().contains("a bug"), "{v}");
        }
        assert_eq!(c.next(), done(4));
    });
}

#[test]
fn at_the_end_of_input_what_was_asked_is_answered() {
    let program = Program::default();
    let (mut c, input, output) = connect();
    std::thread::scope(|s| {
        s.spawn(|| serve(input, &Output::new(output), &program, &at_once(2)).unwrap());
        for id in 0..10 {
            c.send(&json!({ "id": id, "do": "wait", "gate": "a" }).to_string());
        }
        c.end();
        c.nothing();
        program.open("a");
        let mut ids: Vec<_> = c.rest().iter().map(|v| v["id"].as_u64().unwrap()).collect();
        ids.sort_unstable();
        assert!(ids.into_iter().eq(0..10));
    });
}

#[test]
fn what_there_is_no_room_for_is_refused_and_the_rest_run() {
    let limits = Limits {
        waiting: 10_000,
        ..at_once(1)
    };
    with(&limits, |c, program| {
        c.send(r#"{"id": 0, "do": "wait", "gate": "a"}"#);
        program.started(1);
        for id in 1..=100 {
            c.send(&json!({ "id": id, "do": "it" }).to_string());
        }
        // (Those refused are answered while the first still runs.)
        let first = c.next();
        assert!(first["error"].as_str().unwrap().contains("too many"));
        let from = first["id"].as_u64().unwrap();
        assert!((30..40).contains(&from), "{from}");
        for id in from + 1..=100 {
            let v = c.next();
            assert_eq!(v["id"], id);
            assert!(v["error"].is_string(), "{v}");
        }
        program.open("a");
        assert_eq!(c.next(), waited(0));
        for id in 1..from {
            assert_eq!(c.next(), done(id));
        }
        // Room again.
        c.send(r#"{"id": 200, "do": "it"}"#);
        assert_eq!(c.next(), done(200));
    });
}

/// A client that is gone: what runs for it is cancelled, and the server
/// ends.
#[test]
fn output_nobody_reads_ends_it() {
    let program = Program::default();
    let (mut c, input, output) = connect();
    drop(std::mem::replace(&mut c.from, std::sync::mpsc::channel().1));
    std::thread::scope(|s| {
        let server = s.spawn(|| serve(input, &Output::new(output), &program, &at_once(2)));
        c.send(r#"{"id": 1, "do": "until cancelled"}"#);
        // (Answered at once: this can't be.)
        c.send("not json");
        c.send(r#"{"id": 2, "do": "it"}"#);
        let ended = server.join().unwrap();
        assert_eq!(ended.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    });
}
