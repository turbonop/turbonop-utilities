//! Requests, run at once and answered as they finish.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, BufRead, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{Builder, Scope};

use serde_json::Value;

use crate::lines::id_at_start;
use crate::{Line, Lines, Output};

/// What a program answers: how its messages are read, and its requests run.
pub trait Service: Sync {
    /// What a request asks, read from its line.
    type Request: Send;

    /// What `line` asks. (On the thread that reads: not for work.)
    fn read(&self, line: &[u8]) -> Asked<Self::Request>;

    /// Runs `request`, on a thread of its own: the line that answers `id`,
    /// if it is to have one. One that `cancellation` says isn't wanted any
    /// more may end early.
    fn run(
        &self,
        id: &Value,
        request: Self::Request,
        cancellation: &Cancellation,
    ) -> Option<Vec<u8>>;

    /// The line that answers `id`, whose request did not run or did not
    /// finish, if it is to have one.
    fn failed(&self, id: &Value, why: &Failure) -> Option<Vec<u8>>;
}

/// What a line of input asks.
#[derive(Debug)]
pub enum Asked<T> {
    /// A request, to be run.
    Run {
        /// What its answer is matched to it by.
        id: Value,
        /// What it asks.
        request: T,
    },
    /// That the requests of this id be cancelled.
    Cancel(Value),
    /// What is answered at once, by this line: what costs nothing, or isn't
    /// a request.
    Answer(Vec<u8>),
    /// Nothing that has an answer.
    Nothing,
}

/// Why a request has no answer of its own.
#[derive(Debug)]
#[non_exhaustive]
pub enum Failure {
    /// Its line is longer than is read (so many bytes).
    TooLong(usize),
    /// So much was waiting to be run that there was no room for it.
    TooMany,
    /// It was cancelled before its turn came.
    Cancelled,
    /// It panicked: a bug.
    Panicked,
    /// The system gave no thread to run it on.
    NoThread(io::Error),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong(longest) => write!(f, "a line of over {longest} bytes, the most read"),
            Self::TooMany => f.write_str("too many requests are waiting to be run"),
            Self::Cancelled => f.write_str("cancelled"),
            Self::Panicked => f.write_str("internal error (a bug: please report it)"),
            Self::NoThread(e) => write!(f, "no thread to run it on: {e}"),
        }
    }
}

impl std::error::Error for Failure {}

/// Whether a request's answer is still wanted.
#[derive(Clone, Debug, Default)]
pub struct Cancellation(Arc<AtomicBool>);

impl Cancellation {
    /// Whether the answer isn't wanted any more.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    /// Set once the answer isn't wanted any more: for work that knows
    /// nothing of this crate.
    pub fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0)
    }

    fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// How much a program does at once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most requests run at once (at least one). With one, each runs
    /// after the one before it has been answered.
    pub at_once: usize,
    /// The stack each runs on, in bytes.
    pub stack: usize,
    /// The longest line read, in bytes.
    pub longest_line: usize,
    /// The most bytes of requests kept waiting for their turn; those there
    /// is no room for are refused.
    pub waiting: usize,
}

impl Default for Limits {
    /// More requests at once than an editor asks at a time, and few enough
    /// that a flood of them doesn't make as many threads.
    fn default() -> Self {
        Self {
            at_once: 64,
            stack: 8 << 20,
            longest_line: 16 << 20,
            waiting: 64 << 20,
        }
    }
}

/// What a request that waits takes, besides its line.
const EACH: usize = 256;

/// A request that waits for its turn.
struct Waiting<T> {
    id: Value,
    request: T,
    /// Its share of [`Limits::waiting`].
    bytes: usize,
}

struct State<T> {
    waiting: VecDeque<Waiting<T>>,
    /// The sum of their [`Waiting::bytes`].
    waiting_bytes: usize,
    /// The threads that run them.
    threads: usize,
    /// Those that run now.
    running: Vec<(Value, Cancellation)>,
}

/// The requests that run and wait.
struct Requests<'a, S: Service, W: ?Sized> {
    service: &'a S,
    output: &'a Output<W>,
    limits: &'a Limits,
    state: Mutex<State<S::Request>>,
}

impl<S: Service, W: Write + Send + ?Sized> Requests<'_, S, W> {
    fn state(&self) -> MutexGuard<'_, State<S::Request>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers `id` with `why`.
    fn fail(&self, id: &Value, why: &Failure) {
        // (Its message isn't lost to a panic in making it: there is none.)
        if let Ok(Some(line)) = catch_unwind(AssertUnwindSafe(|| self.service.failed(id, why))) {
            self.output.send_line(line);
        }
    }

    /// Has `request`, of a line of `bytes`, run: now, if fewer than the most
    /// are; else in its turn.
    fn start<'scope>(
        &'scope self,
        scope: &'scope Scope<'scope, '_>,
        id: Value,
        request: S::Request,
        bytes: usize,
    ) {
        let bytes = bytes.saturating_add(EACH);
        let mut state = self.state();
        let is_full = state.waiting_bytes.saturating_add(bytes) > self.limits.waiting;
        if is_full && !state.waiting.is_empty() {
            drop(state);
            self.fail(&id, &Failure::TooMany);
            return;
        }
        state.waiting_bytes += bytes;
        state.waiting.push_back(Waiting { id, request, bytes });
        if state.threads >= self.limits.at_once.max(1) {
            return;
        }
        state.threads += 1;
        drop(state);
        let spawned = Builder::new()
            .name("request".into())
            .stack_size(self.limits.stack)
            .spawn_scoped(scope, || while self.run_next() {});
        let Err(e) = spawned else { return };
        // Those that run take it when they are done; if none does, nothing
        // would.
        let mut state = self.state();
        state.threads -= 1;
        let left = if state.threads == 0 {
            state.waiting_bytes = 0;
            std::mem::take(&mut state.waiting)
        } else {
            VecDeque::new()
        };
        drop(state);
        let why = Failure::NoThread(e);
        for w in left {
            self.fail(&w.id, &why);
        }
    }

    /// Runs the request whose turn it is; whether there was one. (If not,
    /// the thread that asked is no longer counted, and must end.)
    fn run_next(&self) -> bool {
        let cancellation = Cancellation::default();
        let (id, request) = {
            let mut state = self.state();
            let Some(next) = state.waiting.pop_front() else {
                state.threads -= 1;
                return false;
            };
            state.waiting_bytes -= next.bytes;
            state.running.push((next.id.clone(), cancellation.clone()));
            (next.id, next.request)
        };
        let ran = catch_unwind(AssertUnwindSafe(|| {
            self.service.run(&id, request, &cancellation)
        }));
        match ran {
            Ok(Some(line)) => self.output.send_line(line),
            Ok(None) => {}
            Err(_) => self.fail(&id, &Failure::Panicked),
        }
        // (By what cancels it: ids may repeat.)
        self.state()
            .running
            .retain(|(_, c)| !Arc::ptr_eq(&c.0, &cancellation.0));
        true
    }

    /// Cancels the requests `which` says of their ids: those that wait are
    /// answered so now.
    fn cancel(&self, which: impl Fn(&Value) -> bool) {
        let mut cancelled = Vec::new();
        {
            let mut state = self.state();
            for (_, c) in state.running.iter().filter(|(id, _)| which(id)) {
                c.cancel();
            }
            // (Rebuilt only if one of them is meant.)
            if state.waiting.iter().any(|w| which(&w.id)) {
                let (gone, left) = std::mem::take(&mut state.waiting)
                    .into_iter()
                    .partition::<VecDeque<_>, _>(|w| which(&w.id));
                state.waiting = left;
                state.waiting_bytes -= gone.iter().map(|w| w.bytes).sum::<usize>();
                cancelled.extend(gone.into_iter().map(|w| w.id));
            }
        }
        for id in cancelled {
            self.fail(&id, &Failure::Cancelled);
        }
    }
}

/// Answers the messages read from `input` on `output`, until the input ends;
/// then waits for the requests asked by then to be answered.
///
/// # Errors
///
/// If the input can't be read, or an answer can't be written: then nobody
/// is there to read them, and the requests that run are cancelled.
pub fn serve<S: Service, W: Write + Send + ?Sized>(
    input: impl BufRead,
    output: &Output<W>,
    service: &S,
    limits: &Limits,
) -> io::Result<()> {
    let requests = Requests {
        service,
        output,
        limits,
        state: Mutex::new(State {
            waiting: VecDeque::new(),
            waiting_bytes: 0,
            threads: 0,
            running: Vec::new(),
        }),
    };
    let mut lines = Lines::new(input, limits.longest_line);
    let read = std::thread::scope(|scope| {
        loop {
            let line = lines.next_line();
            if output.has_failed() {
                requests.cancel(|_| true);
                return Ok(());
            }
            let line = match line? {
                None => return Ok(()),
                Some(Line::Whole(line)) => line,
                Some(Line::TooLong(start)) => {
                    let why = Failure::TooLong(limits.longest_line);
                    requests.fail(&id_at_start(start), &why);
                    continue;
                }
            };
            match catch_unwind(AssertUnwindSafe(|| service.read(line))) {
                Ok(Asked::Run { id, request }) => requests.start(scope, id, request, line.len()),
                Ok(Asked::Cancel(id)) => requests.cancel(|i| *i == id),
                Ok(Asked::Answer(answer)) => output.send_line(answer),
                Ok(Asked::Nothing) => {}
                Err(_) => requests.fail(&id_at_start(line), &Failure::Panicked),
            }
        }
    });
    output.finish()?;
    read
}
