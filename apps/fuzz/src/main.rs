//! Hexcavator's fuzzer.
//!
//!     turbonop-fuzz list
//!     turbonop-fuzz run <target>... [-seconds N] [-batches N] [-seed S] [-batch N] [-timeout S]
//!     turbonop-fuzz replay <target> <file>
//!     turbonop-fuzz minimize <target> <file>
//!
//! A run's seed (`-seed`, or one of its own, which it prints) and a batch's
//! number make the batch's mutations: blind, with a seed and a count of
//! batches (`-batches`), a run tries the same inputs every time.
//!
//! `run` mutates the corpus's inputs (the repository's `testdata`, each file
//! seeding the targets that read its kind) and runs each in a child process,
//! in batches. A finding is an input that makes the child panic, overflow
//! its stack, run longer than the timeout, or allocate more than its cap
//! (a counting allocator aborts it): each is saved under `fuzz-findings/`
//! with what happened, to `replay`.
//!
//! A child writes each input to a file before it runs it, so that the
//! supervisor has the one it died on. Built with coverage (see
//! `README.md`), a child keeps the inputs that reach new code: they join
//! its pool, and `fuzz-corpus/<target>/` for later runs.

#![allow(
    clippy::cast_possible_truncation,
    reason = "random bytes and indexes, truncated on purpose"
)]

use std::alloc::{GlobalAlloc, Layout};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use turbonop_fuzz::{Scratch, TARGETS, Target, target};

// ------------------------------------------------------------ allocation

/// The allocator every program has (mimalloc: see turbonop-global-alloc),
/// counting live bytes; past the cap it aborts the process (a finding: an
/// input that makes a parser ask for too much).
struct Counting;

#[cfg(not(target_family = "wasm"))]
static INNER: mimalloc::MiMalloc = mimalloc::MiMalloc;
// (WASI, where the fuzzer is only checked to build.)
#[cfg(target_family = "wasm")]
static INNER: std::alloc::System = std::alloc::System;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static CAP: AtomicUsize = AtomicUsize::new(usize::MAX);

/// The exit code of an allocation over the cap.
const OVER_CAP: i32 = 77;

#[allow(unsafe_code, reason = "a global allocator is unsafe to implement")]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        if live > CAP.load(Ordering::Relaxed) {
            over_cap(live, layout.size());
        }
        // SAFETY: the caller's contract is the inner allocator's.
        unsafe { INNER.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        if live > CAP.load(Ordering::Relaxed) {
            over_cap(live, layout.size());
        }
        // SAFETY: as above (memory the allocator zeroes, often already
        // zero from the system, rather than zeroed here again).
        unsafe { INNER.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: as above.
        unsafe { INNER.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        if new > layout.size() {
            let live = LIVE.fetch_add(new - layout.size(), Ordering::Relaxed) + new - layout.size();
            if live > CAP.load(Ordering::Relaxed) {
                over_cap(live, layout.size());
            }
        } else {
            LIVE.fetch_sub(layout.size() - new, Ordering::Relaxed);
        }
        // SAFETY: as above.
        unsafe { INNER.realloc(ptr, layout, new) }
    }
}

fn over_cap(live: usize, asked: usize) -> ! {
    // (No allocating here: write what is known and leave. The cap lifted
    // first: leaving runs threads' destructors, which allocate, and one over
    // the cap again would wait on standard error, which this one holds.)
    CAP.store(usize::MAX, Ordering::Relaxed);
    // (What was live, and asked for: whether this allocation is the big
    // one or the last of many. Written before the supervisor's message.)
    let _ = writeln!(
        std::io::stderr(),
        "over the cap: {live} bytes live, {asked} asked for"
    );
    // (Where, the cap lifted: a finding's first question.)
    let _ = writeln!(
        std::io::stderr(),
        "{}",
        std::backtrace::Backtrace::force_capture()
    );
    let _ = std::io::stderr().write_all(b"\x01over-cap\n");
    std::process::exit(OVER_CAP);
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

// ------------------------------------------------------------- mutations

/// A small, fast, deterministic generator (xorshift64*).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Below `n` (which must not be 0).
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Values that make parsers' arithmetic and loops go wrong.
const INTERESTING: &[u64] = &[
    0,
    1,
    2,
    0x7F,
    0x80,
    0xFF,
    0x100,
    0x7FFF,
    0x8000,
    0xFFFF,
    0x1_0000,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFFE,
    0xFFFF_FFFF,
    0x1000,
    0x1001,
    0x10_0000,
    u64::MAX,
];

/// A mutation of `base` (with `other`, another seed, to splice from).
fn mutate(base: &[u8], other: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut d = base.to_vec();
    let many = rng.below(4) == 0;
    let rounds = 1 + rng.below(if many { 16 } else { 4 });
    for _ in 0..rounds {
        if d.is_empty() {
            d.push(rng.next() as u8);
            continue;
        }
        let at = rng.below(d.len());
        match rng.below(10) {
            // A bit, a byte.
            0 => d[at] ^= 1 << rng.below(8),
            1 => d[at] = rng.next() as u8,
            // A field set to a value that makes trouble (1, 2, 4, or 8
            // bytes, either endianness).
            2 | 3 => {
                let width = [1usize, 2, 4, 8][rng.below(4)];
                let v = INTERESTING[rng.below(INTERESTING.len())];
                let v = if rng.below(2) == 0 {
                    v
                } else {
                    v.wrapping_neg()
                };
                let bytes = if rng.below(4) == 0 {
                    v.to_be_bytes()
                } else {
                    v.to_le_bytes()
                };
                let src = if rng.below(4) == 0 {
                    &bytes[8 - width..]
                } else {
                    &bytes[..width]
                };
                for (i, b) in src.iter().enumerate() {
                    if let Some(x) = d.get_mut(at + i) {
                        *x = *b;
                    }
                }
            }
            // A field near another nudged by a little.
            4 => {
                let delta = (rng.below(33) as i64 - 16) as i8;
                d[at] = d[at].wrapping_add_signed(delta);
            }
            // Bytes removed, repeated, or copied from elsewhere.
            5 => {
                let n = 1 + rng.below(64.min(d.len() - at));
                d.drain(at..at + n);
            }
            6 => {
                let n = 1 + rng.below(64.min(d.len() - at));
                let chunk = d[at..at + n].to_vec();
                let to = rng.below(d.len());
                d.splice(to..to, chunk);
            }
            7 => {
                let n = 1 + rng.below(64.min(d.len() - at));
                let from = rng.below(d.len() - n + 1);
                // (n fits from `at`: it is at most what is left there.)
                d.copy_within(from..from + n, at);
            }
            // Another seed's bytes spliced in.
            8 if !other.is_empty() => {
                let from = rng.below(other.len());
                let n = 1 + rng.below(256.min(other.len() - from));
                let end = (at + n).min(d.len());
                let chunk = &other[from..from + n];
                d.splice(at..end, chunk.iter().copied());
            }
            // Cut short.
            _ => d.truncate(at.max(1)),
        }
    }
    d
}

// ---------------------------------------------------------------- corpus

/// The repository's `testdata`, from here up.
fn testdata() -> Option<PathBuf> {
    let mut dir = std::env::current_dir().ok()?;
    loop {
        if dir.join("testdata").is_dir() {
            return Some(dir.join("testdata"));
        }
        if !dir.pop() {
            return None;
        }
    }
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            files(&p, out);
        } else {
            out.push(p);
        }
    }
}

/// Short inputs for the targets that read names or queries.
const QUERIES: &[&str] = &[
    "kind=function file>4k sort by file desc limit 20",
    "group by library",
    "name~'^std::' group by compiland limit 10",
    "section=.rdata static group by name sort by count desc",
    "(kind=data or kind=public) and not name~'x' select name, file",
];

/// Objects' directives: every option one can give that does something.
const DIRECTIVES: &[&str] = &[
    "/DEFAULTLIB:\"LIBCMT\" /DEFAULTLIB:\"OLDNAMES\" /nodefaultlib:x.lib /disallowlib:msvcrt",
    "/EXPORT:a_run /EXPORT:b=a_run,@3,NONAME,PRIVATE /export:c,DATA /EXPORT:d=other.e",
    "/INCLUDE:a_run /ALTERNATENAME:_x=a_run /alternatename:y=z /guardsym:a_run,S",
    "/FAILIFMISMATCH:\"_MSC_VER=1900\" /FAILIFMISMATCH:\"_MSC_VER=1800\"",
    "/merge:.CRT=.rdata /MERGE:.xdata=.text /SECTION:.data,RWS,ALIGN=64 /section:.text,!R",
    "/manifestdependency:\"type='win32' name='a' version='1.0.0.0'\" /EDITANDCONTINUE",
    "/ENTRY:a_run /SUBSYSTEM:CONSOLE,6.02 /STACK:0x200000,4096 /HEAP:1,2 /BASE:0x10000000",
    "/ALIGN:8192 /DLL /VERSION:3.4 /HOTPATCHCOMPATIBLE /INCREMENTAL /OUT:a /THROWINGNEW",
];

/// The target's seeds: the corpus's files it reads (whole, or, for those
/// that read names and queries, by line).
fn seeds(t: &Target) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    if let Some(dir) = testdata() {
        files(&dir, &mut all);
        // (And the module-definition files the import-library tests read.)
        if let Some(root) = dir.parent() {
            files(&root.join("tools/coff/archives/def"), &mut all);
        }
    }
    let by_line = matches!(t.name, "demangle" | "query");
    let mut out: Vec<Vec<u8>> = Vec::new();
    for p in all {
        let Ok(data) = std::fs::read(&p) else {
            continue;
        };
        if data.len() > (64 << 20) || !(t.seeds)(&p, &data) {
            continue;
        }
        if by_line {
            for line in data
                .split(|&b| b == b'\n')
                .filter(|l| (4..4096).contains(&l.len()))
            {
                // (Names: the words of the line that look mangled.)
                for word in line.split(u8::is_ascii_whitespace) {
                    if word.len() > 3
                        && (word.starts_with(b"?")
                            || word.starts_with(b"_Z")
                            || word.starts_with(b"_R")
                            || word.starts_with(b"$s")
                            || word.starts_with(b"_$s")
                            || word.starts_with(b"_T"))
                    {
                        out.push(word.to_vec());
                    }
                }
            }
        } else {
            out.push(data);
        }
    }
    if t.name == "query" {
        out.extend(QUERIES.iter().map(|q| q.as_bytes().to_vec()));
    }
    match t.name {
        "serve" => out.extend(turbonop_fuzz::requests::serve_seeds()),
        "mcp" => out.extend(turbonop_fuzz::requests::mcp_seeds()),
        _ => {}
    }
    if t.name == "link-relink" {
        // (Edits, eight bytes each: one to eight.)
        out.extend((1..=8u8).map(|n| (0..n * 8).map(|i| (i ^ n).wrapping_mul(151)).collect()));
    }
    if t.name == "link-directives" {
        out.extend(DIRECTIVES.iter().map(|d| d.as_bytes().to_vec()));
    }
    if t.name == "demangle" {
        // The Swift project's test names (testdata has few Swift binaries).
        for file in [
            include_str!("../../../crates/symbols/demangle/tests/data/swift-manglings.txt"),
            include_str!(
                "../../../crates/symbols/demangle/tests/data/swift-simplified-manglings.txt"
            ),
        ] {
            out.extend(
                file.lines()
                    .filter_map(|l| l.split_once(" ---> "))
                    .map(|(name, _)| name.as_bytes().to_vec()),
            );
        }
    }
    if out.is_empty() {
        out.push(b"seed".to_vec());
    }
    out.sort();
    out.dedup();
    out
}

// -------------------------------------------------------------- coverage

/// The process's own coverage counters, where it was built with
/// `-C instrument-coverage` and the `coverage` feature (LLVM's profiling
/// runtime keeps them; we read and reset them between inputs). Elsewhere,
/// none: fuzzing is blind.
#[cfg(feature = "coverage")]
#[allow(unsafe_code, reason = "the profiling runtime's counters are a C array")]
mod coverage {
    unsafe extern "C" {
        fn __llvm_profile_begin_counters() -> *mut u8;
        fn __llvm_profile_end_counters() -> *mut u8;
    }

    fn section() -> (*mut u8, usize) {
        // SAFETY: the runtime's counter section's bounds, live for the
        // process.
        unsafe {
            let begin = __llvm_profile_begin_counters();
            let end = __llvm_profile_end_counters();
            (begin, usize::try_from(end.offset_from(begin)).unwrap_or(0))
        }
    }

    /// How many counters there are.
    pub fn len() -> usize {
        section().1
    }

    /// Each counter's value (by its place), then zeroes it. (No reference
    /// to the counters is made: instrumented code writes them as it runs,
    /// so each is read and written through a raw pointer, once.)
    pub fn take_each(mut f: impl FnMut(usize, u8)) {
        let (begin, len) = section();
        for i in 0..len {
            // SAFETY: `i` is within the section.
            unsafe {
                let p = begin.add(i);
                f(i, p.read_volatile());
                p.write_volatile(0);
            }
        }
    }
}

#[cfg(not(feature = "coverage"))]
mod coverage {
    pub fn len() -> usize {
        0
    }

    pub fn take_each(_: impl FnMut(usize, u8)) {}
}

/// A counter's value as a bucket (AFL's: 1, 2, 3, 4-7, 8-15, 16-31,
/// 32-127, 128+), a bit.
fn bucket(v: u8) -> u8 {
    match v {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4..=7 => 8,
        8..=15 => 16,
        16..=31 => 32,
        32..=127 => 64,
        _ => 128,
    }
}

/// The buckets each counter has reached; and whether an input reached a
/// new one.
struct Seen(Vec<u8>);

impl Seen {
    fn new() -> Self {
        Self(vec![0; coverage::len()])
    }

    /// After an input: whether it reached anything new (and the counters
    /// zeroed for the next).
    fn take(&mut self) -> bool {
        let mut new = false;
        let seen = &mut self.0;
        coverage::take_each(|i, c| {
            let Some(seen) = seen.get_mut(i) else {
                return;
            };
            let b = bucket(c);
            if b & !*seen != 0 {
                *seen |= b;
                new = true;
            }
        });
        new
    }
}

// ----------------------------------------------------------------- child

/// The cap for an input: generous for what the input is (a parser may
/// build structures several times its size), and no more.
fn cap_for(len: usize) -> usize {
    (512 << 20) + len.saturating_mul(64)
}

/// Where a target's inputs that reached new code are kept.
fn corpus_dir(t: &Target) -> PathBuf {
    PathBuf::from("fuzz-corpus").join(t.name)
}

fn fingerprint(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

/// A child: `count` mutations of the pool (the target's seeds, and its
/// corpus), each written to `current` before it runs (so that if it kills
/// the child, the supervisor has it). With coverage, an input that reaches
/// new code joins the pool, and the corpus.
fn child(t: &Target, seed: u64, batch: u64, count: u64, current: &Path) -> ExitCode {
    let mut pool = seeds(t);
    let seeded = pool.len();
    let mut kept = Vec::new();
    files(&corpus_dir(t), &mut kept);
    pool.extend(kept.iter().filter_map(|p| std::fs::read(p).ok()));
    // (The run's seed and the batch's number: the same mutations each time.)
    let mut rng = Rng::new(seed ^ batch.wrapping_mul(0x1000_0000_01B3));
    let scratch = Scratch { dir: scratch_dir() };
    let mut seen = Seen::new();
    let Ok(mut sequence) = turbonop_fuzz::Sequence::create(&current.with_extension("seq")) else {
        return ExitCode::from(3);
    };
    // What the pool reaches already isn't new.
    // (Each written first too, as a mutation is: a seed can fail.)
    for data in pool.iter().take(4096) {
        if !turbonop_fuzz::record(current, data, turbonop_fuzz::RECORD_TRIES) || !sequence.add(data)
        {
            continue;
        }
        tell_input(data);
        run_one(t, data, &scratch);
        seen.take();
    }
    let mut err = std::io::stderr();
    let _ = std::fs::create_dir_all(corpus_dir(t));
    for i in 0..count {
        // Half the time from what was found (when there is some).
        let found = pool.len() - seeded;
        let base = if found > 0 && rng.below(2) == 0 {
            seeded + rng.below(found)
        } else {
            rng.below(pool.len())
        };
        let other = rng.below(pool.len());
        let data = mutate(&pool[base], &pool[other], &mut rng);
        if !turbonop_fuzz::record(current, &data, turbonop_fuzz::RECORD_TRIES)
            || !sequence.add(&data)
        {
            continue;
        }
        tell_input(&data);
        let _ = writeln!(err, "\x01@{i}");
        let _ = err.flush();
        run_one(t, &data, &scratch);
        if seen.take() {
            let _ = std::fs::write(
                corpus_dir(t).join(format!("{:016x}", fingerprint(&data))),
                &data,
            );
            let _ = writeln!(err, "\x01new");
            pool.push(data);
        }
    }
    let _ = std::fs::remove_dir_all(&scratch.dir);
    let _ = writeln!(err, "\x01done");
    ExitCode::SUCCESS
}

/// Tells the supervisor the fingerprint of the input about to run, which it
/// checks a finding's file against.
fn tell_input(data: &[u8]) {
    let mut err = std::io::stderr();
    let _ = writeln!(err, "\x01input {:016x}", fingerprint(data));
    let _ = err.flush();
}

fn scratch_dir() -> PathBuf {
    let dir = scratch_dir_of(std::process::id());
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// The scratch directory of the child `process`.
fn scratch_dir_of(process: u32) -> PathBuf {
    std::env::temp_dir().join(format!("turbonop-fuzz-{process:010}"))
}

/// Runs one input, under its allocation cap.
fn run_one(t: &Target, data: &[u8], scratch: &Scratch) {
    CAP.store(
        LIVE.load(Ordering::Relaxed) + cap_for(data.len()),
        Ordering::Relaxed,
    );
    (t.run)(data, scratch);
    CAP.store(usize::MAX, Ordering::Relaxed);
}

/// A child that runs the one file `path`.
fn child_file(t: &Target, path: &Path) -> ExitCode {
    let data = std::fs::read(path).unwrap_or_default();
    // (A sequence's inputs, in order, in this one process.)
    let inputs = if path.extension().is_some_and(|e| e == "seq") {
        turbonop_fuzz::sequence_inputs(&data)
    } else {
        vec![&data[..]]
    };
    let scratch = Scratch { dir: scratch_dir() };
    let mut err = std::io::stderr();
    for (i, input) in inputs.iter().enumerate() {
        let _ = writeln!(err, "\x01@{i}");
        let _ = err.flush();
        run_one(t, input, &scratch);
    }
    let _ = std::fs::remove_dir_all(&scratch.dir);
    let _ = writeln!(err, "\x01done");
    ExitCode::SUCCESS
}

// ------------------------------------------------------------ supervisor

struct Options {
    targets: Vec<&'static Target>,
    /// How long to run (by default, a minute; with `batches`, until they
    /// are done).
    seconds: Option<u64>,
    /// How many batches of each target to run (by default, until the
    /// time is up).
    batches: Option<u64>,
    /// The mutations' seed (by default, one of the run's own).
    seed: Option<u64>,
    batch: u64,
    timeout: Duration,
    jobs: usize,
}

/// What became of a child.
enum Outcome {
    /// It ran its inputs; this many reached new code.
    Done(u64),
    /// It died (or was killed) on an input, and why; and the fingerprint of
    /// that input, where the child told it.
    Finding(String, Option<u64>),
}

/// Runs a child with `args`, watching it: done, or why it died. Its
/// scratch directory is gone after (what it had mapped, or died on, it
/// couldn't remove).
fn supervise(exe: &Path, args: &[String], timeout: Duration) -> Outcome {
    let mut c = start(exe, args);
    let outcome = watch(&mut c, timeout);
    let _ = std::fs::remove_dir_all(scratch_dir_of(c.id()));
    outcome
}

fn start(exe: &Path, args: &[String]) -> Child {
    Command::new(exe)
        .args(args)
        // (The profiling runtime's file, where it writes its counters at
        // exit: none.)
        .env(
            "LLVM_PROFILE_FILE",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starting the child")
}

/// Watches the child `c` until it ends, or ends it.
fn watch(c: &mut Child, timeout: Duration) -> Outcome {
    let stderr = c.stderr.take().expect("the child's stderr");
    // Read progress on a thread; the supervisor watches the clock.
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut over_cap = false;
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            over_cap |= line.starts_with("over the cap: ");
            let message = match line.strip_prefix('\x01') {
                Some(m) => m.to_string(),
                // (Where it panicked.)
                None if line.contains("panicked at ") => line,
                // (Where it went over its cap: a backtrace's `12: a::b`.)
                None if over_cap => match line.trim_start().split_once(": turbonop_") {
                    Some((_, of)) if !of.starts_with("fuzz::") => format!("in turbonop_{of}"),
                    _ => continue,
                },
                None => continue,
            };
            if tx.send(message).is_err() {
                break;
            }
        }
    });
    let mut running = false;
    let mut over_cap = false;
    let mut over_cap_in: Vec<String> = Vec::new();
    let mut panicked_at = None;
    let mut new = 0;
    let mut input = None;
    let mut since = Instant::now();
    loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(m) => {
                if m.starts_with('@') {
                    running = true;
                    panicked_at = None;
                    since = Instant::now();
                } else if let Some(fp) = m.strip_prefix("input ") {
                    input = u64::from_str_radix(fp, 16).ok();
                } else if m == "new" {
                    new += 1;
                } else if m == "over-cap" {
                    over_cap = true;
                } else if let Some(function) = m.strip_prefix("in ") {
                    over_cap_in.push(function.to_string());
                } else if let Some((_, at)) = m.split_once("panicked at ") {
                    // (The first: a link's panic is caught, and reported
                    // by another.)
                    panicked_at.get_or_insert(at.trim_end_matches(':').to_string());
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                let status = c.wait().expect("waiting for the child");
                if status.success() {
                    return Outcome::Done(new);
                }
                let why = if over_cap || status.code() == Some(OVER_CAP) {
                    let mut why = "allocated more than its cap".to_string();
                    for function in over_cap_in.iter().take(5) {
                        why += &format!(", in {function}");
                    }
                    why
                } else {
                    match status.code() {
                        Some(101) => match panicked_at {
                            Some(at) => format!("panicked at {at}"),
                            None => "panicked".to_string(),
                        },
                        Some(c) if c as u32 == 0xC000_00FD => "overflowed its stack".to_string(),
                        Some(c) => format!("exited with {c:#x}"),
                        None => "was killed by a signal (a stack overflow, likely)".to_string(),
                    }
                };
                return Outcome::Finding(why, input);
            }
        }
        if running && since.elapsed() > timeout {
            let _ = c.kill();
            let _ = c.wait();
            return Outcome::Finding(format!("ran longer than {timeout:?}"), input);
        }
    }
}

fn save(t: &Target, data: &[u8], why: &str) -> PathBuf {
    let dir = PathBuf::from("fuzz-findings");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(format!("{}-{:016x}.bin", t.name, fingerprint(data)));
    let _ = std::fs::write(&path, data);
    let _ = std::fs::write(
        path.with_extension("txt"),
        format!(
            "target: {}\nwhat: {why}\nreplay: turbonop-fuzz replay {} {}\n\
             with the inputs its child ran before it: turbonop-fuzz replay {} {}\n",
            t.name,
            t.name,
            path.display(),
            t.name,
            path.with_extension("seq").display()
        ),
    );
    path
}

/// A target's totals.
#[derive(Default)]
struct Totals {
    batches: u64,
    new: u64,
    findings: u64,
}

fn run(o: &Options) -> ExitCode {
    let exe = std::env::current_exe().expect("this program's path");
    let seconds = match (o.seconds, o.batches) {
        (Some(s), _) => Some(s),
        (None, Some(_)) => None,
        (None, None) => Some(60),
    };
    let deadline = seconds.map(|s| Instant::now() + Duration::from_secs(s));
    let seed = o.seed.unwrap_or_else(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        nanos ^ u64::from(std::process::id()).rotate_left(32)
    });
    let totals: Vec<std::sync::Mutex<Totals>> = o
        .targets
        .iter()
        .map(|_| std::sync::Mutex::default())
        .collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let tmp = std::env::temp_dir();
    // Workers take the targets in turn, a child (batch) at a time.
    std::thread::scope(|s| {
        for _ in 0..o.jobs.max(1) {
            s.spawn(|| {
                while deadline.is_none_or(|d| Instant::now() < d) {
                    // The next target with batches to run (in turn), and
                    // its next batch's number; none: all done.
                    let claimed = (0..o.targets.len()).find_map(|_| {
                        let k = next.fetch_add(1, Ordering::Relaxed) % o.targets.len();
                        let mut tot = totals[k].lock().expect("the totals");
                        if o.batches.is_some_and(|n| tot.batches >= n) {
                            return None;
                        }
                        tot.batches += 1;
                        Some((k, tot.batches))
                    });
                    let Some((k, batch)) = claimed else {
                        break;
                    };
                    let t = o.targets[k];
                    let current = tmp.join(format!(
                        "turbonop-fuzz-current-{}-{k}-{batch}.bin",
                        std::process::id()
                    ));
                    let args = [
                        "child".to_string(),
                        t.name.to_string(),
                        seed.to_string(),
                        batch.to_string(),
                        o.batch.to_string(),
                        current.to_string_lossy().into_owned(),
                    ];
                    let sequence = current.with_extension("seq");
                    match supervise(&exe, &args, o.timeout) {
                        Outcome::Done(new) => totals[k].lock().expect("the totals").new += new,
                        Outcome::Finding(why, input) => {
                            let data = std::fs::read(&current).unwrap_or_default();
                            if input.is_some_and(|fp| fp != fingerprint(&data)) {
                                // (Not this input's file: saved, it would
                                // be a finding no one could replay.)
                                totals[k].lock().expect("the totals").findings += 1;
                                println!(
                                    "FINDING {}: {why}, on an input whose file is another's: not saved",
                                    t.name
                                );
                                let _ = std::fs::remove_file(&current);
                                let _ = std::fs::remove_file(&sequence);
                                continue;
                            }
                            let path = save(t, &data, &why);
                            // (With the inputs its child ran before it, for
                            // a finding that needs them: copied, as the
                            // findings can be on another volume.)
                            let _ = std::fs::copy(&sequence, path.with_extension("seq"));
                            totals[k].lock().expect("the totals").findings += 1;
                            println!(
                                "FINDING {}: {why} ({} bytes): {}",
                                t.name,
                                data.len(),
                                path.display()
                            );
                        }
                    }
                    let _ = std::fs::remove_file(&current);
                    let _ = std::fs::remove_file(&sequence);
                }
            });
        }
    });
    let mut findings = 0;
    for (k, t) in o.targets.iter().enumerate() {
        let tot = totals[k].lock().expect("the totals");
        let corpus = std::fs::read_dir(corpus_dir(t)).map_or(0, std::iter::Iterator::count);
        println!(
            "{:10} {:8} inputs, {:5} new ({corpus} in the corpus), {} findings",
            t.name,
            tot.batches * o.batch,
            tot.new,
            tot.findings
        );
        findings += tot.findings;
    }
    println!(
        "{findings} findings, seed {seed}{}",
        if cfg!(feature = "coverage") {
            ""
        } else {
            " (blind: built without coverage)"
        }
    );
    if findings > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn replay(t: &Target, path: &Path) -> ExitCode {
    let data = std::fs::read(path).expect("reading the input");
    // (As a child's is named, as long whatever the process's number: what is
    // linked there has the path in it, and so what is damaged of it moves.)
    let scratch = scratch_dir_of(std::process::id());
    let _ = std::fs::create_dir_all(&scratch);
    CAP.store(cap_for(data.len()), Ordering::Relaxed);
    let start = Instant::now();
    (t.run)(
        &data,
        &Scratch {
            dir: scratch.clone(),
        },
    );
    let _ = std::fs::remove_dir_all(&scratch);
    eprintln!("ok: {} in {:?}", path.display(), start.elapsed());
    ExitCode::SUCCESS
}

/// The input's first panic's location and message, its digits left out (a
/// finding's offsets and sizes change as it shrinks), for `minimize`.
static LAST_PANIC: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// What `data` makes `t` do, in this process (capped): the panic it makes
/// (where, and why, without digits), if it makes one.
fn panic_of(t: &Target, data: &[u8], scratch: &Scratch) -> Option<String> {
    *LAST_PANIC.lock().expect("the last panic") = None;
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_one(t, data, scratch)));
    CAP.store(usize::MAX, Ordering::Relaxed);
    r.is_err().then(|| {
        LAST_PANIC
            .lock()
            .expect("the last panic")
            .clone()
            .unwrap_or_default()
    })
}

/// Shrinks a finding that panics, keeping its panic (where, and why): ever
/// smaller spans of bytes removed, then zeroed, while it still panics so.
/// Each step that keeps it is saved to `<file>.min` at once (an input that
/// allocates past the cap ends the process, the steps before it kept).
fn minimize(t: &Target, path: &Path) -> ExitCode {
    let mut data = std::fs::read(path).expect("reading the input");
    let out = PathBuf::from(format!("{}.min", path.display()));
    std::panic::set_hook(Box::new(|info| {
        let payload = info.payload();
        let message = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("")
            .replace(char::is_numeric, "");
        let location = info.location().map(ToString::to_string).unwrap_or_default();
        // (The first of an input's: a link's is caught, and then reported.)
        LAST_PANIC
            .lock()
            .expect("the last panic")
            .get_or_insert(format!("{location}: {message}"));
    }));
    let scratch = Scratch { dir: scratch_dir() };
    let Some(want) = panic_of(t, &data, &scratch) else {
        eprintln!(
            "{}: doesn't panic in this process (replay it)",
            path.display()
        );
        return ExitCode::FAILURE;
    };
    eprintln!("panics at {want}");
    let start = Instant::now();
    let mut shrunk = true;
    while shrunk && start.elapsed() < Duration::from_secs(600) {
        shrunk = false;
        let mut chunk = data.len().div_ceil(2).max(1);
        loop {
            let mut at = 0;
            while at < data.len() {
                let mut candidate = data[..at].to_vec();
                candidate.extend_from_slice(&data[(at + chunk).min(data.len())..]);
                if panic_of(t, &candidate, &scratch).as_ref() == Some(&want) {
                    data = candidate;
                    shrunk = true;
                    let _ = std::fs::write(&out, &data);
                } else {
                    at += chunk;
                }
            }
            if chunk == 1 {
                break;
            }
            chunk = chunk.div_ceil(2);
        }
    }
    // Then as many bytes zero as can be.
    let mut chunk = data.len().div_ceil(2).max(1);
    loop {
        for at in (0..data.len()).step_by(chunk) {
            let end = (at + chunk).min(data.len());
            if data[at..end].iter().all(|&b| b == 0) {
                continue;
            }
            let mut candidate = data.clone();
            candidate[at..end].fill(0);
            if panic_of(t, &candidate, &scratch).as_ref() == Some(&want) {
                data = candidate;
            }
        }
        if chunk == 1 {
            break;
        }
        chunk = chunk.div_ceil(2);
    }
    let _ = std::fs::write(&out, &data);
    let _ = std::fs::remove_dir_all(&scratch.dir);
    eprintln!(
        "{} bytes, {} not zero: {}",
        data.len(),
        data.iter().filter(|&&b| b != 0).count(),
        out.display()
    );
    ExitCode::SUCCESS
}

/// Checks that the harness finds what it should: each way an input can go
/// wrong, run in a child as a fuzzed input would be.
fn selftest() -> ExitCode {
    let exe = std::env::current_exe().expect("this program's path");
    let dir = std::env::temp_dir().join(format!("turbonop-fuzz-selftest-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let mut ok = true;
    for (input, expect) in [
        ("P", "panicked"),
        ("S", "stack"),
        ("A", "cap"),
        ("L", "longer"),
        ("fine", ""),
    ] {
        let path = dir.join(input);
        let _ = std::fs::write(&path, input);
        let args = [
            "child-file".to_string(),
            "selftest".to_string(),
            path.to_string_lossy().into_owned(),
        ];
        // (Only the loop is timed: the others are told apart by how they
        // end, and a crash can take seconds to end on a CI runner, as its
        // core is dumped; they once overran 2 s, as nothing here does.)
        let timeout = Duration::from_secs(if input == "L" { 2 } else { 60 });
        let got = match supervise(&exe, &args, timeout) {
            Outcome::Done(_) => String::new(),
            Outcome::Finding(why, _) => why,
        };
        let pass = if expect.is_empty() {
            got.is_empty()
        } else {
            got.contains(expect)
        };
        println!(
            "{} {input:5} {}",
            if pass { "ok  " } else { "FAIL" },
            if got.is_empty() { "returned" } else { &got }
        );
        ok &= pass;
    }
    let _ = std::fs::remove_dir_all(&dir);
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

const USAGE: &str = "usage:
  turbonop-fuzz list
  turbonop-fuzz run <target>...|all [-seconds N] [-batches N] [-seed S] [-batch N] [-timeout S] [-jobs N]
  turbonop-fuzz replay <target> <file>       (in a capped, timed child; a .seq file's inputs in order)
  turbonop-fuzz replay-here <target> <file>  (in this process, capped: to debug)
  turbonop-fuzz minimize <target> <file>     (a panic's input shrunk: <file>.min)
  turbonop-fuzz selftest";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str);
    match arg(0) {
        Some("list") => {
            for t in TARGETS {
                println!("{:10} {}", t.name, t.about);
            }
            ExitCode::SUCCESS
        }
        Some("child") => {
            let (Some(t), Some(seed), Some(batch), Some(count), Some(current)) =
                (arg(1).and_then(target), arg(2), arg(3), arg(4), arg(5))
            else {
                return ExitCode::from(2);
            };
            child(
                t,
                seed.parse().unwrap_or(0),
                batch.parse().unwrap_or(0),
                count.parse().unwrap_or(0),
                Path::new(current),
            )
        }
        Some("child-file") => match (arg(1).and_then(target), arg(2)) {
            (Some(t), Some(p)) => child_file(t, Path::new(p)),
            _ => ExitCode::from(2),
        },
        Some(turbonop_fuzz::link::FIRST_LINK) => match arg(1) {
            Some(dir) => {
                turbonop_fuzz::link::link_program(Path::new(dir));
                ExitCode::SUCCESS
            }
            None => ExitCode::from(2),
        },
        Some("selftest") => selftest(),
        // In a supervised child: capped, and timed out (a finding can hang
        // or eat memory; never run one unguarded).
        Some("replay") => match (arg(1).and_then(target), arg(2)) {
            (Some(t), Some(p)) => {
                let exe = std::env::current_exe().expect("this program's path");
                let args = ["child-file".to_string(), t.name.to_string(), p.to_string()];
                let started = Instant::now();
                // (A sequence is thousands of inputs.)
                let seconds = if p.ends_with(".seq") { 3600 } else { 60 };
                match supervise(&exe, &args, Duration::from_secs(seconds)) {
                    Outcome::Done(_) => {
                        eprintln!("ok: {p} in {:?}", started.elapsed());
                        ExitCode::SUCCESS
                    }
                    Outcome::Finding(why, _) => {
                        eprintln!("{p}: {why}");
                        ExitCode::FAILURE
                    }
                }
            }
            _ => {
                eprintln!("{USAGE}");
                ExitCode::from(2)
            }
        },
        Some("minimize") => match (arg(1).and_then(target), arg(2)) {
            (Some(t), Some(p)) => minimize(t, Path::new(p)),
            _ => {
                eprintln!("{USAGE}");
                ExitCode::from(2)
            }
        },
        // In this process (to debug): still under the allocation cap.
        Some("replay-here") => match (arg(1).and_then(target), arg(2)) {
            (Some(t), Some(p)) => replay(t, Path::new(p)),
            _ => {
                eprintln!("{USAGE}");
                ExitCode::from(2)
            }
        },
        Some("run") => {
            let mut o = Options {
                targets: Vec::new(),
                seconds: None,
                batches: None,
                seed: None,
                batch: 2000,
                timeout: Duration::from_secs(20),
                jobs: std::thread::available_parallelism().map_or(4, |n| n.get() / 2),
            };
            let mut i = 1;
            while let Some(a) = arg(i) {
                let mut num = |what: &str| -> Option<u64> {
                    i += 1;
                    let v = arg(i).and_then(|v| v.parse().ok());
                    if v.is_none() {
                        eprintln!("{what} needs a number");
                    }
                    v
                };
                match a {
                    "-seconds" => o.seconds = num("-seconds").or(o.seconds),
                    "-batches" => o.batches = num("-batches").or(o.batches),
                    "-seed" => o.seed = num("-seed").or(o.seed),
                    "-batch" => o.batch = num("-batch").unwrap_or(o.batch).max(1),
                    "-timeout" => o.timeout = Duration::from_secs(num("-timeout").unwrap_or(20)),
                    "-jobs" => o.jobs = num("-jobs").unwrap_or(1) as usize,
                    "all" => o.targets.extend(TARGETS.iter()),
                    name => match target(name) {
                        Some(t) => o.targets.push(t),
                        None => {
                            eprintln!("no target named '{name}' (turbonop-fuzz list)");
                            return ExitCode::from(2);
                        }
                    },
                }
                i += 1;
            }
            if o.targets.is_empty() {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
            run(&o)
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
