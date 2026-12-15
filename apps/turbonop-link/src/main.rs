//! turbonop-link: a PE/COFF linker that takes `link.exe`'s command line (see
//! `docs/turbonop-link.md`).

use turbonop_global_alloc as _;

use std::process::ExitCode;

use turbonop_linker::command::{self, Host};
use turbonop_linker::say;

/// The words of the command line, or the exit code once the one that isn't
/// valid Unicode has been said.
fn command_line() -> Result<Vec<String>, i32> {
    std::env::args_os()
        .skip(1)
        .map(|a| {
            a.into_string().map_err(|a| {
                let refused = command::not_unicode("argument", &a);
                say(&refused.line());
                refused.exit_code()
            })
        })
        .collect()
}

/// The link (or `/LIB`) of `argv`, in this process: its exit code.
fn run(argv: Vec<String>) -> i32 {
    command::run(
        argv,
        &mut Host {
            variable: &|name| std::env::var_os(name),
            say: &mut say,
        },
    )
}

/// The first argument of the process that does the link (see [`main`]).
const WORKER: &str = "/TURBONOP:worker";

/// What a worker writes last on its output and its error output: then its
/// exit code (no line of a link's output starts with this byte).
const DONE: &[u8] = b"\x01turbonop_link worker done ";

/// The link is done by a second turbonop-link, the worker, whose output this
/// one passes on; when the worker has written the link's files and said so,
/// this one exits with its exit code, while the system takes back the
/// worker's memory and mappings (for a large link, seconds of one thread
/// in the kernel). `/TURBONOP:in-process` (on the command line, or in
/// `LINK` or `_LINK_`) links in this process instead.
fn main() -> ExitCode {
    // A batch program: keep freed memory for reuse (see the function).
    turbonop_global_alloc::for_batch_work();
    let _ = turbonop_linker::GIVE_BACK_FREED.set(turbonop_global_alloc::give_back_freed);
    let mut argv = match command_line() {
        Ok(argv) => argv,
        Err(code) => std::process::exit(code),
    };
    if argv.first().is_some_and(|a| a == WORKER) {
        argv.remove(0);
        let _ = turbonop_linker::LINK_IS_LONG.set(end_with_parent);
        // (Its notes on the output, in order with its messages.)
        turbonop_linker::TELL_ON_OUTPUT.store(true, std::sync::atomic::Ordering::Relaxed);
        let code = run(argv);
        // (The sign to the parent, last on each: its output is all written.)
        let mark = [DONE, code.to_string().as_bytes(), b"\n"].concat();
        turbonop_linker::inputs::exit_done(code, &mark);
    }
    if !in_process(&argv)
        && let Some(code) = in_worker()
    {
        std::process::exit(code);
    }
    std::process::exit(run(argv));
}

/// Ends this worker when its parent ends before it does (a build stopped):
/// the link would go on, and write over the next one's files. The parent
/// holds the other end of the worker's input, and writes nothing to it. (Not
/// from a link's beginning, but once it's known to take a while: a short one
/// is over before the next begins.)
fn end_with_parent() {
    static WATCH: std::sync::Once = std::sync::Once::new();
    WATCH.call_once(|| {
        // (Without a thread, the link goes on as if its parent did.)
        let _ = std::thread::Builder::new().spawn(|| {
            let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
            std::process::exit(1);
        });
    });
}

/// Whether `/TURBONOP:in-process` is asked for: on the command line, or in
/// `LINK` or `_LINK_` (not in a response file: it is read by the worker).
fn in_process(argv: &[String]) -> bool {
    let is = |w: &str| {
        w.trim_matches('"')
            .strip_prefix(['/', '-'])
            .is_some_and(|o| o.eq_ignore_ascii_case("turbonop:in-process"))
    };
    let env: Vec<String> = ["LINK", "_LINK_"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .collect();
    argv.iter().any(|a| is(a)) || env.iter().flat_map(|v| v.split_whitespace()).any(is)
}

/// Runs the link in a worker (this program again) and passes its output
/// on, line by line as it comes: its exit code once it has said it is
/// done, or when it ends without saying so (a crash), its exit status's.
/// `None` if the worker can't be started.
fn in_worker() -> Option<i32> {
    use std::io::{BufRead, Read, Write};
    // Each stream's lines passed on until the worker's sign: its code. (The
    // output's lines marked as the error output's go there: see
    // `TELL_ON_OUTPUT`.)
    fn relay(from: impl Read, to: &mut dyn Write, told: &mut dyn Write) -> Option<i32> {
        let mut from = std::io::BufReader::new(from);
        let mut line = Vec::new();
        loop {
            line.clear();
            match from.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => return None,
                Ok(_) => {}
            }
            if let Some(code) = line.strip_prefix(DONE) {
                return std::str::from_utf8(code).ok()?.trim().parse().ok();
            }
            if let Some(told_line) = line.strip_prefix(&[turbonop_linker::TOLD]) {
                let _ = told.write_all(told_line);
                let _ = told.flush();
                continue;
            }
            let _ = to.write_all(&line);
            let _ = to.flush();
        }
    }
    // (The errors' thread before the worker: without one, there is none.)
    let (errors_of, errors) = std::sync::mpsc::channel::<std::process::ChildStderr>();
    let relayed = std::thread::Builder::new()
        .spawn(move || {
            relay(
                errors.recv().ok()?,
                &mut std::io::stderr(),
                &mut std::io::stderr(),
            )
        })
        .ok()?;
    let exe = std::env::current_exe().ok()?;
    let mut child = std::process::Command::new(exe)
        .arg(WORKER)
        .args(std::env::args_os().skip(1))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    // (Held to the end: see [`end_with_parent`].)
    let _alive = child.stdin.take();
    let out = child.stdout.take()?;
    errors_of.send(child.stderr.take()?).ok()?;
    let a = relay(out, &mut std::io::stdout(), &mut std::io::stderr());
    let b = relayed.join().ok().flatten();
    match (a, b) {
        (Some(code), Some(_)) => Some(code),
        // (It ended without saying it was done.)
        _ => Some(child.wait().ok()?.code().unwrap_or(1)),
    }
}
