//! turbonop-link: a PE/COFF linker that takes `link.exe`'s command line (see
//! `docs/turbonop-link.md`).

use turbonop_global_alloc as _;

// (The warm server is Windows's: its requests carry wide strings.)
#[cfg(windows)]
mod server;

use std::process::ExitCode;

use turbonop_linker::resolve::LinkError;
use turbonop_linker::{args, config, say};

/// A message of the link itself (`LINK : ...`), as link.exe writes it.
fn error(code: u32, warning: bool, message: String) -> String {
    LinkError {
        code,
        message,
        warning,
        source: None,
    }
    .line()
}

/// What `/HELP` (or `/?`, or no arguments) prints.
const USAGE: &str = "turbonop-link: a linker that takes link.exe's command line

usage: turbonop-link [options] [files] [@commandfile]
       turbonop-link /LIB [lib.exe's options and files]   (turbonop-lib.exe, beside turbonop-link)

Options are link.exe's (/OUT, /DLL, /DEBUG, /ENTRY, /SUBSYSTEM, /DEF,
/EXPORT, /MERGE, /SECTION, /OPT, /GUARD, ...); see docs/turbonop-link.md.
";

/// `/LIB` first, as link.exe takes it: the library manager, which is
/// turbonop-lib (beside turbonop-link) with the rest of the command line.
fn library_manager(rest: &[String]) -> i32 {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("turbonop-lib.exe")))
        .filter(|p| p.is_file());
    let Some(exe) = exe else {
        say(&error(
            0,
            false,
            "/LIB needs turbonop-lib.exe in turbonop-link's directory".to_owned(),
        ));
        return 1;
    };
    match std::process::Command::new(&exe).args(rest).status() {
        Ok(s) if s.success() => 0,
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            say(&error(
                0,
                false,
                format!("can't run {}: {e}", exe.display()),
            ));
            1
        }
    }
}

/// The link (or `/LIB`), and its exit code: of this process's arguments.
fn run() -> i32 {
    run_with(std::env::args().skip(1).collect(), &|name| {
        std::env::var(name).ok()
    })
}

/// The link (or `/LIB`) of `argv`, with `var`'s environment variables, and
/// its exit code.
fn run_with(argv: Vec<String>, var: &dyn Fn(&str) -> Option<String>) -> i32 {
    let option = |a: &str, name: &str| {
        a.strip_prefix(['/', '-'])
            .is_some_and(|o| o.eq_ignore_ascii_case(name))
    };
    if argv.first().is_some_and(|a| option(a, "lib")) {
        return library_manager(&argv[1..]);
    }
    if argv.is_empty() || argv.iter().any(|a| option(a, "help") || option(a, "?")) {
        turbonop_linker::say(USAGE);
        return 0;
    }
    let link = var("LINK");
    let link_after = var("_LINK_");
    let words = match args::command_line(argv, link.as_deref(), link_after.as_deref(), &|p| {
        std::fs::read(p)
    }) {
        Ok(w) => w,
        Err(e) => {
            say(&error(0, false, e.to_string()));
            return 1;
        }
    };
    let mut diags = Vec::new();
    let config = config::parse(&words, &mut diags);
    let mut failed = false;
    for d in &diags {
        match d {
            config::Diagnostic::Unknown(o) => {
                say(&error(
                    4044,
                    true,
                    format!("unrecognized option '{o}'; ignored"),
                ));
            }
            config::Diagnostic::NotYet(o) => {
                say(&error(0, false, format!("'{o}' is not supported yet")));
                failed = true;
            }
            config::Diagnostic::Ignored(_) => {}
            config::Diagnostic::Bad(m) => {
                say(&error(0, false, m.clone()));
                failed = true;
            }
        }
    }
    if failed {
        return 1;
    }
    if config.inputs.is_empty() {
        say(&error(0, false, "no input files".to_owned()));
        return 1;
    }
    let time = config.time;
    let outcome = turbonop_linker::link::link(config);
    // On the output, as link.exe writes them (`a.obj : error LNK2019: ...`).
    for d in &outcome.diagnostics {
        say(&d.line());
    }
    if time {
        for (name, t) in &outcome.times {
            turbonop_linker::tell(&format!(
                "turbonop-link: {name}: {:.3} ms",
                t.as_secs_f64() * 1000.0
            ));
        }
    }
    if outcome.written {
        return 0;
    }
    // A failed link's exit code is its fatal error's number, as link.exe's
    // is (1120, 1169, 1181...).
    outcome
        .diagnostics
        .iter()
        .rev()
        .find(|d| (1000..2000).contains(&d.code) && !d.warning)
        .map_or(1, |d| i32::try_from(d.code).unwrap_or(1))
}

/// Set for the process that does the link (see [`main`]).
const WORKER: &str = "TURBOLINK_WORKER";

/// What a worker writes last on its output and its error output: then its
/// exit code (no line of a link's output starts with this byte).
const DONE: &[u8] = b"\x01turbonop_link worker done ";

/// The link is done by a second turbonop-link, the worker, whose output this
/// one passes on; when the worker has written the link's files and said so,
/// this one exits with its exit code, while the system takes back the
/// worker's memory and mappings (for a large link, seconds of one thread
/// in the kernel). `TURBOLINK_IN_PROCESS` links in this process instead.
fn main() -> ExitCode {
    // A batch program: keep freed memory for reuse (see the function).
    turbonop_global_alloc::for_batch_work();
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some(server::SERVE) {
        server::serve(&run_with);
        return ExitCode::SUCCESS;
    }
    // (With TURBOLINK_SERVER, the link is the warm server's if there is one.)
    #[cfg(windows)]
    if std::env::var_os("TURBOLINK_SERVER").is_some()
        && std::env::var_os(WORKER).is_none()
        && let Some(code) = server::link_in_server()
    {
        std::process::exit(code);
    }
    if std::env::var_os(WORKER).is_some() {
        let code = run();
        // (The sign to the parent, last on each: its output is all written.)
        use std::io::Write;
        let mark = [DONE, code.to_string().as_bytes(), b"\n"].concat();
        let _ = std::io::stdout().lock().write_all(&mark);
        let _ = std::io::stdout().lock().flush();
        let _ = std::io::stderr().lock().write_all(&mark);
        let _ = std::io::stderr().lock().flush();
        std::process::exit(code);
    }
    if std::env::var_os("TURBOLINK_IN_PROCESS").is_none()
        && let Some(code) = in_worker()
    {
        std::process::exit(code);
    }
    std::process::exit(run());
}

/// Runs the link in a worker (this program again) and passes its output
/// on, line by line as it comes: its exit code once it has said it is
/// done, or when it ends without saying so (a crash), its exit status's.
/// `None` if the worker can't be started.
fn in_worker() -> Option<i32> {
    use std::io::{BufRead, Read, Write};
    let exe = std::env::current_exe().ok()?;
    let mut child = std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .env(WORKER, "1")
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let out = child.stdout.take()?;
    let err = child.stderr.take()?;
    // Each stream's lines passed on until the worker's sign: its code.
    fn relay(from: impl Read, to: &mut dyn Write) -> Option<i32> {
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
            let _ = to.write_all(&line);
            let _ = to.flush();
        }
    }
    let (a, b) = std::thread::scope(|scope| {
        let e = scope.spawn(|| relay(err, &mut std::io::stderr()));
        let o = relay(out, &mut std::io::stdout());
        (o, e.join().ok().flatten())
    });
    match (a, b) {
        (Some(code), Some(_)) => Some(code),
        // (It ended without saying it was done.)
        _ => Some(child.wait().ok()?.code().unwrap_or(1)),
    }
}
