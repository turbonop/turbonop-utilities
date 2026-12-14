//! The command line, from its words to the process's exit code: what
//! `turbonop-link` does with `link.exe`'s.

use std::ffi::{OsStr, OsString};

use crate::args::{self, Arg};
use crate::config;
use crate::diagnostic::Diagnostic;
use crate::link;

/// What `/HELP` (or `/?`, or no arguments) prints.
const USAGE: &str = "turbonop-link: a linker that takes link.exe's command line

usage: turbonop-link [options] [files] [@commandfile]
       turbonop-link /LIB [lib.exe's options and files]   (turbonop-lib.exe, beside turbonop-link)

Options are link.exe's (/OUT, /DLL, /DEBUG, /ENTRY, /SUBSYSTEM, /DEF,
/EXPORT, /MERGE, /SECTION, /OPT, /GUARD, ...); see docs/turbonop-link.md.
";

/// Where a command runs: its environment, and where its output goes (the
/// process's own, but in tests).
pub struct Host<'a> {
    /// The value of an environment variable.
    pub variable: &'a dyn Fn(&str) -> Option<OsString>,
    /// Takes the output, a message at a time.
    pub say: &'a mut dyn FnMut(&str),
}

impl Host<'_> {
    /// Says `d`, and returns the exit code of a command that it ends.
    fn refuse(&mut self, d: &Diagnostic) -> i32 {
        (self.say)(&d.line());
        d.exit_code()
    }

    /// The environment variable `name`, if it is set.
    fn variable(&self, name: &str) -> Result<Option<String>, Diagnostic> {
        (self.variable)(name)
            .map(|v| {
                v.into_string()
                    .map_err(|_| not_unicode("variable", name.as_ref()))
            })
            .transpose()
    }
}

/// The message for the `kind` called `name`, which isn't valid Unicode.
pub fn not_unicode(kind: &str, name: &OsStr) -> Diagnostic {
    let name = name.to_string_lossy();
    Diagnostic::error(None, format!("the {kind} '{name}' isn't valid Unicode"))
}

/// `/LIB` first, as link.exe takes it: the library manager, which is
/// turbonop-lib (beside turbonop-link) with the rest of the command line.
fn library_manager(rest: &[String], host: &mut Host<'_>) -> i32 {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("turbonop-lib.exe")))
        .filter(|p| p.is_file());
    let Some(exe) = exe else {
        return host.refuse(&Diagnostic::error(
            None,
            "/LIB needs turbonop-lib.exe in turbonop-link's directory",
        ));
    };
    match std::process::Command::new(&exe).args(rest).status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => host.refuse(&Diagnostic::error(
            None,
            format!("can't run {}: {e}", exe.display()),
        )),
    }
}

/// Runs the link (or `/LIB`) that `argv` asks for, and returns its exit
/// code: 0, or as link.exe's, the number of what ended it (1120, 1169,
/// 1181...), or 1.
pub fn run(argv: Vec<String>, host: &mut Host<'_>) -> i32 {
    // (A panic before there is a link: in one, the link ends as an error
    // ends it.)
    let running = std::panic::AssertUnwindSafe(|| run_checked(argv, host));
    match std::panic::catch_unwind(running) {
        Ok(code) => code,
        Err(_) => host.refuse(&link::internal_error()),
    }
}

/// [`run`], if nothing panics.
fn run_checked(argv: Vec<String>, host: &mut Host<'_>) -> i32 {
    let option = |a: &str, name: &str| {
        a.strip_prefix(['/', '-'])
            .is_some_and(|o| o.eq_ignore_ascii_case(name))
    };
    if argv.first().is_some_and(|a| option(a, "lib")) {
        return library_manager(&argv[1..], host);
    }
    if argv.is_empty() || argv.iter().any(|a| option(a, "help") || option(a, "?")) {
        (host.say)(USAGE);
        return 0;
    }
    let (link, link_after) = match (host.variable("LINK"), host.variable("_LINK_")) {
        (Ok(link), Ok(after)) => (link, after),
        (Err(e), _) | (_, Err(e)) => return host.refuse(&e),
    };
    let written = match args::command_words(argv, link.as_deref(), link_after.as_deref(), &|p| {
        std::fs::read(p)
    }) {
        Ok(w) => w,
        Err(e) => return host.refuse(&Diagnostic::error(None, e.to_string())),
    };
    let words: Vec<Arg> = written.iter().map(|w| Arg::parse(w)).collect();
    let mut problems = Vec::new();
    let mut config = config::parse(&words, &mut problems);
    config.words = written;
    // (link.exe's own variable for `/LINKREPRO`, which the option outranks.)
    if config.link_repro.is_none()
        && let Some(dir) = (host.variable)("LINK_REPRO").filter(|d| !d.is_empty())
    {
        config.link_repro = Some(dir.into());
    }
    crate::start(&config);
    if let Some(code) = said_of_options(&config, &problems, host) {
        return code;
    }
    let time = config.time;
    let outcome = link::link(config);
    // (A repro case's lines, as link.exe writes them as it goes: before the
    // link's messages.)
    for line in &outcome.messages {
        (host.say)(line);
    }
    // On the output, as link.exe writes them (`a.obj : error LNK2019: ...`).
    for d in &outcome.diagnostics {
        (host.say)(&d.line());
    }
    // (A failed link's repro case, `/ONFAILREPRO`'s: after them.)
    for line in &outcome.messages_after {
        (host.say)(line);
    }
    if time {
        for (name, t) in &outcome.times {
            crate::tell(&format!(
                "turbonop-link: {name}: {:.3} ms",
                t.as_secs_f64() * 1000.0
            ));
        }
    }
    outcome.exit_code()
}

/// Says what reading the options found, and returns the exit code if it ends
/// the command: the first error's.
fn said_of_options(
    config: &config::Config,
    problems: &[config::OptionProblem],
    host: &mut Host<'_>,
) -> Option<i32> {
    let mut failed = None;
    for problem in problems {
        let Some(d) = problem.message().filter(|d| !config.ignores(d)) else {
            continue;
        };
        (host.say)(&d.line());
        if problem.stops() {
            return Some(d.exit_code());
        }
        if d.is_error() {
            failed.get_or_insert(d.exit_code());
        } else if config.makes_an_error_of(&d) {
            // (`/WX`: the link goes no further.)
            let stopped =
                link::warning_as_error(crate::output_paths::output_path(config).as_deref());
            (host.say)(&stopped.line());
            return Some(d.exit_code());
        }
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The command `line`, with `LINK` set to `link`: its exit code, and the
    /// numbers of what it says (0 for what has none).
    fn ran(line: &str, link: Option<OsString>) -> (i32, Vec<u32>) {
        let mut said = Vec::new();
        let code = run(
            args::split_words(line),
            &mut Host {
                variable: &|name| link.clone().filter(|_| name == "LINK"),
                say: &mut |text| said.push(text.to_owned()),
            },
        );
        let number = |text: &String| {
            let digits = text.split_once(" LNK")?.1.split(':').next()?;
            digits.parse().ok()
        };
        (code, said.iter().map(|t| number(t).unwrap_or(0)).collect())
    }

    /// The files of these links: no such object, nor output to delete.
    const FILES: &str = "/OUT:no-such-directory/a.exe no-such-directory/a.obj";

    #[test]
    fn usage_is_asked_for_or_there_is_nothing_to_do() {
        for line in ["", "/help", "-HELP", "a.obj /?"] {
            assert_eq!(ran(line, None), (0, vec![0]), "{line}");
        }
    }

    #[test]
    fn a_command_ends_with_the_number_of_what_ended_it() {
        for (line, code, said) in [
            // (No such input.)
            ("", 1181, &[1181][..]),
            // (At once, what is after it unread.)
            ("/SUBSYSTEM:X /FOO", 1117, &[1117]),
            ("/OUT: /FOO", 1146, &[1146]),
            ("/FOO /STUB /OUT:", 1146, &[4044, 1146]),
            // (What isn't done yet: all of it said.)
            ("/WINMD /ENCLAVE", 1, &[0, 0]),
            ("/WINMD", 1, &[0]),
            // (Warnings: said, left out, or errors by `/WX`.)
            ("/ALIGN:3", 1181, &[4043, 1181]),
            ("/ALIGN:3 /IGNORE:4043", 1181, &[1181]),
            ("/ALIGN:3 /WX", 4043, &[4043, 1218]),
            ("/ALIGN:3 /WX /IGNORE:4043", 1181, &[1181]),
            ("/FOO /IGNORE:4044", 1181, &[4044, 1181]),
            ("/FOO /WX /IGNORE:4044", 4044, &[4044, 1218]),
        ] {
            let ran = ran(&format!("{line} {FILES}"), None);
            assert_eq!(ran, (code, said.to_vec()), "{line}");
        }
    }

    /// (Here the environment panics, where a bug would.)
    #[test]
    fn a_panic_ends_a_command_as_an_internal_error() {
        let mut said = Vec::new();
        let mut host = Host {
            variable: &|_| panic!("a bug"),
            say: &mut |text| said.push(text.to_owned()),
        };
        assert_eq!(run(vec!["a.obj".to_owned()], &mut host), 1000);
        assert!(said[0].contains("LNK1000") && said.len() == 1, "{said:?}");
    }

    #[test]
    fn options_are_in_the_environment_too() {
        assert_eq!(ran(FILES, Some("/FOO".into())), (1181, vec![4044, 1181]));
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            let broken = OsString::from_wide(&[0xD800]);
            assert_eq!(ran(FILES, Some(broken)), (1, vec![0]));
        }
    }
}
