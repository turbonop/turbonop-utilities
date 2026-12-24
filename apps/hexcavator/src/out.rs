//! Standard output, safe for a terminal.
//!
//! What we print comes from hostile files: a symbol, section, or source
//! file name can hold terminal control sequences (an escape that retitles
//! the window, writes the clipboard, or rewrites what was printed) or
//! Unicode's bidirectional overrides (which make text read other than it
//! is). When standard output is a terminal, those are written as visible
//! escapes (`\u{1b}`) instead; anything else (a file, a pipe) gets the
//! bytes as they are.
//!
//! A thread may instead [`capture`] what it writes to both (`hexcavator serve`
//! runs each request so).

use std::cell::RefCell;
use std::io::{self, IsTerminal, StdoutLock, Write};
use std::path::Path;
use std::process::ExitCode;

use crate::options::{self, Arguments, Outcome};

/// What a thread wrote while capturing: to standard output and to standard
/// error.
#[derive(Default)]
pub struct Captured {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Marks this process as one that runs one command and exits
/// (`hexcavator <command>`, not `hexcavator serve` or `hexcavator mcp`): then
/// what a command is done with needn't be freed, as the process ends next.
pub fn one_shot() {
    turbonop_program::leave_to_exit(true);
}

pub use turbonop_program::dispose;

thread_local! {
    static CAPTURE: RefCell<Option<Captured>> = const { RefCell::new(None) };
}

/// Runs `f`, keeping what it writes through this module (rather than
/// writing it), and returns that with `f`'s result. What is kept is not
/// cleaned: it goes to a program, not a terminal.
pub fn capture<R>(f: impl FnOnce() -> R) -> (R, Captured) {
    /// Puts back the capture that was there before, even if `f` panics.
    struct Restore(Option<Captured>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let outer = self.0.take();
            CAPTURE.with(|c| *c.borrow_mut() = outer);
        }
    }
    let restore = Restore(CAPTURE.with(|c| c.borrow_mut().replace(Captured::default())));
    let r = f();
    let mine = CAPTURE.with(|c| c.borrow_mut().take()).unwrap_or_default();
    drop(restore);
    (r, mine)
}

/// Appends `data` to this thread's capture, if it is capturing: whether
/// it was.
fn captured(data: &[u8], stderr: bool) -> bool {
    CAPTURE.with(|c| match c.borrow_mut().as_mut() {
        Some(cap) => {
            let to = if stderr {
                &mut cap.stderr
            } else {
                &mut cap.stdout
            };
            to.extend_from_slice(data);
            true
        }
        None => false,
    })
}

/// Says on standard error what is to be said of an answer, if anything is.
pub fn notes(notes: &[String]) {
    for note in notes {
        stderr_line(&format!("hexcavator: {note}"));
    }
}

/// The line after a list `shown` of whose `all` are listed: how many more
/// there are, if there are.
pub fn more(out: &mut String, shown: usize, all: usize) {
    use std::fmt::Write as _;
    if shown < all {
        let _ = writeln!(out, "  ({} more; --limit 0 lists all)", num(all - shown));
    }
}

/// `n` with thousands separators, as every size and count is written for a
/// person (JSON and CSV have the digits alone).
pub fn num(n: impl std::fmt::Display) -> String {
    let digits = n.to_string();
    let (sign, digits) = match digits.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", digits.as_str()),
    };
    let mut out = String::with_capacity(sign.len() + digits.len() + digits.len() / 3);
    out.push_str(sign);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A change in a size, as [`num`] with its sign: `+1,234`.
pub fn change(n: i128) -> String {
    if n > 0 {
        format!("+{}", num(n))
    } else {
        num(n)
    }
}

/// `n` of something: `1 type`, `2 types`.
pub fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", num(n), if n == 1 { one } else { many })
}

/// Prints `response`: as JSON, if `args` has `--json`, else as `text`
/// makes it.
pub fn answer<T: serde::Serialize>(
    args: &Arguments,
    response: T,
    text: impl FnOnce(&T) -> String,
) -> Outcome {
    answer_as(args, response, false, text)
}

/// [`answer`], its JSON on one line if `compact`: what is long, and for
/// programs only.
pub fn answer_as<T: serde::Serialize>(
    args: &Arguments,
    response: T,
    compact: bool,
    text: impl FnOnce(&T) -> String,
) -> Outcome {
    let code = if args.has("json") {
        let answer = turbonop_explore::Answer::new(response);
        let mut out = if compact {
            serde_json::to_vec(&answer)
        } else {
            serde_json::to_vec_pretty(&answer)
        }
        .map_err(|e| e.to_string())?;
        out.push(b'\n');
        dispose(answer);
        print(&out)
    } else {
        let code = print(text(&response).as_bytes());
        dispose(response);
        code
    };
    Ok(code)
}

/// Answers `command` of each of `images`, all together: as JSON, one or
/// several, their `files`; or as `text` makes each. What can't be answered
/// of one of several is said, and the others are answered. Its exit
/// status: that of the worst; 1 of an answer that isn't `yes`.
pub fn answers<T: serde::Serialize>(
    args: &Arguments,
    command: &str,
    compute: impl Fn(&Path) -> Result<T, turbonop_explore::Error>,
    yes: impl Fn(&T) -> bool,
    text: impl Fn(&T) -> String,
) -> Outcome {
    use turbonop_explore::Error;
    use turbonop_explore::files::{Answered, Answers};
    let images = &args.rest;
    if images.is_empty() {
        return Err(options::misused("no image given"));
    }
    let (mut files, mut failed, mut met) = (Vec::new(), false, true);
    for image in images {
        files.push(match compute(Path::new(image)) {
            Ok(one) => {
                met &= yes(&one);
                Answered::Answer(one)
            }
            // (Of one, it is of all: a wrong request, or one not wanted.)
            Err(e @ (Error::Request(_) | Error::Cancelled)) => return Err(e.into()),
            Err(e) if images.len() == 1 => return Err(e.into()),
            Err(e) => {
                stderr_line(&format!("hexcavator {command}: {e}"));
                failed = true;
                Answered::Failed {
                    path: image.into(),
                    error: e.of(Path::new(image)),
                }
            }
        });
    }
    let printed = answer(args, Answers { files }, |all| {
        let answers = all.files.iter().filter_map(|f| match f {
            Answered::Answer(one) => Some(text(one)),
            Answered::Failed { .. } => None,
        });
        answers.collect()
    })?;
    Ok(match printed {
        _ if failed => ExitCode::from(options::FAILED),
        ExitCode::SUCCESS if !met => ExitCode::from(options::NO),
        printed => printed,
    })
}

/// Whether this thread is capturing what it writes (it runs a request of
/// `hexcavator serve`, whose standard input is its requests).
pub fn capturing() -> bool {
    CAPTURE.with(|c| c.borrow().is_some())
}

/// Standard output (see the module): locked, cleaned if it is a terminal;
/// or this thread's capture.
pub fn stdout() -> Out {
    if CAPTURE.with(|c| c.borrow().is_some()) {
        return Out {
            inner: None,
            clean: false,
            carry: Vec::new(),
            held: Vec::new(),
        };
    }
    Out {
        inner: Some(io::stdout().lock()),
        clean: io::stdout().is_terminal(),
        carry: Vec::new(),
        held: Vec::new(),
    }
}

/// Writes `bytes` to standard output (see [`stdout`]) and flushes it;
/// whether they got there. A closed pipe (`| head`) counts as getting
/// there; any other error is reported on standard error: a command whose
/// output was lost must not say it succeeded.
pub fn printed(bytes: &[u8]) -> bool {
    let mut out = stdout();
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => true,
        Err(e) => {
            stderr_line(&format!("hexcavator: writing the output: {e}"));
            false
        }
    }
}

/// [`printed`], as a command's exit status: success, or failure.
pub fn print(bytes: &[u8]) -> ExitCode {
    if printed(bytes) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(options::FAILED)
    }
}

/// A command's exit status, from whether its output, written as it went,
/// all got there and what it was asked for could be done. As for
/// [`printed`], a closed pipe is no error.
pub fn finished(written: io::Result<bool>) -> ExitCode {
    match written {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(options::FAILED),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            stderr_line(&format!("hexcavator: writing the output: {e}"));
            ExitCode::from(options::FAILED)
        }
    }
}

/// [`finished`], of `command`, which says why what it was asked for
/// couldn't be done.
pub fn finished_with(
    command: &str,
    written: io::Result<Result<(), turbonop_dump::Error>>,
) -> ExitCode {
    finished(written.map(|done| {
        if let Err(e) = &done {
            stderr_line(&format!("hexcavator {command}: {e}"));
        }
        done.is_ok()
    }))
}

/// Writes a line to standard error, cleaned as [`stdout`] is if it is a
/// terminal: messages quote what files hold (names, paths they record).
macro_rules! ereport {
    ($($arg:tt)*) => {{
        $crate::out::stderr_line(&format!($($arg)*));
    }};
}

/// A line to standard error (see [`ereport!`]), or this thread's capture.
pub fn stderr_line(text: &str) {
    let mut line = text.as_bytes().to_vec();
    line.push(b'\n');
    if captured(&line, true) {
        return;
    }
    let mut err = io::stderr().lock();
    let _ = if io::stderr().is_terminal() {
        let (cleaned, carry) = clean(&line);
        err.write_all(&cleaned).and_then(|()| err.write_all(carry))
    } else {
        err.write_all(&line)
    };
}

/// Standard output, cleaned if a terminal (see [`stdout`]).
pub struct Out {
    /// Standard output, or (`None`) this thread's capture.
    inner: Option<StdoutLock<'static>>,
    clean: bool,
    /// The start of a UTF-8 sequence that the last write ended in.
    carry: Vec<u8>,
    /// What is written to a file or a pipe, held until there is plenty
    /// (standard output writes each line as it ends: a system call per
    /// line). A terminal gets each line as it ends.
    held: Vec<u8>,
}

/// How much [`Out`] holds before writing it to a file or a pipe.
const HOLD: usize = 64 * 1024;

impl Write for Out {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(inner) = &mut self.inner else {
            captured(buf, false);
            return Ok(buf.len());
        };
        if !self.clean {
            if self.held.len() + buf.len() > HOLD {
                inner.write_all(&self.held)?;
                self.held.clear();
                if buf.len() >= HOLD {
                    inner.write_all(buf)?;
                    return Ok(buf.len());
                }
            }
            self.held.extend_from_slice(buf);
            return Ok(buf.len());
        }
        let mut data = std::mem::take(&mut self.carry);
        data.extend_from_slice(buf);
        let (out, carry) = clean(&data);
        self.carry = carry.to_vec();
        inner.write_all(&out)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let Some(inner) = &mut self.inner else {
            return Ok(());
        };
        if !self.held.is_empty() {
            let held = std::mem::take(&mut self.held);
            inner.write_all(&held)?;
        }
        if !self.carry.is_empty() {
            let carry = std::mem::take(&mut self.carry);
            inner.write_all(&carry)?;
        }
        inner.flush()
    }
}

impl Drop for Out {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

/// `data` with control characters and bidirectional overrides escaped;
/// and the incomplete sequence it ends in, if any (to join the next).
pub fn clean(data: &[u8]) -> (Vec<u8>, &[u8]) {
    let mut out = Vec::with_capacity(data.len());
    let escape = |out: &mut Vec<u8>, c: u32| {
        let _ = write!(out, "\\u{{{c:x}}}");
    };
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        match b {
            b'\n' | b'\t' => out.push(b),
            0x00..=0x1F | 0x7F => escape(&mut out, u32::from(b)),
            // C1 controls, U+0080 to U+009F.
            0xC2 => match data.get(i + 1) {
                None => return (out, &data[i..]),
                Some(&c @ 0x80..=0x9F) => {
                    escape(&mut out, u32::from(c));
                    i += 1;
                }
                Some(_) => out.push(b),
            },
            // U+202A to U+202E, U+2066 to U+2069: embeddings, overrides,
            // and isolates.
            0xE2 => match (data.get(i + 1), data.get(i + 2)) {
                (None, _) | (Some(0x80 | 0x81), None) => return (out, &data[i..]),
                (Some(&0x80), Some(&c @ 0xAA..=0xAE)) => {
                    escape(&mut out, 0x2000 + u32::from(c - 0x80));
                    i += 2;
                }
                (Some(&0x81), Some(&c @ 0xA6..=0xA9)) => {
                    escape(&mut out, 0x2040 + u32::from(c - 0x80));
                    i += 2;
                }
                _ => out.push(b),
            },
            _ => out.push(b),
        }
        i += 1;
    }
    (out, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        let shown: Vec<String> = [0, 7, 999, 1_000, 65_536, 1_234_567].map(num).into();
        assert_eq!(shown, ["0", "7", "999", "1,000", "65,536", "1,234,567"]);
        assert_eq!(num(u64::MAX), "18,446,744,073,709,551,615");
        assert_eq!(
            [0, 41, -999, -1_000, 12_345].map(change),
            ["0", "+41", "-999", "-1,000", "+12,345"]
        );
        assert_eq!(counted(1, "type", "types"), "1 type");
        assert_eq!(counted(1_216, "type", "types"), "1,216 types");
    }

    #[test]
    fn controls_and_overrides_are_escaped() {
        let (out, carry) =
            clean("a\u{1b}]52;c;x\u{7}b\r\n\tc\u{85}d\u{202e}e\u{2067}f Ã© âœ“".as_bytes());
        assert!(carry.is_empty());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "a\\u{1b}]52;c;x\\u{7}b\\u{d}\n\tc\\u{85}d\\u{202e}e\\u{2067}f Ã© âœ“"
        );
        // A sequence split across writes is kept for the next.
        let (out, carry) = clean(b"x\xE2\x80");
        assert_eq!((out.as_slice(), carry), (&b"x"[..], &b"\xE2\x80"[..]));
        let (out, carry) = clean(b"y\xC2");
        assert_eq!((out.as_slice(), carry), (&b"y"[..], &b"\xC2"[..]));
    }
}
