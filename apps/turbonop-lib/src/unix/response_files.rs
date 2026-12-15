//! Response files (`@file`, C31 to C37): an argument `@name` is replaced by
//! the words of the file `name`, which may name response files in turn
//! (relative to the current directory, C32).
//!
//! **GNU** (measured): words are separated by space, tab, newline, CR, VT,
//! and FF; `"..."` and `'...'` quote (a `\` escapes in double quotes, not
//! in single ones); outside quotes a `\` makes the next character literal,
//! and a `\` before a newline is dropped with it, as is a `\` at the end;
//! `""` is an empty word. A file that can't be read leaves `@name` as it
//! is; a directory is an error; at most 1999 files are read in all.
//!
//! **LLVM** follows `llvm/lib/Support/CommandLine.cpp`
//! (`TokenizeGNUCommandLine`, `tokenizeWindowsCommandLineImpl`,
//! `ExpansionContext::expandResponseFiles` and `expandResponseFile`) of
//! LLVM 24 (llvm-project `c74b358f44c3`): words are separated by space,
//! tab, CR, and newline; a `\` escapes the next character everywhere (a
//! last one is kept); a UTF-8 byte order mark is dropped (UTF-16 is read
//! as such). A missing file stays `@name`; a file that can't be read, or
//! one being read already (recursion), stops the expansion with a line on
//! standard error, and the command goes on with what is left unexpanded.

use std::path::{Path, PathBuf};

/// GNU's words of `text`.
pub fn gnu_words(text: &[u8]) -> Vec<String> {
    let space = |c: u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C);
    let mut out = Vec::new();
    let mut word: Option<Vec<u8>> = None;
    let mut i = 0;
    while i < text.len() {
        let c = text[i];
        if space(c) {
            if let Some(w) = word.take() {
                out.push(String::from_utf8_lossy(&w).into_owned());
            }
            i += 1;
            continue;
        }
        let w = word.get_or_insert_with(Vec::new);
        match c {
            b'\\' => {
                if let Some(&next) = text.get(i + 1) {
                    if next != b'\n' {
                        w.push(next);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'"' | b'\'' => {
                i += 1;
                while i < text.len() && text[i] != c {
                    if c == b'"' && text[i] == b'\\' && i + 1 < text.len() {
                        i += 1;
                    }
                    w.push(text[i]);
                    i += 1;
                }
                i += 1;
            }
            _ => {
                w.push(c);
                i += 1;
            }
        }
    }
    if let Some(w) = word {
        out.push(String::from_utf8_lossy(&w).into_owned());
    }
    out
}

/// The most response files GNU `ar` reads in one run.
const GNU_LIMIT: usize = 1999;

/// GNU's expansion of `args` (relative names against `cwd`); or the error
/// that stops it (a response file that is a directory, too many
/// response files).
pub fn gnu_expand(args: &[String], cwd: &Path) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = args.to_vec();
    let mut read = 0usize;
    let mut i = 0;
    while i < out.len() {
        let Some(name) = out[i].strip_prefix('@') else {
            i += 1;
            continue;
        };
        if name.is_empty() {
            i += 1;
            continue;
        }
        let path = cwd.join(name);
        match std::fs::metadata(&path) {
            Ok(m) if m.is_dir() => return Err("a response file is a directory".into()),
            Ok(_) => {}
            Err(_) => {
                i += 1;
                continue;
            }
        }
        let Ok(text) = std::fs::read(&path) else {
            i += 1;
            continue;
        };
        read += 1;
        if read > GNU_LIMIT {
            return Err("too many response files".into());
        }
        let words = gnu_words(&text);
        out.splice(i..=i, words);
    }
    Ok(out)
}

/// How `llvm-ar` splits response files (`--rsp-quoting`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quoting {
    /// `TokenizeGNUCommandLine`.
    Posix,
    /// `TokenizeWindowsCommandLine`.
    Windows,
}

/// `TokenizeGNUCommandLine`'s words of `src`.
pub fn llvm_posix_words(src: &[u8]) -> Vec<Vec<u8>> {
    let space = |c: u8| matches!(c, b' ' | b'\t' | b'\r' | b'\n');
    let mut out = Vec::new();
    let mut token = Vec::new();
    let mut in_token = false;
    let e = src.len();
    let mut i = 0;
    while i < e {
        if !in_token {
            while i < e && space(src[i]) {
                i += 1;
            }
            if i == e {
                break;
            }
            in_token = true;
        }
        let c = src[i];
        if i + 1 < e && c == b'\\' {
            i += 1;
            token.push(src[i]);
            i += 1;
            continue;
        }
        if c == b'"' || c == b'\'' {
            i += 1;
            while i != e && src[i] != c {
                if src[i] == b'\\' && i + 1 != e {
                    i += 1;
                }
                token.push(src[i]);
                i += 1;
            }
            if i == e {
                break;
            }
            i += 1;
            continue;
        }
        if space(c) {
            out.push(std::mem::take(&mut token));
            in_token = false;
            i += 1;
            continue;
        }
        token.push(c);
        i += 1;
    }
    if in_token {
        out.push(token);
    }
    out
}

/// `parseBackslash`: a run of backslashes at `i`, and the double quote
/// after it if escaped; the index of the last byte consumed.
fn backslashes(src: &[u8], mut i: usize, token: &mut Vec<u8>) -> usize {
    let mut count = 0;
    loop {
        i += 1;
        count += 1;
        if i == src.len() || src[i] != b'\\' {
            break;
        }
    }
    if i != src.len() && src[i] == b'"' {
        token.extend(std::iter::repeat_n(b'\\', count / 2));
        if count % 2 == 0 {
            return i - 1;
        }
        token.push(b'"');
        return i;
    }
    token.extend(std::iter::repeat_n(b'\\', count));
    i - 1
}

/// `TokenizeWindowsCommandLine`'s words of `src`.
pub fn llvm_windows_words(src: &[u8]) -> Vec<Vec<u8>> {
    #[derive(PartialEq)]
    enum State {
        Init,
        Unquoted,
        Quoted,
    }
    let space = |c: u8| matches!(c, b' ' | b'\t' | b'\r' | b'\n' | 0);
    let special = |c: u8| space(c) || c == b'\\' || c == b'"';
    let mut out = Vec::new();
    let mut token = Vec::new();
    let mut state = State::Init;
    let e = src.len();
    let mut i = 0;
    while i < e {
        match state {
            State::Init => {
                while i < e && space(src[i]) {
                    i += 1;
                }
                if i >= e {
                    break;
                }
                let start = i;
                while i < e && !special(src[i]) {
                    i += 1;
                }
                let normal = &src[start..i];
                if i >= e || space(src[i]) {
                    out.push(normal.to_vec());
                } else if src[i] == b'"' {
                    token.extend_from_slice(normal);
                    state = State::Quoted;
                } else {
                    token.extend_from_slice(normal);
                    i = backslashes(src, i, &mut token);
                    state = State::Unquoted;
                }
            }
            State::Unquoted => {
                if space(src[i]) {
                    out.push(std::mem::take(&mut token));
                    state = State::Init;
                } else if src[i] == b'"' {
                    state = State::Quoted;
                } else if src[i] == b'\\' {
                    i = backslashes(src, i, &mut token);
                } else {
                    token.push(src[i]);
                }
            }
            State::Quoted => {
                if src[i] == b'"' {
                    if i + 1 < e && src[i + 1] == b'"' {
                        token.push(b'"');
                        i += 1;
                    } else {
                        state = State::Unquoted;
                    }
                } else if src[i] == b'\\' {
                    i = backslashes(src, i, &mut token);
                } else {
                    token.push(src[i]);
                }
            }
        }
        i += 1;
    }
    if state != State::Init {
        out.push(token);
    }
    out
}

/// A response file's text as LLVM reads it: a UTF-16 one (with its byte
/// order mark) converted, a UTF-8 byte order mark dropped.
fn llvm_text(bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    use crate::byte_order_mark::{UTF8, UTF16_BE, UTF16_LE};
    let utf16 = |text: &[u8], big: bool| -> Result<Vec<u8>, String> {
        let units: Vec<u16> = text
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| {
                if big {
                    u16::from_be_bytes(c)
                } else {
                    u16::from_le_bytes(c)
                }
            })
            .collect();
        String::from_utf16(&units)
            .map(String::into_bytes)
            .map_err(|_| "Could not convert UTF16 to UTF8".to_string())
    };
    if let Some(text) = bytes.strip_prefix(UTF16_LE) {
        return utf16(text, false);
    }
    if let Some(text) = bytes.strip_prefix(UTF16_BE) {
        return utf16(text, true);
    }
    if let Some(text) = bytes.strip_prefix(UTF8) {
        return Ok(text.to_vec());
    }
    Ok(bytes)
}

/// `name` joined to `dir` as `sys::path::append` joins them.
fn append(dir: &Path, name: &str) -> PathBuf {
    if name.is_empty() {
        dir.to_path_buf()
    } else {
        dir.join(name)
    }
}

/// LLVM's expansion of `args` (relative names against `cwd`, which is
/// absolute): the words, and what it printed on standard error.
pub fn llvm_expand(args: &[String], cwd: &Path, quoting: Quoting) -> (Vec<String>, String) {
    let mut argv: Vec<String> = args.to_vec();
    let mut stderr = String::new();
    // The files being expanded, and the end of each one's words.
    let mut stack: Vec<(PathBuf, usize)> = vec![(PathBuf::new(), argv.len())];
    let mut i = 0;
    while i < argv.len() {
        while stack.len() > 1 && i == stack.last().map_or(0, |s| s.1) {
            stack.pop();
        }
        let Some(name) = argv[i].strip_prefix('@') else {
            i += 1;
            continue;
        };
        let path = if Path::new(name).is_absolute() {
            PathBuf::from(name)
        } else {
            append(cwd, name)
        };
        let shown = path.to_string_lossy().into_owned();
        let meta = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                i += 1;
                continue;
            }
            Err(e) => {
                stderr.push_str(&format!(
                    "cannot not open file '{shown}': {}\n",
                    super::run::io_text(&e)
                ));
                break;
            }
        };
        let _ = meta;
        let here = std::fs::canonicalize(&path).ok();
        if let Some(f) = stack
            .iter()
            .skip(1)
            .find(|f| here.is_some() && std::fs::canonicalize(&f.0).ok() == here)
        {
            stderr.push_str(&format!(
                "recursive expansion of: '{}'\n",
                f.0.to_string_lossy()
            ));
            break;
        }
        let text = match std::fs::read(&path) {
            Ok(b) => match llvm_text(b) {
                Ok(t) => t,
                Err(e) => {
                    stderr.push_str(&format!("{e}\n"));
                    break;
                }
            },
            Err(e) => {
                stderr.push_str(&format!(
                    "cannot not open file '{shown}': {}\n",
                    super::run::io_text(&e)
                ));
                break;
            }
        };
        let words: Vec<String> = match quoting {
            Quoting::Posix => llvm_posix_words(&text),
            Quoting::Windows => llvm_windows_words(&text),
        }
        .into_iter()
        .map(|w| String::from_utf8_lossy(&w).into_owned())
        .collect();
        let n = words.len();
        for s in &mut stack {
            s.1 = s.1 + n - 1;
        }
        stack.push((path, i + n));
        argv.splice(i..=i, words);
    }
    (argv, stderr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(s: &[u8]) -> Vec<String> {
        gnu_words(s)
    }

    fn l(s: &[u8]) -> Vec<String> {
        llvm_posix_words(s)
            .into_iter()
            .map(|w| String::from_utf8(w).unwrap())
            .collect()
    }

    /// E-RSP-TOKENS's cases (C33).
    #[test]
    fn tokens() {
        assert_eq!(g(b"a\tb\n\nc"), ["a", "b", "c"]);
        assert_eq!(g(b"a\x0bb\x0cc"), ["a", "b", "c"]);
        assert_eq!(l(b"a\x0bb\x0cc"), ["a\x0bb\x0cc"]);
        assert_eq!(g(b"\"a b\""), ["a b"]);
        assert_eq!(g(b"'a\"b'"), ["a\"b"]);
        assert_eq!(g(b"a\\ b"), ["a b"]);
        assert_eq!(g(b"a\\\\b"), ["a\\b"]);
        assert_eq!(g(b"a\\qb"), ["aqb"]);
        assert_eq!(g(b"\"a\\\"b\""), ["a\"b"]);
        assert_eq!(g(b"'a\\qb'"), ["a\\qb"]);
        assert_eq!(l(b"'a\\qb'"), ["aqb"]);
        assert_eq!(g(b"a\\\nb"), ["ab"]);
        assert_eq!(l(b"a\\\nb"), ["a\nb"]);
        assert_eq!(g(b"a\"b c\"d"), ["ab cd"]);
        assert_eq!(l(b"a\"b c\"d"), ["ab cd"]);
        assert_eq!(g(b"'a'\"b\"c"), ["abc"]);
        assert_eq!(g(b"#a b"), ["#a", "b"]);
        assert_eq!(g(b"a\\"), ["a"]);
        assert_eq!(l(b"a\\"), ["a\\"]);
        assert_eq!(g(b"\xef\xbb\xbfa b"), ["\u{feff}a", "b"]);
        assert_eq!(g(b"\"\" a"), ["", "a"]);
        assert_eq!(l(b"\"\" a"), ["", "a"]);
        assert!(g(b"  \n\t ").is_empty());
        assert_eq!(g(b"\"a b\n"), ["a b\n"]);
        assert_eq!(l(b"\"a b\n"), ["a b\n"]);
    }

    /// E-RSP-WINDOWS's cases (C36).
    #[test]
    fn windows() {
        let w = |s: &[u8]| -> Vec<String> {
            llvm_windows_words(s)
                .into_iter()
                .map(|w| String::from_utf8(w).unwrap())
                .collect()
        };
        assert_eq!(w(b"\"a b\""), ["a b"]);
        assert_eq!(w(b"a\\b"), ["a\\b"]);
        assert_eq!(w(b"'a b'"), ["'a", "b'"]);
        assert_eq!(w(b"a\\\"b"), ["a\"b"]);
    }
}
