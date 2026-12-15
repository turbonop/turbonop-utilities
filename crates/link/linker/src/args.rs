//! The command line, as `link.exe` reads it: words split by the Windows
//! rules, `@file` response files expanded in place, the `LINK`
//! environment variable's words before the command line's and `_LINK_`'s
//! after, and each word an option (`/name[:value]` or `-name[:value]`,
//! the name in any case) or an input file. Objects' `.drectve` sections
//! hold options in the same form ([`directives`]).

use crate::options::LinkOption;
use std::fmt;

/// One word of the command line: an option or an input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arg {
    /// `/name[:value]` (or `-name[:value]`).
    Option {
        /// Which option, by its name.
        name: OptionName,
        /// The letters of the name that were capitals, as messages show it.
        capitals: Capitals,
        /// What follows the first `:`, as written (`/OPT:REF,ICF` has
        /// `REF,ICF`); `None` without a `:`.
        value: Option<String>,
    },
    /// An input: an object, a library, a `.res`, a `.def` (a word that
    /// isn't an option).
    Input(String),
}

/// An option's name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OptionName {
    /// One of the linker's options'.
    Known(LinkOption),
    /// Another, in lower case.
    Unknown(String),
}

impl OptionName {
    /// `name`, in any case.
    pub fn of(name: &str) -> OptionName {
        match LinkOption::named(name) {
            Some(option) => OptionName::Known(option),
            None => OptionName::Unknown(name.to_ascii_lowercase()),
        }
    }

    /// The option, if it is one of the linker's.
    pub fn known(&self) -> Option<LinkOption> {
        match self {
            OptionName::Known(option) => Some(*option),
            OptionName::Unknown(_) => None,
        }
    }

    /// The name, in lower case.
    pub fn as_str(&self) -> &str {
        match self {
            OptionName::Known(option) => option.name(),
            OptionName::Unknown(name) => name,
        }
    }
}

impl PartialEq<LinkOption> for OptionName {
    fn eq(&self, option: &LinkOption) -> bool {
        self.known() == Some(*option)
    }
}

/// Which of an option's name's letters were written as capitals: a bit for
/// each, the first's the lowest (none for those past the
/// [`Capitals::LETTERS`]th).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capitals(u64);

impl Capitals {
    /// How many of a name's letters it has a bit for.
    pub const LETTERS: usize = u64::BITS as usize;

    /// `name`'s, as written.
    pub fn of(name: &str) -> Capitals {
        let bits = name.bytes().take(Capitals::LETTERS).enumerate();
        Capitals(bits.fold(0, |all, (i, b)| {
            all | (u64::from(b.is_ascii_uppercase()) << i)
        }))
    }

    /// `name` (in lower case) as it was written.
    fn applied(self, name: &str) -> String {
        let letters = name.char_indices();
        letters
            .map(|(i, c)| {
                if i < Capitals::LETTERS && self.0 >> i & 1 == 1 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect()
    }
}

impl Arg {
    /// The word, classified: an option if it starts with `/` or `-`.
    pub fn parse(word: &str) -> Arg {
        let Some(rest) = word.strip_prefix(['/', '-']) else {
            return Arg::Input(word.to_owned());
        };
        match rest.split_once(':') {
            Some((name, value)) => Arg::Option {
                name: OptionName::of(name),
                capitals: Capitals::of(name),
                value: Some(value.to_owned()),
            },
            None => Arg::Option {
                name: OptionName::of(rest),
                capitals: Capitals::of(rest),
                value: None,
            },
        }
    }
}

/// The word as link.exe's messages show it: an option's name as written,
/// after a `/`.
impl fmt::Display for Arg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Arg::Option {
                name,
                capitals,
                value,
            } => {
                write!(f, "/{}", capitals.applied(name.as_str()))?;
                value.as_ref().map_or(Ok(()), |v| write!(f, ":{v}"))
            }
            Arg::Input(path) => f.write_str(path),
        }
    }
}

/// Splits `text` into words by the rules of the Microsoft C runtime (as
/// `link.exe`'s own command line and its response files are split):
/// words are separated by white space outside double quotes; quotes
/// group and are removed; `""` inside quotes is a quote; backslashes are
/// literal, except before a quote, where each pair is one backslash and
/// an odd one makes the quote literal.
pub fn split_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    each_word(text, false, |w| words.push(w.to_owned()));
    words
}

/// [`split_words`]'s words, each given to `f` in turn (from one buffer,
/// none copied). `nul_is_space`: NULs read as spaces (a directive
/// section's, as link.exe reads them).
fn each_word(text: &str, nul_is_space: bool, mut f: impl FnMut(&str)) {
    // (Room for the longest word at once, as most texts are short.)
    const MOST_ROOM: usize = 1024;
    let mut word = String::with_capacity(text.len().min(MOST_ROOM));
    // Whether a word has begun (so that `""` is an empty word).
    let mut started = false;
    let mut quoted = false;
    let mut chars = text
        .chars()
        .map(|c| if nul_is_space && c == '\0' { ' ' } else { c })
        .peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let mut n = 1;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    n += 1;
                }
                started = true;
                if chars.peek() == Some(&'"') {
                    word.extend(std::iter::repeat_n('\\', n / 2));
                    if n % 2 == 1 {
                        chars.next();
                        word.push('"');
                    }
                } else {
                    word.extend(std::iter::repeat_n('\\', n));
                }
            }
            '"' => {
                started = true;
                if quoted && chars.peek() == Some(&'"') {
                    chars.next();
                    word.push('"');
                } else {
                    quoted = !quoted;
                }
            }
            ' ' | '\t' | '\r' | '\n' if !quoted => {
                if started {
                    f(&word);
                    word.clear();
                    started = false;
                }
            }
            c => {
                started = true;
                word.push(c);
            }
        }
    }
    if started {
        f(&word);
    }
}

/// The byte-order mark of UTF-16, little-endian.
const UTF16_LE_MARK: [u8; 2] = [0xFF, 0xFE];

/// The byte-order mark of UTF-16, big-endian.
const UTF16_BE_MARK: [u8; 2] = [0xFE, 0xFF];

/// UTF-8's byte-order mark.
const UTF8_MARK: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// The text of a response file: UTF-16 (little- or big-endian) or UTF-8
/// by its byte-order mark; without one, UTF-8 (bytes that aren't are
/// replaced, as an ANSI file's non-ASCII bytes would otherwise be lost).
pub fn decode_text(bytes: &[u8]) -> String {
    fn utf16(bytes: &[u8], word: fn([u8; 2]) -> u16) -> String {
        let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|&p| word(p)).collect();
        String::from_utf16_lossy(&units)
    }
    if let Some(rest) = bytes.strip_prefix(&UTF16_LE_MARK) {
        utf16(rest, u16::from_le_bytes)
    } else if let Some(rest) = bytes.strip_prefix(&UTF16_BE_MARK) {
        utf16(rest, u16::from_be_bytes)
    } else {
        let rest = bytes.strip_prefix(&UTF8_MARK).unwrap_or(bytes);
        String::from_utf8_lossy(rest).into_owned()
    }
}

/// Response files can name response files, this deep.
const MAX_DEPTH: usize = 32;

/// The most response files one command line reads, each time one is named
/// counted: files that each name the next many times would otherwise be read
/// that many times over, at each level.
const MOST_RESPONSE_FILES: usize = 4096;

/// A command line that couldn't be read.
#[derive(Debug)]
pub struct ArgsError {
    /// What went wrong, as `link.exe`'s message would say it.
    pub message: String,
}

impl fmt::Display for ArgsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ArgsError {}

/// The words of `words` with each `@file` replaced by the words of the
/// file `read` returns for it (and so on in those).
pub fn expand_response_files(
    words: impl IntoIterator<Item = String>,
    read: &dyn Fn(&str) -> std::io::Result<Vec<u8>>,
) -> Result<Vec<String>, ArgsError> {
    fn go(
        words: impl IntoIterator<Item = String>,
        read: &dyn Fn(&str) -> std::io::Result<Vec<u8>>,
        depth: usize,
        files_read: &mut usize,
        out: &mut Vec<String>,
    ) -> Result<(), ArgsError> {
        for word in words {
            let Some(path) = word.strip_prefix('@') else {
                out.push(word);
                continue;
            };
            if depth >= MAX_DEPTH {
                return Err(ArgsError {
                    message: format!("response files nested too deeply at '@{path}'"),
                });
            }
            *files_read += 1;
            if *files_read > MOST_RESPONSE_FILES {
                return Err(ArgsError {
                    message: format!(
                        "more than {MOST_RESPONSE_FILES} response files read, the last '@{path}'"
                    ),
                });
            }
            let bytes = read(path).map_err(|e| ArgsError {
                message: format!("cannot open response file '{path}': {e}"),
            })?;
            go(
                split_words(&decode_text(&bytes)),
                read,
                depth + 1,
                files_read,
                out,
            )?;
        }
        Ok(())
    }
    let mut out = Vec::new();
    go(words, read, 0, &mut 0, &mut out)?;
    Ok(out)
}

/// The whole command line, as `link.exe` reads it: `link_env`'s words
/// (the `LINK` variable), then `argv`'s (without the program's name),
/// then `link_env_after`'s (`_LINK_`); response files expanded
/// throughout.
pub fn command_line(
    argv: impl IntoIterator<Item = String>,
    link_env: Option<&str>,
    link_env_after: Option<&str>,
    read: &dyn Fn(&str) -> std::io::Result<Vec<u8>>,
) -> Result<Vec<Arg>, ArgsError> {
    Ok(command_words(argv, link_env, link_env_after, read)?
        .iter()
        .map(|w| Arg::parse(w))
        .collect())
}

/// [`command_line`]'s words as written, before they are classified (a
/// repro case's `link.rsp` keeps them so).
pub fn command_words(
    argv: impl IntoIterator<Item = String>,
    link_env: Option<&str>,
    link_env_after: Option<&str>,
    read: &dyn Fn(&str) -> std::io::Result<Vec<u8>>,
) -> Result<Vec<String>, ArgsError> {
    let mut words = Vec::new();
    words.extend(link_env.map(split_words).unwrap_or_default());
    words.extend(argv);
    words.extend(link_env_after.map(split_words).unwrap_or_default());
    expand_response_files(words, read)
}

/// The options of a `.drectve` section's text (an object's directives to
/// the linker: `/DEFAULTLIB:"LIBCMT" /EXPORT:f`). Directives are options
/// only; a word that isn't one is returned as an [`Arg::Input`], for the
/// caller to warn of (as `link.exe` does, LNK4229).
pub fn directives(text: &[u8]) -> Vec<Arg> {
    // A directive section is ANSI or UTF-8 text, sometimes with a UTF-8
    // byte-order mark; NULs pad it, and separate words as spaces do (as
    // link.exe reads them: `-export:f\0-export:g`).
    // (Plain ASCII, as nearly every one is, read where it is.)
    let decoded;
    let text = match std::str::from_utf8(text) {
        Ok(t) if text.is_ascii() => t,
        _ => {
            decoded = decode_text(text);
            &decoded
        }
    };
    let mut args = Vec::new();
    each_word(text, true, |w| {
        if !w.is_empty() {
            args.push(Arg::parse(w));
        }
    });
    args
}
