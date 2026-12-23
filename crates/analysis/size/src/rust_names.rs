//! What a v0 mangled Rust name says besides its text: which function it is
//! an instantiation of, whether that is generic, and which crate
//! instantiated it. (A legacy name says none of it.)

/// What a v0 mangled name says of its function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instantiation {
    /// The function, the same for each instantiation of it, and no other's:
    /// its path without type arguments, each crate with its stable ID and
    /// each impl with its number. For telling functions apart, not showing.
    pub function: String,
    /// Whether it is generic.
    pub generic: Generic,
    /// The crate that instantiated it, and its stable ID: of a generic
    /// function, or one `#[inline]`.
    pub by: Option<(String, u64)>,
}

/// Whether a function is generic, as far as its name says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Generic {
    /// It has type (or constant) arguments of its own, or is a trait's own
    /// method, which has the type it is used on.
    Yes,
    /// It isn't: nobody instantiated it.
    No,
    /// It is in an impl, which may have parameters (`impl<T> Vec<T>`) or
    /// not (`impl Read for File`), and was compiled where it is used.
    Unsaid,
}

/// What the name `raw` says; `None` if it isn't a v0 mangled name (whole).
pub fn instantiation(raw: &str) -> Option<Instantiation> {
    // (Mach-O's names have one more underscore.)
    let name = raw.strip_prefix("__R").or_else(|| raw.strip_prefix("_R"))?;
    // (What follows a dot is LLVM's: `.llvm.1234`, `.cold`.)
    let name = name.split('.').next()?;
    let mut p = Parser {
        bytes: name.as_bytes(),
        at: 0,
        depth: 0,
        steps: 0,
    };
    let mut function = String::new();
    let mut said = Said::default();
    p.path(Some(&mut function), Some(&mut said))?;
    let mut by = None;
    if p.at < p.bytes.len() {
        by = Some(p.crate_root()?);
        if p.at != p.bytes.len() {
            return None;
        }
    }
    let generic = match (said.arguments, said.of_impl, &by) {
        (true, ..) => Generic::Yes,
        (false, true, Some(_)) => Generic::Unsaid,
        _ => Generic::No,
    };
    Some(Instantiation {
        function,
        generic,
        by,
    })
}

/// What a function's path has.
#[derive(Default)]
struct Said {
    arguments: bool,
    of_impl: bool,
}

/// A reader of the v0 grammar. It writes a path's canonical text, and skips
/// everything else.
struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
    depth: u32,
    steps: u32,
}

/// How deep a name may nest, and how much of it is read, back references
/// followed: past either, it isn't one.
const MAX_DEPTH: u32 = 200;
const MAX_STEPS: u32 = 20_000;

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.at += 1;
        Some(b)
    }

    fn eat(&mut self, b: u8) -> bool {
        let is = self.peek() == Some(b);
        self.at += usize::from(is);
        is
    }

    /// Reads with `f`, one level deeper.
    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        self.steps += 1;
        if self.depth >= MAX_DEPTH || self.steps >= MAX_STEPS {
            return None;
        }
        self.depth += 1;
        let out = f(self);
        self.depth -= 1;
        out
    }

    /// `_` is 0; other digits, and `_`, are their number and one.
    fn base62(&mut self) -> Option<u64> {
        let mut n = 0u64;
        let mut any = false;
        loop {
            let digit = match self.next()? {
                b'_' if any => return n.checked_add(1),
                b'_' => return Some(0),
                b @ b'0'..=b'9' => b - b'0',
                b @ b'a'..=b'z' => b - b'a' + 10,
                b @ b'A'..=b'Z' => b - b'A' + 36,
                _ => return None,
            };
            any = true;
            n = n.checked_mul(62)?.checked_add(u64::from(digit))?;
        }
    }

    /// `s` and a number, one more than which it is; 0 if there is none.
    fn disambiguator(&mut self) -> Option<u64> {
        if self.eat(b's') {
            self.base62()?.checked_add(1)
        } else {
            Some(0)
        }
    }

    fn identifier(&mut self) -> Option<&'a str> {
        // (Punycode, as it is.)
        self.eat(b'u');
        let mut len = 0usize;
        let start = self.at;
        while let Some(b @ b'0'..=b'9') = self.peek() {
            self.at += 1;
            len = len.checked_mul(10)?.checked_add(usize::from(b - b'0'))?;
            // (A length has no leading zeros: `0` is whole.)
            if len == 0 {
                break;
            }
        }
        if self.at == start {
            return None;
        }
        self.eat(b'_');
        let end = self.at.checked_add(len)?;
        let text = std::str::from_utf8(self.bytes.get(self.at..end)?).ok()?;
        self.at = end;
        Some(text)
    }

    /// What `f` reads where a back reference (its `B` read) points.
    fn back<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        let tag = self.at - 1;
        let to = usize::try_from(self.base62()?).ok()?;
        if to >= tag {
            return None;
        }
        let after = std::mem::replace(&mut self.at, to);
        let out = self.nested(f);
        self.at = after;
        out
    }

    /// A crate alone: its name and stable ID.
    fn crate_root(&mut self) -> Option<(String, u64)> {
        match self.next()? {
            b'C' => {
                let id = self.disambiguator()?;
                Some((self.identifier()?.to_string(), id))
            }
            b'B' => self.back(Self::crate_root),
            _ => None,
        }
    }

    /// A path: its canonical text to `out`, and what it has to `said` (of
    /// the function's own path, not those inside it).
    fn path(&mut self, out: Option<&mut String>, said: Option<&mut Said>) -> Option<()> {
        self.nested(|p| p.path_inner(out, said))
    }

    fn path_inner(
        &mut self,
        mut out: Option<&mut String>,
        mut said: Option<&mut Said>,
    ) -> Option<()> {
        use std::fmt::Write as _;
        match self.next()? {
            b'C' => {
                let id = self.disambiguator()?;
                let name = self.identifier()?;
                if let Some(out) = out {
                    let _ = write!(out, "{name}[{id:x}]");
                }
            }
            b'N' => {
                let namespace = char::from(self.next().filter(u8::is_ascii_alphabetic)?);
                self.path(out.as_deref_mut(), said)?;
                let which = self.disambiguator()?;
                let name = self.identifier()?;
                if let Some(out) = out {
                    let _ = write!(out, "::{namespace}{name}#{which}");
                }
            }
            tag @ (b'M' | b'X') => {
                let which = self.disambiguator()?;
                if let Some(out) = out.as_deref_mut() {
                    let _ = write!(out, "<impl#{which} ");
                }
                self.path(out.as_deref_mut(), None)?;
                if let Some(out) = out {
                    out.push('>');
                }
                self.kind()?;
                if tag == b'X' {
                    self.path(None, None)?;
                }
                if let Some(said) = said {
                    said.of_impl = true;
                }
            }
            b'Y' => {
                self.kind()?;
                if let Some(out) = out.as_deref_mut() {
                    out.push_str("<_ as ");
                }
                self.path(out.as_deref_mut(), None)?;
                if let Some(out) = out {
                    out.push('>');
                }
                if let Some(said) = said {
                    said.arguments = true;
                }
            }
            b'I' => {
                self.path(out, said.as_deref_mut())?;
                let mut any = false;
                while !self.eat(b'E') {
                    // (A lifetime makes no instantiation.)
                    if self.eat(b'L') {
                        self.base62()?;
                    } else {
                        any = true;
                        if self.eat(b'K') {
                            self.constant()?;
                        } else {
                            self.kind()?;
                        }
                    }
                }
                if let Some(said) = said {
                    said.arguments |= any;
                }
            }
            b'B' => self.back(|p| p.path(out, said))?,
            _ => return None,
        }
        Some(())
    }

    /// Skips a type.
    fn kind(&mut self) -> Option<()> {
        self.nested(Self::kind_inner)
    }

    fn kind_inner(&mut self) -> Option<()> {
        match self.next()? {
            b'a'..=b'z' => {}
            b'A' => {
                self.kind()?;
                self.constant()?;
            }
            b'S' | b'P' | b'O' => self.kind()?,
            b'R' | b'Q' => {
                self.lifetime()?;
                self.kind()?;
            }
            b'T' => {
                while !self.eat(b'E') {
                    self.kind()?;
                }
            }
            b'F' => {
                self.binder()?;
                self.eat(b'U');
                if self.eat(b'K') && !self.eat(b'C') {
                    self.identifier()?;
                }
                while !self.eat(b'E') {
                    self.kind()?;
                }
                self.kind()?;
            }
            b'D' => {
                self.binder()?;
                while !self.eat(b'E') {
                    self.path(None, None)?;
                    while self.eat(b'p') {
                        self.identifier()?;
                        self.kind()?;
                    }
                }
                self.eat(b'L').then_some(())?;
                self.base62()?;
            }
            // (A type with a pattern: `NonZero`'s inner one.)
            b'W' => {
                self.kind()?;
                self.pattern()?;
            }
            // (What it points to was read where it is.)
            b'B' => {
                let tag = self.at - 1;
                (self.base62()? < u64::try_from(tag).ok()?).then_some(())?;
            }
            b'C' | b'M' | b'X' | b'Y' | b'N' | b'I' => {
                self.at -= 1;
                self.path(None, None)?;
            }
            _ => return None,
        }
        Some(())
    }

    fn pattern(&mut self) -> Option<()> {
        self.nested(|p| {
            match p.next()? {
                b'R' => {
                    p.constant()?;
                    p.constant()?;
                }
                b'O' => {
                    while !p.eat(b'E') {
                        p.pattern()?;
                    }
                }
                b'N' => {}
                _ => return None,
            }
            Some(())
        })
    }

    fn lifetime(&mut self) -> Option<()> {
        if self.eat(b'L') {
            self.base62()?;
        }
        Some(())
    }

    fn binder(&mut self) -> Option<()> {
        if self.eat(b'G') {
            self.base62()?;
        }
        Some(())
    }

    /// Skips a constant.
    fn constant(&mut self) -> Option<()> {
        self.nested(Self::constant_inner)
    }

    fn constant_inner(&mut self) -> Option<()> {
        match self.next()? {
            b'p' => {}
            // (Integers, bool, char, and a string's bytes.)
            b'a'..=b'z' => {
                self.eat(b'n');
                while matches!(self.peek(), Some(b'0'..=b'9' | b'a'..=b'f')) {
                    self.at += 1;
                }
                self.eat(b'_').then_some(())?;
            }
            b'R' | b'Q' => self.constant()?,
            b'A' | b'T' => {
                while !self.eat(b'E') {
                    self.constant()?;
                }
            }
            b'V' => {
                self.path(None, None)?;
                match self.next()? {
                    b'U' => {}
                    b'T' => {
                        while !self.eat(b'E') {
                            self.constant()?;
                        }
                    }
                    b'S' => {
                        while !self.eat(b'E') {
                            self.disambiguator()?;
                            self.identifier()?;
                            self.constant()?;
                        }
                    }
                    _ => return None,
                }
            }
            b'B' => {
                let tag = self.at - 1;
                (self.base62()? < u64::try_from(tag).ok()?).then_some(())?;
            }
            _ => return None,
        }
        Some(())
    }
}

/// `name` (demangled, or debug information's) with `_` for its type
/// arguments: `<alloc::vec::Vec<_>>::push`, of `<alloc::vec::Vec<u8>>::push`;
/// `sorting::sort<_>`, of `sorting::sort<u32>(&mut [u32])`, whose
/// parameters are left out.
pub fn without_arguments(name: &str) -> String {
    let mut out = String::new();
    // Inside arguments: how deep (0: not).
    let mut depth = 0usize;
    // `<Type as Trait>`, open.
    let mut qualified = 0usize;
    let mut before = ' ';
    for (at, c) in name.char_indices() {
        // (Not `->`'s.)
        let closes = c == '>' && before != '-';
        if depth > 0 {
            match c {
                '<' => depth += 1,
                _ if closes => {
                    depth -= 1;
                    if depth == 0 {
                        out.push('>');
                    }
                }
                _ => {}
            }
        } else if c == '<'
            && (before.is_alphanumeric() || matches!(before, '_' | ':' | '$' | '}'))
            // (An older name's impl: `core::fmt::num::<impl Debug for u8>`.)
            && !name[at..].starts_with("<impl ")
        {
            // (`sort::<u8>` and `sort<u8>`, one way.)
            if out.ends_with("::") {
                out.truncate(out.len() - 2);
            }
            out.push_str("<_");
            depth = 1;
        } else if c == '(' && qualified == 0 && !out.is_empty() {
            break;
        } else {
            match c {
                '<' => qualified += 1,
                _ if closes => qualified = qualified.saturating_sub(1),
                _ => {}
            }
            out.push(c);
        }
        before = c;
    }
    out.truncate(out.trim_end().len());
    out
}

/// `name` (debug information's) without its parameters: `sorting::sort<u32>`,
/// of `sorting::sort<u32>(&mut [u32])`.
pub fn without_parameters(name: &str) -> &str {
    let mut depth = 0usize;
    let mut before = ' ';
    for (at, c) in name.char_indices() {
        match c {
            '<' => depth += 1,
            '>' if before != '-' => depth = depth.saturating_sub(1),
            '(' if depth == 0 && at > 0 => return name[..at].trim_end(),
            _ => {}
        }
        before = c;
    }
    name
}

/// `name`, as a PDB has it, with what has no name as Rust shows it:
/// `shop::checkout::{async_fn_env#0}`, of `shop::checkout::async_fn_env$0`.
pub fn unnamed_items(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(at) = rest.find('$') {
        let (before, after) = (&rest[..at], &rest[at + 1..]);
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        let start = before
            .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .map_or(0, |i| {
                i + before[i..].chars().next().map_or(1, char::len_utf8)
            });
        if digits > 0 && start < at {
            out.push_str(&before[..start]);
            out.push('{');
            out.push_str(&before[start..]);
            out.push('#');
            out.push_str(&after[..digits]);
            out.push('}');
        } else {
            out.push_str(&rest[..=at]);
            out.push_str(&after[..digits]);
        }
        rest = &after[digits..];
    }
    out.push_str(rest);
    out
}

/// Whether the function debug information names `name` has type arguments:
/// `sorting::sort<u32>(&mut [u32])`.
pub fn has_arguments(name: &str) -> bool {
    without_arguments(name).contains("<_")
}

/// What `names` have in common, with one `_` for what differs:
/// `<&_ as core::fmt::Debug>::fmt`.
pub fn in_common<'a>(names: impl IntoIterator<Item = &'a str>) -> String {
    let mut names = names.into_iter();
    let Some(first) = names.next() else {
        return String::new();
    };
    let (mut start, mut end) = (first.len(), first.len());
    let mut differ = false;
    let within = |c: char| c.is_alphanumeric() || matches!(c, '_' | ':' | '$' | '#');
    for name in names.filter(|n| *n != first) {
        differ = true;
        let same = |a: &str, b: &str| -> usize {
            a.chars()
                .zip(b.chars())
                .take_while(|(a, b)| a == b)
                .map(|(c, _)| c.len_utf8())
                .sum()
        };
        start = start.min(same(first, name));
        let backwards: usize = first
            .chars()
            .rev()
            .zip(name.chars().rev())
            .take_while(|(a, b)| a == b)
            .map(|(c, _)| c.len_utf8())
            .sum();
        end = end.min(backwards);
    }
    if !differ {
        return first.to_string();
    }
    // (Whole names only: `u8` and `u32` have nothing in common.)
    let head = first[..start].trim_end_matches(within);
    let tail = &first[first.len() - end.min(first.len() - head.len())..];
    // (Of the tail, a name cut short; but not a method's path.)
    let cut = tail.len() - tail.trim_start_matches(|c| within(c) && c != ':').len();
    format!("{head}_{}", &tail[cut..])
}

#[cfg(test)]
#[path = "rust_names_tests.rs"]
mod tests;
