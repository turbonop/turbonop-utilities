// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! The v0 mangling (`_RNvCs1234_5crate4name`, RFC 2603).

mod deep;
mod lexical;

use alloc::boxed::Box;
use alloc::string::String;
use core::mem::ManuallyDrop;

use super::MAX_OUTPUT;
use deep::{Deep, Goal};

/// A v0 name without its `_R` prefix (Mach-O adds an underscore; `R`
/// alone is allowed too).
pub(super) fn input(name: &str) -> Option<&str> {
    let rest = name
        .strip_prefix("_R")
        .or_else(|| name.strip_prefix("__R"))
        .or_else(|| name.strip_prefix('R'))?;
    // A path starts with an uppercase tag; `R` alone is too loose otherwise.
    rest.starts_with(|c: char| c.is_ascii_uppercase())
        .then_some(rest)
}

pub(super) fn demangle(mangled: &str, out: &mut String, levels: u32) -> bool {
    let (input, suffix) = match mangled.find('.') {
        Some(i) => (&mangled[..i], Some(&mangled[i..])),
        None => (mangled, None),
    };
    let mut p = Printer {
        input: input.as_bytes(),
        pos: 0,
        out,
        print: true,
        error: false,
        depth: 0,
        limit: levels,
        native_depth: levels,
        deep: ManuallyDrop::new(None),
        bound_lifetimes: 0,
        start: 0,
    };
    p.start = p.out.len();
    p.whole();
    if p.deep.is_some() {
        p.drive();
        // (Dropped here, not with the printer.)
        *p.deep = None;
    }
    if let Some(s) = suffix {
        p.push(" (");
        p.push(s);
        p.push(")");
    }
    !p.error
}

#[derive(Clone, Copy)]
enum Basic {
    Named,
    Placeholder,
    Integer,
    Bool,
    Char,
}

fn basic_type(c: u8) -> Option<(&'static str, Basic)> {
    let name = match c {
        b'a' => "i8",
        b'b' => "bool",
        b'c' => "char",
        b'd' => "f64",
        b'e' => "str",
        b'f' => "f32",
        b'h' => "u8",
        b'i' => "isize",
        b'j' => "usize",
        b'l' => "i32",
        b'm' => "u32",
        b'n' => "i128",
        b'o' => "u128",
        b'p' => "_",
        b's' => "i16",
        b't' => "u16",
        b'u' => "()",
        b'v' => "...",
        b'x' => "i64",
        b'y' => "u64",
        b'z' => "!",
        _ => return None,
    };
    let kind = match c {
        b'a' | b'h' | b'i' | b'j' | b'l' | b'm' | b'n' | b'o' | b's' | b't' | b'x' | b'y' => {
            Basic::Integer
        }
        b'b' => Basic::Bool,
        b'c' => Basic::Char,
        b'p' => Basic::Placeholder,
        _ => Basic::Named,
    };
    Some((name, kind))
}

struct Printer<'a, 'o> {
    input: &'a [u8],
    pos: usize,
    out: &'o mut String,
    /// Whether output is wanted (impl paths and the instantiating crate are
    /// parsed but not printed).
    print: bool,
    error: bool,
    /// Levels of nesting of this run (on the thread's stack).
    depth: u32,
    /// How many there may be before a call goes to `Printer::boundary`:
    /// `native_depth`, fewer near [`MAX_DEPTH`], or 0 once a run is
    /// unwinding.
    limit: u32,
    /// [`NATIVE_DEPTH`], or fewer for testing.
    native_depth: u32,
    /// Only while printing a deep name, which takes it back before
    /// returning. (Not dropped with the printer: a field to drop makes
    /// every name slower.)
    deep: ManuallyDrop<Option<Box<Deep>>>,
    bound_lifetimes: u64,
    /// Where this name's output starts in `out`.
    start: usize,
}

impl<'a> Printer<'a, '_> {
    fn push(&mut self, s: &str) {
        if self.error || !self.print {
            return;
        }
        if self.out.len() - self.start + s.len() > MAX_OUTPUT {
            self.error = true;
            return;
        }
        self.out.push_str(s);
    }

    fn push_char(&mut self, c: char) {
        let mut b = [0u8; 4];
        self.push(c.encode_utf8(&mut b));
    }

    fn push_number(&mut self, n: u64) {
        let mut b = [0u8; 20];
        let mut i = b.len();
        let mut n = n;
        loop {
            i -= 1;
            b[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        // ASCII digits.
        self.push(core::str::from_utf8(&b[i..]).unwrap_or("0"));
    }

    fn look(&self) -> u8 {
        if self.error {
            return 0;
        }
        self.input.get(self.pos).copied().unwrap_or(0)
    }

    fn next(&mut self) -> u8 {
        if self.error || self.pos >= self.input.len() {
            self.error = true;
            return 0;
        }
        self.pos += 1;
        self.input[self.pos - 1]
    }

    fn eat(&mut self, c: u8) -> bool {
        if !self.error && self.input.get(self.pos) == Some(&c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// The whole name: its path, and the instantiating crate's.
    fn whole(&mut self) {
        self.path(false, false);
        if self.pos != self.input.len() {
            // The instantiating crate.
            self.print = false;
            self.path(false, false);
            self.print = true;
        }
        if self.pos != self.input.len() {
            self.error = true;
        }
    }

    /// `<path>`. `in_type`: whether `::` before generic arguments is
    /// omitted. `leave_open`: leave generic arguments open (for a `dyn`
    /// trait's associated bindings); returns whether it did.
    fn path(&mut self, in_type: bool, leave_open: bool) -> bool {
        if self.error || self.depth >= self.limit {
            return self.boundary(Goal::Path {
                in_type,
                leave_open,
            });
        }
        self.depth += 1;
        let open = self.path_inner(in_type, leave_open);
        self.depth -= 1;
        open
    }

    fn path_inner(&mut self, in_type: bool, leave_open: bool) -> bool {
        let mut open = false;
        match self.next() {
            b'C' => {
                self.optional_base62(b's');
                let id = self.identifier();
                self.print_identifier(id);
            }
            b'M' => {
                self.impl_path(in_type);
                self.push("<");
                self.ty();
                self.push(">");
            }
            b'X' => {
                self.impl_path(in_type);
                self.push("<");
                self.ty();
                self.push(" as ");
                self.path(true, false);
                self.push(">");
            }
            b'Y' => {
                self.push("<");
                self.ty();
                self.push(" as ");
                self.path(true, false);
                self.push(">");
            }
            b'N' => {
                let ns = self.next();
                if ns.is_ascii_alphabetic() {
                    self.path(in_type, false);
                    let disambiguator = self.optional_base62(b's');
                    let id = self.identifier();
                    if ns.is_ascii_uppercase() {
                        self.push("::{");
                        match ns {
                            b'C' => self.push("closure"),
                            b'S' => self.push("shim"),
                            c => self.push_char(char::from(c)),
                        }
                        if !id.0.is_empty() {
                            self.push(":");
                            self.print_identifier(id);
                        }
                        self.push("#");
                        self.push_number(disambiguator);
                        self.push("}");
                    } else if !id.0.is_empty() {
                        self.push("::");
                        self.print_identifier(id);
                    }
                } else {
                    self.error = true;
                }
            }
            b'I' => {
                self.path(in_type, false);
                if !in_type {
                    self.push("::");
                }
                self.push("<");
                let mut i = 0;
                while !self.error && !self.eat(b'E') {
                    if i > 0 {
                        self.push(", ");
                    }
                    self.generic_arg();
                    i += 1;
                }
                if leave_open {
                    open = true;
                } else {
                    self.push(">");
                }
            }
            b'B' => {
                open = self.backref(|p| p.path(in_type, leave_open));
            }
            _ => self.error = true,
        }
        open
    }

    /// `<impl-path>`: parsed, not printed.
    fn impl_path(&mut self, in_type: bool) {
        let print = core::mem::replace(&mut self.print, false);
        self.optional_base62(b's');
        self.path(in_type, false);
        self.print = print;
    }

    /// `<backref>`: prints what an earlier position gives (when printing).
    fn backref(&mut self, f: impl FnOnce(&mut Self) -> bool) -> bool {
        let target = self.base62();
        if self.error || target >= self.pos as u64 {
            self.error = true;
            return false;
        }
        if !self.print {
            return false;
        }
        let save = self.pos;
        // Less than `pos`, so it fits.
        self.pos = usize::try_from(target).unwrap_or(0);
        let r = f(self);
        self.pos = save;
        r
    }

    fn generic_arg(&mut self) {
        if self.eat(b'L') {
            let n = self.base62();
            self.lifetime(n);
        } else if self.eat(b'K') {
            self.konst();
        } else {
            self.ty();
        }
    }

    fn ty(&mut self) {
        if self.error || self.depth >= self.limit {
            self.boundary(Goal::Ty);
            return;
        }
        self.depth += 1;
        self.ty_inner();
        self.depth -= 1;
    }

    fn ty_inner(&mut self) {
        let start = self.pos;
        let c = self.next();
        if let Some((name, _)) = basic_type(c) {
            self.push(name);
            return;
        }
        match c {
            b'A' => {
                self.push("[");
                self.ty();
                self.push("; ");
                self.konst();
                self.push("]");
            }
            b'S' => {
                self.push("[");
                self.ty();
                self.push("]");
            }
            b'T' => {
                self.push("(");
                let mut i = 0;
                while !self.error && !self.eat(b'E') {
                    if i > 0 {
                        self.push(", ");
                    }
                    self.ty();
                    i += 1;
                }
                if i == 1 {
                    self.push(",");
                }
                self.push(")");
            }
            b'R' | b'Q' => {
                self.push("&");
                if self.eat(b'L') {
                    let n = self.base62();
                    if n != 0 {
                        self.lifetime(n);
                        self.push(" ");
                    }
                }
                if c == b'Q' {
                    self.push("mut ");
                }
                self.ty();
            }
            b'P' => {
                self.push("*const ");
                self.ty();
            }
            b'O' => {
                self.push("*mut ");
                self.ty();
            }
            b'F' => self.fn_sig(),
            b'D' => {
                self.dyn_bounds();
                if self.eat(b'L') {
                    let n = self.base62();
                    if n != 0 {
                        self.push(" + ");
                        self.lifetime(n);
                    }
                } else {
                    self.error = true;
                }
            }
            b'B' => {
                self.backref(|p| {
                    p.ty();
                    false
                });
            }
            _ => {
                self.pos = start;
                self.path(true, false);
            }
        }
    }

    fn fn_sig(&mut self) {
        let saved = self.bound_lifetimes;
        self.binder();
        if self.eat(b'U') {
            self.push("unsafe ");
        }
        if self.eat(b'K') {
            self.push("extern \"");
            if self.eat(b'C') {
                self.push("C");
            } else {
                let (name, punycode) = self.identifier();
                if punycode {
                    self.error = true;
                }
                // `-` in an ABI's name is mangled as `_`.
                for c in name.chars() {
                    self.push_char(if c == '_' { '-' } else { c });
                }
            }
            self.push("\" ");
        }
        self.push("fn(");
        let mut i = 0;
        while !self.error && !self.eat(b'E') {
            if i > 0 {
                self.push(", ");
            }
            self.ty();
            i += 1;
        }
        self.push(")");
        if !self.eat(b'u') {
            self.push(" -> ");
            self.ty();
        }
        self.bound_lifetimes = saved;
    }

    fn dyn_bounds(&mut self) {
        let saved = self.bound_lifetimes;
        self.push("dyn ");
        self.binder();
        let mut i = 0;
        while !self.error && !self.eat(b'E') {
            if i > 0 {
                self.push(" + ");
            }
            self.dyn_trait();
            i += 1;
        }
        self.bound_lifetimes = saved;
    }

    fn dyn_trait(&mut self) {
        let mut open = self.path(true, true);
        while !self.error && self.eat(b'p') {
            if open {
                self.push(", ");
            } else {
                open = true;
                self.push("<");
            }
            let (name, _) = self.identifier();
            self.push(name);
            self.push(" = ");
            self.ty();
        }
        if open {
            self.push(">");
        }
    }

    /// `<binder>`: `for<'a, 'b>`.
    fn binder(&mut self) {
        let n = self.optional_base62(b'G');
        if self.error || n == 0 {
            return;
        }
        // Each bound lifetime is used later, a byte at least each: more than
        // the input can use is malformed (and would print endlessly).
        if n >= (self.input.len() as u64).saturating_sub(self.bound_lifetimes) {
            self.error = true;
            return;
        }
        self.push("for<");
        for i in 0..n {
            self.bound_lifetimes += 1;
            if i > 0 {
                self.push(", ");
            }
            self.lifetime(1);
        }
        self.push("> ");
    }

    fn konst(&mut self) {
        if self.error || self.depth >= self.limit {
            self.boundary(Goal::Konst);
            return;
        }
        self.depth += 1;
        self.konst_inner();
        self.depth -= 1;
    }

    fn konst_inner(&mut self) {
        let c = self.next();
        match basic_type(c) {
            Some((_, Basic::Integer)) => {
                if self.eat(b'n') {
                    self.push("-");
                }
                let (value, digits) = self.hex();
                if digits.len() <= 16 {
                    self.push_number(value);
                } else {
                    self.push("0x");
                    self.push(digits);
                }
            }
            Some((_, Basic::Bool)) => match self.hex().1 {
                "0" => self.push("false"),
                "1" => self.push("true"),
                _ => self.error = true,
            },
            Some((_, Basic::Char)) => {
                let (code, digits) = self.hex();
                if self.error || digits.len() > 6 {
                    self.error = true;
                } else {
                    self.push("'");
                    match code {
                        0x09 => self.push("\\t"),
                        0x0D => self.push("\\r"),
                        0x0A => self.push("\\n"),
                        0x5C => self.push("\\\\"),
                        0x22 => self.push("\""),
                        0x27 => self.push("\\'"),
                        0x20..=0x7E => self.push_char(
                            char::from_u32(u32::try_from(code).unwrap_or(0)).unwrap_or('?'),
                        ),
                        _ => {
                            self.push("\\u{");
                            self.push(digits);
                            self.push("}");
                        }
                    }
                    self.push("'");
                }
            }
            Some((_, Basic::Placeholder)) => self.push("_"),
            Some((_, Basic::Named)) => self.error = true,
            None if c == b'B' => {
                self.backref(|p| {
                    p.konst();
                    false
                });
            }
            None => self.error = true,
        }
    }
}
