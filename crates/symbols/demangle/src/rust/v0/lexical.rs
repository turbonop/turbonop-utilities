// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! The v0 mangling's identifiers, lifetimes, and numbers.

use alloc::string::String;

use super::super::MAX_OUTPUT;
use super::Printer;

impl<'a> Printer<'a, '_> {
    /// `<undisambiguated-identifier>`: the bytes, and whether they are
    /// Punycode.
    pub(super) fn identifier(&mut self) -> (&'a str, bool) {
        let punycode = self.eat(b'u');
        let len = self.decimal();
        self.eat(b'_');
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        if self.error || len > self.input.len() - self.pos {
            self.error = true;
            return ("", false);
        }
        let input: &'a [u8] = self.input;
        let bytes = &input[self.pos..self.pos + len];
        self.pos += len;
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            self.error = true;
            return ("", false);
        }
        // ASCII, checked above.
        (core::str::from_utf8(bytes).unwrap_or(""), punycode)
    }

    pub(super) fn print_identifier(&mut self, (name, punycode): (&str, bool)) {
        if self.error || !self.print {
            return;
        }
        if punycode {
            let mut decoded = String::new();
            if punycode_decode(name, &mut decoded) {
                self.push(&decoded);
            } else {
                self.error = true;
            }
        } else {
            self.push(name);
        }
    }

    pub(super) fn lifetime(&mut self, index: u64) {
        if index == 0 {
            self.push("'_");
            return;
        }
        if index > self.bound_lifetimes {
            self.error = true;
            return;
        }
        let depth = self.bound_lifetimes - index;
        self.push("'");
        if depth < 26 {
            // Below 26.
            self.push_char(char::from(b'a' + u8::try_from(depth).unwrap_or(0)));
        } else {
            self.push("z");
            self.push_number(depth - 26 + 1);
        }
    }

    /// `<base-62-number>`: `_` is 0, `0_` is 1, ...
    pub(super) fn base62(&mut self) -> u64 {
        if self.eat(b'_') {
            return 0;
        }
        let mut value: u64 = 0;
        loop {
            let c = self.next();
            let digit = match c {
                b'_' => break,
                b'0'..=b'9' => c - b'0',
                b'a'..=b'z' => 10 + (c - b'a'),
                b'A'..=b'Z' => 36 + (c - b'A'),
                _ => {
                    self.error = true;
                    return 0;
                }
            };
            match value
                .checked_mul(62)
                .and_then(|v| v.checked_add(u64::from(digit)))
            {
                Some(v) => value = v,
                None => {
                    self.error = true;
                    return 0;
                }
            }
        }
        match value.checked_add(1) {
            Some(v) => v,
            None => {
                self.error = true;
                0
            }
        }
    }

    /// A base-62 number after `tag`, plus one; 0 without the tag.
    pub(super) fn optional_base62(&mut self, tag: u8) -> u64 {
        if !self.eat(tag) {
            return 0;
        }
        let n = self.base62();
        if self.error {
            return 0;
        }
        match n.checked_add(1) {
            Some(v) => v,
            None => {
                self.error = true;
                0
            }
        }
    }

    fn decimal(&mut self) -> u64 {
        let c = self.look();
        if !c.is_ascii_digit() {
            self.error = true;
            return 0;
        }
        if c == b'0' {
            self.pos += 1;
            return 0;
        }
        let mut value: u64 = 0;
        while self.look().is_ascii_digit() {
            let d = u64::from(self.next() - b'0');
            match value.checked_mul(10).and_then(|v| v.checked_add(d)) {
                Some(v) => value = v,
                None => {
                    self.error = true;
                    return 0;
                }
            }
        }
        value
    }

    /// `<hex-number>`: its value (unspecified past 16 digits) and digits.
    pub(super) fn hex(&mut self) -> (u64, &'a str) {
        let start = self.pos;
        let mut value: u64 = 0;
        let c = self.look();
        if !(c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
            self.error = true;
        }
        if self.eat(b'0') {
            if !self.eat(b'_') {
                self.error = true;
            }
        } else {
            while !self.error && !self.eat(b'_') {
                let c = self.next();
                let d = match c {
                    b'0'..=b'9' => c - b'0',
                    b'a'..=b'f' => 10 + (c - b'a'),
                    _ => {
                        self.error = true;
                        0
                    }
                };
                value = value.wrapping_mul(16).wrapping_add(u64::from(d));
            }
        }
        if self.error {
            return (0, "");
        }
        let input: &'a [u8] = self.input;
        (
            value,
            core::str::from_utf8(&input[start..self.pos - 1]).unwrap_or(""),
        )
    }
}

/// RFC 3492 Punycode, with `_` (not `-`) before the encoded part, as Rust
/// writes it; appends to `out`.
fn punycode_decode(input: &str, out: &mut String) -> bool {
    let (basic, encoded) = match input.rfind('_') {
        Some(i) => (&input[..i], &input[i + 1..]),
        None => ("", input),
    };
    let mut chars: alloc::vec::Vec<char> = alloc::vec::Vec::new();
    for c in basic.chars() {
        if !(c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
        chars.push(c);
    }
    const BASE: u64 = 36;
    const TMIN: u64 = 1;
    const TMAX: u64 = 26;
    const SKEW: u64 = 38;
    let mut damp = 700;
    let mut bias = 72;
    let mut n: u64 = 0x80;
    let mut i: u64 = 0;
    let mut bytes = encoded.bytes().peekable();
    while bytes.peek().is_some() {
        let old_i = i;
        let mut w: u64 = 1;
        let mut k = BASE;
        loop {
            let Some(c) = bytes.next() else {
                return false;
            };
            let digit = match c {
                b'a'..=b'z' => u64::from(c - b'a'),
                b'0'..=b'9' => 26 + u64::from(c - b'0'),
                _ => return false,
            };
            let Some(next) = digit.checked_mul(w).and_then(|d| i.checked_add(d)) else {
                return false;
            };
            i = next;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            let Some(nw) = w.checked_mul(BASE - t) else {
                return false;
            };
            w = nw;
            k += BASE;
        }
        let points = chars.len() as u64 + 1;
        // Adapt the bias.
        let mut delta = (i - old_i) / damp;
        damp = 2;
        delta += delta / points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        bias = k + ((BASE - TMIN + 1) * delta) / (delta + SKEW);
        let Some(nn) = n.checked_add(i / points) else {
            return false;
        };
        n = nn;
        i %= points;
        let Some(c) = u32::try_from(n).ok().and_then(char::from_u32) else {
            return false;
        };
        if chars.len() >= MAX_OUTPUT {
            return false;
        }
        // Below `points`, which counts `chars`.
        chars.insert(usize::try_from(i).unwrap_or(chars.len()), c);
        i += 1;
    }
    out.extend(chars);
    true
}
