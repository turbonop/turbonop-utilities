// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Floating literals.

use super::super::ast::FloatKind;
use super::Printer;

impl Printer<'_, '_> {
    /// A floating literal, as C's `%a` prints it (normalized: `0x1.4p+2`),
    /// with `f` for `float` and `L` for `long double`.
    pub(super) fn float(&mut self, kind: FloatKind, hex: &[u8]) {
        let Some(bits) = parse_hex(hex) else {
            return;
        };
        match kind {
            FloatKind::Float => {
                let f = f32::from_bits(u32::try_from(bits).unwrap_or(0));
                self.hex_double(f64::from(f).to_bits());
                self.push(b"f");
            }
            FloatKind::Double => self.hex_double(u64::try_from(bits).unwrap_or(0)),
            FloatKind::LongDouble => {
                self.hex_x87(bits);
                self.push(b"L");
            }
        }
    }

    fn hex_double(&mut self, bits: u64) {
        let neg = bits >> 63 != 0;
        let exp = ((bits >> 52) & 0x7FF) as i64;
        let frac = bits & ((1 << 52) - 1);
        if exp == 0x7FF {
            if neg {
                self.push(b"-");
            }
            self.push(if frac == 0 { b"inf" } else { b"nan" });
            return;
        }
        if neg {
            self.push(b"-");
        }
        if exp == 0 && frac == 0 {
            self.push(b"0x0p+0");
            return;
        }
        // Subnormals as glibc writes them: 0x0.<fraction>p-1022.
        let (lead, e) = if exp == 0 {
            (b'0', -1022)
        } else {
            (b'1', exp - 1023)
        };
        self.push(b"0x");
        self.push_byte(lead);
        self.hex_fraction(frac << 12);
        self.exponent(e);
    }

    /// The x87 80-bit format: 16 bits of sign and exponent, then a 64-bit
    /// significand with an explicit integer bit.
    fn hex_x87(&mut self, bits: u128) {
        let mant = u64::try_from(bits & u128::from(u64::MAX)).unwrap_or(0);
        let se = u16::try_from((bits >> 64) & 0xFFFF).unwrap_or(0);
        let neg = se >> 15 != 0;
        let exp = i64::from(se & 0x7FFF);
        if neg {
            self.push(b"-");
        }
        if exp == 0x7FFF {
            self.push(if mant << 1 == 0 { b"inf" } else { b"nan" });
            return;
        }
        if mant == 0 {
            self.push(b"0x0p+0");
            return;
        }
        // Normalize: the leading 1 at the top.
        let shift = mant.leading_zeros();
        let m = mant << shift;
        let e = if exp == 0 { -16382 } else { exp - 16383 } - i64::from(shift);
        self.push(b"0x1");
        self.hex_fraction(m << 1);
        self.exponent(e);
    }

    /// `.` and the hex digits of a left-aligned fraction, trailing zeros
    /// dropped (nothing if it is zero).
    fn hex_fraction(&mut self, frac: u64) {
        if frac == 0 {
            return;
        }
        self.push(b".");
        let mut f = frac;
        while f != 0 {
            let d = (f >> 60) as u8;
            self.push_byte(if d < 10 { b'0' + d } else { b'a' + d - 10 });
            f <<= 4;
        }
    }

    fn exponent(&mut self, e: i64) {
        self.push(if e < 0 { b"p-" } else { b"p+" });
        self.push_number(e.unsigned_abs());
    }
}

fn parse_hex(s: &[u8]) -> Option<u128> {
    let mut v: u128 = 0;
    for &c in s {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => return None,
        };
        v = (v << 4) | u128::from(d);
    }
    Some(v)
}
