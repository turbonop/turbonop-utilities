//! Numbers as LLVM's assembly writes them: wide integers in decimal, and
//! floating-point values as six digits and an exponent where those are
//! the value, else as `f0x` and their bits.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

use turbonop_llvm_module::Type;

/// A natural number: 32-bit limbs, low first, no zero ones at the top.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Natural(Vec<u32>);

impl Natural {
    fn from_words(words: &[u64]) -> Self {
        let mut n = Self(
            words
                .iter()
                .flat_map(|w| [low(*w), low(*w >> 32)])
                .collect(),
        );
        n.trim();
        n
    }

    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn bit_length(&self) -> u32 {
        self.0
            .last()
            .map_or(0, |top| low(self.0.len() as u64) * 32 - top.leading_zeros())
    }

    fn multiply(&mut self, by: u32) {
        let mut carry = 0u64;
        for limb in &mut self.0 {
            let product = u64::from(*limb) * u64::from(by) + carry;
            *limb = low(product);
            carry = product >> 32;
        }
        if carry != 0 {
            self.0.push(low(carry));
        }
        self.trim();
    }

    fn multiply_by_power_of_ten(&mut self, mut power: u32) {
        while power >= 9 {
            self.multiply(1_000_000_000);
            power -= 9;
        }
        self.multiply(10u32.pow(power));
    }

    fn shift_left(&mut self, bits: u32) {
        if self.is_zero() {
            return;
        }
        self.multiply(1 << (bits % 32));
        let limbs = (bits / 32) as usize;
        self.0.splice(0..0, core::iter::repeat_n(0, limbs));
    }

    fn compare(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }

    /// How far apart the two are.
    fn distance(&self, other: &Self) -> Self {
        let (large, small) = match self.compare(other) {
            Ordering::Less => (other, self),
            _ => (self, other),
        };
        let mut borrow = 0i64;
        let mut out = Vec::with_capacity(large.0.len());
        for (i, &limb) in large.0.iter().enumerate() {
            let mut d = i64::from(limb) - i64::from(small.0.get(i).copied().unwrap_or(0)) - borrow;
            borrow = i64::from(d < 0);
            if d < 0 {
                d += 1 << 32;
            }
            out.push(low(d.unsigned_abs()));
        }
        let mut n = Self(out);
        n.trim();
        n
    }

    fn times(&self, by: u32) -> Self {
        let mut n = self.clone();
        n.multiply(by);
        n
    }

    fn decimal(&self) -> String {
        let mut rest = self.clone();
        let mut groups = Vec::new();
        while !rest.is_zero() {
            let mut remainder = 0u64;
            for limb in rest.0.iter_mut().rev() {
                let v = (remainder << 32) | u64::from(*limb);
                *limb = low(v / 1_000_000_000);
                remainder = v % 1_000_000_000;
            }
            rest.trim();
            groups.push(remainder);
        }
        let Some(first) = groups.pop() else {
            return String::from("0");
        };
        let mut s = format!("{first}");
        for g in groups.iter().rev() {
            s.push_str(&format!("{g:09}"));
        }
        s
    }
}

/// The low 32 bits.
fn low(v: u64) -> u32 {
    (v & 0xFFFF_FFFF) as u32
}

/// Integer `value`, of `width` bits, signed.
pub(super) fn integer(value: u64, width: u32) -> i64 {
    if width == 0 || width >= 64 {
        return value.cast_signed();
    }
    let shift = 64 - width;
    (value << shift).cast_signed() >> shift
}

/// A wide integer of `width` bits, from its words (low first), signed.
pub(super) fn wide_integer(words: &[u64], width: u64) -> String {
    let mut words = words.to_vec();
    let used = usize::try_from(width.div_ceil(64)).unwrap_or(usize::MAX);
    words.truncate(used);
    let sign = width.checked_sub(1).is_some_and(|top| {
        usize::try_from(top / 64)
            .ok()
            .and_then(|w| words.get(w))
            .is_some_and(|w| w >> (top % 64) & 1 != 0)
    });
    if !sign {
        return Natural::from_words(&words).decimal();
    }
    // Two's complement within the width.
    let mut carry = true;
    for w in &mut words {
        let (v, c) = (!*w).overflowing_add(u64::from(carry));
        *w = v;
        carry = c;
    }
    if !width.is_multiple_of(64)
        && let Some(top) = words.last_mut()
    {
        *top &= (1 << (width % 64)) - 1;
    }
    format!("-{}", Natural::from_words(&words).decimal())
}

/// A binary floating-point format.
struct Format {
    /// The significand's bits, the leading one's too.
    precision: u32,
    /// The exponent's bits.
    exponent: u32,
    /// Whether the leading one is written (`x86_fp80`).
    explicit: bool,
}

/// A value's bits, low word first.
type Bits = [u64; 2];

/// A value of floating-point type `ty`, from its constant record's words.
pub(super) fn float(ty: &Type, words: &[u64]) -> Option<String> {
    let word = |i: usize| words.get(i).copied().unwrap_or(0);
    let (format, bits, width): (Format, Bits, u32) = match ty {
        Type::Half => (ieee(11, 5), [word(0) & 0xFFFF, 0], 16),
        Type::BFloat => (ieee(8, 8), [word(0) & 0xFFFF, 0], 16),
        Type::Float => (ieee(24, 8), [word(0) & 0xFFFF_FFFF, 0], 32),
        Type::Double => (ieee(53, 11), [word(0), 0], 64),
        Type::X86Fp80 => (
            Format {
                precision: 64,
                exponent: 15,
                explicit: true,
            },
            // The record has the high 64 bits, then the low 16.
            [word(0) << 16 | word(1) & 0xFFFF, word(0) >> 48],
            80,
        ),
        Type::Fp128 => (ieee(113, 15), [word(0), word(1)], 128),
        Type::PpcFp128 => {
            // Two doubles: the second is zero in most constants.
            if word(1) != 0 {
                return Some(hexadecimal(&[word(0), word(1)], 128));
            }
            return Some(
                special(&ieee(53, 11), [word(0), 0])
                    .or_else(|| decimal(&ieee(53, 11), [word(0), 0], 106))
                    .unwrap_or_else(|| hexadecimal(&[word(0), 0], 128)),
            );
        }
        _ => return None,
    };
    let precision = format.precision;
    Some(
        special(&format, bits)
            .or_else(|| decimal(&format, bits, precision))
            .unwrap_or_else(|| hexadecimal(&bits, width)),
    )
}

fn ieee(precision: u32, exponent: u32) -> Format {
    Format {
        precision,
        exponent,
        explicit: false,
    }
}

/// `f0x` and every bit.
fn hexadecimal(bits: &Bits, width: u32) -> String {
    let value = u128::from(bits[1]) << 64 | u128::from(bits[0]);
    format!("f0x{value:0digits$X}", digits = (width / 4) as usize)
}

/// A value's sign, exponent field, and significand field.
fn fields(format: &Format, bits: Bits) -> (bool, u32, u128) {
    let value = u128::from(bits[1]) << 64 | u128::from(bits[0]);
    let stored = format.precision - u32::from(!format.explicit);
    let significand = value & ((1u128 << stored) - 1);
    let exponent = (value >> stored) & ((1 << format.exponent) - 1);
    let negative = value >> (stored + format.exponent) & 1 != 0;
    (negative, low((exponent & 0xFFFF_FFFF) as u64), significand)
}

/// An infinity or a NaN.
fn special(format: &Format, bits: Bits) -> Option<String> {
    let (negative, exponent, significand) = fields(format, bits);
    if exponent != (1 << format.exponent) - 1 {
        return None;
    }
    let sign = if negative { '-' } else { '+' };
    // The payload is below the leading one.
    let payload = significand & ((1u128 << (format.precision - 1)) - 1);
    if payload == 0 {
        return Some(format!("{sign}inf"));
    }
    let quiet = 1u128 << (format.precision - 2);
    if payload == quiet {
        return Some(format!("{sign}qnan"));
    }
    let signaling = if payload & quiet == 0 { "s" } else { "" };
    Some(format!("{sign}{signaling}nan(0x{:X})", payload & !quiet))
}

/// The value as six significant digits, if they're it (the nearest value of
/// `precision` bits to them).
fn decimal(format: &Format, bits: Bits, precision: u32) -> Option<String> {
    let (negative, exponent, significand) = fields(format, bits);
    let sign = if negative { "-" } else { "" };
    let bias = (1i32 << (format.exponent - 1)) - 1;
    let fraction = format.precision.cast_signed() - 1;
    let normal = exponent != 0;
    let mut m = significand;
    if normal && !format.explicit {
        m |= 1u128 << fraction;
    }
    if m == 0 {
        return Some(format!("{sign}0.000000e+00"));
    }
    let mut k = i32::try_from(exponent.max(1)).ok()? - bias - fraction;
    // A wider precision's unit is smaller.
    let wider = precision - format.precision;
    if wider > 0 {
        m <<= wider;
        k -= wider.cast_signed();
    }
    let (digits, power) = six_digits(m, k, normal && m.is_power_of_two())?;
    Some(format!(
        "{sign}{}.{:05}0e{}{:02}",
        digits / 100_000,
        digits % 100_000,
        if power < 0 { '-' } else { '+' },
        power.unsigned_abs()
    ))
}

/// How many decimal digits of `m * 2^k` LLVM rounds to six, if it doesn't
/// round all: `power` is the first's power of ten. (It first divides by a
/// power of ten that leaves at least 20 bits, dropping the remainder.)
fn digits_kept(m: u128, k: i32, power: i32) -> Option<i32> {
    let zeros = m.trailing_zeros();
    let (m, k) = (m >> zeros, k + zeros.cast_signed());
    let half = |shift: u32| u64::try_from(m >> shift & u128::from(u64::MAX)).unwrap_or(0);
    let mut n = Natural::from_words(&[half(0), half(64)]);
    // An integer, by a power of ten: `m * 5^-k`, `10^-k` times as large.
    let below = (-k).max(0);
    for _ in 0..below / 13 {
        n.multiply(5u32.pow(13));
    }
    n.multiply(5u32.pow((below % 13).unsigned_abs()));
    let bits = i32::try_from(n.bit_length()).ok()? + k.max(0);
    let dropped = (bits - 20).max(0) * 59 / 196;
    (dropped > 0).then_some(power + 1 + below - dropped)
}

/// The six digits, and the power of ten of the first, that LLVM rounds
/// `m * 2^k` to, if `m * 2^k` is the value nearest them. (`boundary`: the
/// next lower value is half as far as the next higher.)
fn six_digits(m: u128, k: i32, boundary: bool) -> Option<(u32, i32)> {
    let significand = m;
    let half = |shift: u32| u64::try_from(m >> shift & u128::from(u64::MAX)).unwrap_or(0);
    let m = Natural::from_words(&[half(0), half(64)]);
    // log10(2), in 2^-32ths: near enough to be one off at most.
    let log2 = i64::from(m.bit_length()) - 1 + i64::from(k);
    let mut power = i32::try_from((log2 * 1_292_913_986) >> 32).ok()?;
    for _ in 0..4 {
        // The value is `n / d` hundred-thousandths of 10^power.
        let scale = power - 5;
        let mut unit = Natural(alloc::vec![1]);
        unit.shift_left(k.max(0).unsigned_abs());
        unit.multiply_by_power_of_ten((-scale).max(0).unsigned_abs());
        let mut d = Natural(alloc::vec![1]);
        d.shift_left((-k).max(0).unsigned_abs());
        d.multiply_by_power_of_ten(scale.max(0).unsigned_abs());
        // n = m * unit.
        let mut n = Natural::default();
        for limb in m.0.iter().rev() {
            n.shift_left(32);
            n = add(&n, &unit.times(*limb));
        }
        if n.compare(&d.times(1_000_000)) != Ordering::Less {
            power += 1;
            continue;
        }
        if n.compare(&d.times(100_000)) == Ordering::Less {
            power -= 1;
            continue;
        }
        // The quotient, a bit at a time, then rounded.
        let mut q = 0u32;
        for bit in (0..20).rev() {
            let candidate = q | 1 << bit;
            if d.times(candidate).compare(&n) != Ordering::Greater {
                q = candidate;
            }
        }
        // (LLVM may have no seventh digit to round by.)
        if n.distance(&d.times(q)).times(2).compare(&d) != Ordering::Less
            && digits_kept(significand, k, power).is_none_or(|digits| digits > 6)
        {
            q += 1;
        }
        let digits = d.times(q);
        let below = digits.compare(&n) == Ordering::Less;
        let off = n
            .distance(&digits)
            .times(if below && boundary { 4 } else { 2 });
        let even = m.0.first().is_none_or(|l| l % 2 == 0);
        let nearest = match off.compare(&unit) {
            Ordering::Less => true,
            Ordering::Equal => even,
            Ordering::Greater => false,
        };
        return nearest.then(|| {
            if q == 1_000_000 {
                (100_000, power + 1)
            } else {
                (q, power)
            }
        });
    }
    None
}

fn add(a: &Natural, b: &Natural) -> Natural {
    let mut carry = 0u64;
    let mut out = Vec::with_capacity(a.0.len().max(b.0.len()) + 1);
    for i in 0..a.0.len().max(b.0.len()) {
        let sum = u64::from(a.0.get(i).copied().unwrap_or(0))
            + u64::from(b.0.get(i).copied().unwrap_or(0))
            + carry;
        out.push(low(sum));
        carry = sum >> 32;
    }
    out.push(low(carry));
    let mut n = Natural(out);
    n.trim();
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_are_six_digits_or_their_bits() {
        let double = |v: f64| float(&Type::Double, &[v.to_bits()]).unwrap();
        assert_eq!(double(1.0), "1.000000e+00");
        assert_eq!(double(0.1), "1.000000e-01");
        assert_eq!(double(-0.0), "-0.000000e+00");
        assert_eq!(double(1e22), "1.000000e+22");
        assert_eq!(double(1e300), "1.000000e+300");
        assert_eq!(double(5e-324), "4.940660e-324");
        assert_eq!(double(123456.0), "1.234560e+05");
        assert_eq!(double(1234567.0), "f0x4132D68700000000");
        assert_eq!(double(999_999.5), "f0x412E847F00000000");
        assert_eq!(double(f64::INFINITY), "+inf");
        assert_eq!(double(f64::from_bits(0xFFF8 << 48)), "-qnan");
        assert_eq!(double(f64::from_bits(0x7FF0_0000_0000_0001)), "+snan(0x1)");
        assert_eq!(double(f64::from_bits(0x7FF8_0000_0000_0010)), "+nan(0x10)");
        let single = |v: f32| float(&Type::Float, &[u64::from(v.to_bits())]).unwrap();
        assert_eq!(single(0.1), "1.000000e-01");
        assert_eq!(single(16_777_216.0), "f0x4B800000");
        // Those LLVM cuts to 999999 before it rounds, and one it doesn't.
        assert_eq!(single(0.01), "f0x3C23D70A");
        assert_eq!(single(0.0001), "f0x38D1B717");
        assert_eq!(single(0.001), "1.000000e-03");
        assert_eq!(float(&Type::Half, &[0x211F]).unwrap(), "1.000210e-02");
        assert_eq!(float(&Type::Half, &[0x3C00]).unwrap(), "1.000000e+00");
        assert_eq!(float(&Type::BFloat, &[0x3F80]).unwrap(), "1.000000e+00");
        assert_eq!(
            float(&Type::X86Fp80, &[0x3FFF_8000_0000_0000, 0]).unwrap(),
            "1.000000e+00"
        );
        assert_eq!(
            float(&Type::Fp128, &[0, 0x3FFF << 48]).unwrap(),
            "1.000000e+00"
        );
        assert_eq!(
            float(&Type::PpcFp128, &[1.0f64.to_bits(), 0]).unwrap(),
            "1.000000e+00"
        );
        // A tenth isn't one of two doubles' with the second zero.
        assert_eq!(
            float(&Type::PpcFp128, &[0.1f64.to_bits(), 0]).unwrap(),
            "f0x00000000000000003FB999999999999A"
        );
    }

    #[test]
    fn six_digits_agree_with_the_standard_library() {
        // Every power of two, and numbers around them.
        for e in 0..2047u64 {
            for m in [0, 1, 0x8_0000_0000_0000, 0xF_FFFF_FFFF_FFFF] {
                let v = f64::from_bits(e << 52 | m);
                let s = format!("{v:.5e}");
                let is_rounded_up = format!("{v:.30e}")[..7] != s[..7];
                let expected = (s.parse::<f64>() == Ok(v)).then_some(());
                let ours = decimal(&ieee(53, 11), [v.to_bits(), 0], 53);
                if ours.is_some() || !is_rounded_up {
                    assert_eq!(ours.as_ref().map(|_| ()), expected, "{v:e}");
                }
                if let Some(ours) = ours {
                    assert_eq!(ours.parse::<f64>(), Ok(v));
                }
            }
        }
    }

    #[test]
    fn wide_integers_are_decimal() {
        assert_eq!(
            wide_integer(&[u64::MAX, u64::MAX >> 1], 128),
            i128::MAX.to_string()
        );
        assert_eq!(wide_integer(&[0, 1 << 63], 128), i128::MIN.to_string());
        assert_eq!(wide_integer(&[u64::MAX, u64::MAX], 128), "-1");
        assert_eq!(wide_integer(&[u64::MAX, 1], 65), "-1");
        assert_eq!(wide_integer(&[0, 0], 65), "0");
        assert_eq!(integer(0xFF, 8), -1);
        assert_eq!(integer(0x7F, 8), 127);
    }
}
