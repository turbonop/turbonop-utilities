//! A value as resource tables and compiled XML have it: eight bytes, of
//! which four are its data, and one says what they are.

use std::fmt;

use turbonop_core::Result;

use crate::chunk::Chunk;

/// The size of a value.
pub(crate) const SIZE: usize = 8;

/// A value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    /// None: undefined, or (`true`) defined to be empty.
    Null(bool),
    /// A resource, by its id.
    Reference(u32),
    /// An attribute of the theme, by its id.
    Attribute(u32),
    /// A resource of a shared library, whose package's id is only known
    /// where it is loaded.
    DynamicReference(u32),
    /// An attribute of one.
    DynamicAttribute(u32),
    /// A string: its place in the pool (the table's, or the document's).
    String(u32),
    /// A number (its bits).
    Float(u32),
    /// A length, with its unit: see [`complex`].
    Dimension(u32),
    /// A part of a whole: see [`complex`].
    Fraction(u32),
    /// A whole number.
    Decimal(u32),
    /// One written in hexadecimal: flags, most often.
    Hexadecimal(u32),
    /// A truth value.
    Boolean(bool),
    /// A color (ARGB), however it was written.
    Color(u32),
    /// What isn't known: its type, and its data.
    Other(u8, u32),
}

impl Value {
    /// The value at `at` of `chunk`.
    pub(crate) fn read(chunk: &Chunk<'_>, at: usize) -> Result<Self> {
        let kind = chunk.u8(at + 3, "value")?;
        Ok(Self::of(kind, chunk.u32(at + 4, "value")?))
    }

    /// The value whose type is `kind`, and whose data are `data`.
    pub fn of(kind: u8, data: u32) -> Self {
        match kind {
            0x00 => Self::Null(data == 1),
            0x01 => Self::Reference(data),
            0x02 => Self::Attribute(data),
            0x03 => Self::String(data),
            0x04 => Self::Float(data),
            0x05 => Self::Dimension(data),
            0x06 => Self::Fraction(data),
            0x07 => Self::DynamicReference(data),
            0x08 => Self::DynamicAttribute(data),
            0x10 => Self::Decimal(data),
            0x11 => Self::Hexadecimal(data),
            0x12 => Self::Boolean(data != 0),
            0x1C..=0x1F => Self::Color(data),
            _ => Self::Other(kind, data),
        }
    }

    /// It as a whole number, if it is one.
    pub fn integer(self) -> Option<u32> {
        match self {
            Self::Decimal(v) | Self::Hexadecimal(v) => Some(v),
            _ => None,
        }
    }

    /// The resource it refers to, if it does.
    pub fn reference(self) -> Option<u32> {
        match self {
            Self::Reference(id) | Self::DynamicReference(id) if id != 0 => Some(id),
            _ => None,
        }
    }
}

/// It as `aapt2 dump` writes it (a string, as its place in the pool; a
/// reference, by its number).
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Null(false) => f.write_str("@null"),
            Self::Null(true) => f.write_str("@empty"),
            Self::Reference(0) | Self::DynamicReference(0) => f.write_str("@null"),
            Self::Reference(id) | Self::DynamicReference(id) => write!(f, "@{id:#010x}"),
            Self::Attribute(id) | Self::DynamicAttribute(id) => write!(f, "?{id:#010x}"),
            Self::String(at) => write!(f, "string #{at}"),
            Self::Float(bits) => f.write_str(&general(f32::from_bits(bits))),
            Self::Dimension(v) => {
                let units = ["px", "dp", "sp", "pt", "in", "mm"];
                let unit = units.get((v & 0xF) as usize).unwrap_or(&" (unknown unit)");
                write!(f, "{:.6}{unit}", complex(v))
            }
            Self::Fraction(v) => {
                let unit = match v & 0xF {
                    0 => "%",
                    1 => "%p",
                    _ => " (unknown unit)",
                };
                write!(f, "{:.6}{unit}", complex(v))
            }
            Self::Decimal(v) => write!(f, "{}", v.cast_signed()),
            Self::Hexadecimal(v) => write!(f, "{v:#010x}"),
            Self::Boolean(v) => write!(f, "{v}"),
            Self::Color(v) => write!(f, "#{v:08x}"),
            Self::Other(kind, v) => write!(f, "(unknown {kind:#04x}) {v:#010x}"),
        }
    }
}

/// The number of a dimension or a fraction: 24 bits, its point in one of
/// four places.
pub fn complex(v: u32) -> f32 {
    let places = match (v >> 4) & 3 {
        0 => 0,
        1 => 7,
        2 => 15,
        _ => 23,
    };
    let mantissa = v.cast_signed() >> 8;
    #[expect(clippy::cast_precision_loss, reason = "24 bits are what an f32 has")]
    let mantissa = mantissa as f32;
    mantissa / 2f32.powi(places)
}

/// A number to six digits, as C's `%g` has it.
fn general(v: f32) -> String {
    if v == 0.0 || !v.is_finite() {
        return format!("{v}").to_lowercase();
    }
    let scientific = format!("{v:.5e}");
    let (digits, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let trimmed = |s: &str| match s.contains('.') {
        true => s.trim_end_matches('0').trim_end_matches('.').to_string(),
        false => s.to_string(),
    };
    if (-4..6).contains(&exponent) {
        let places = usize::try_from(5 - exponent).unwrap_or(0);
        return trimmed(&format!("{v:.places$}"));
    }
    let sign = if exponent < 0 { '-' } else { '+' };
    format!("{}e{sign}{:02}", trimmed(digits), exponent.abs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_as_c_writes_them() {
        for (v, text) in [
            (0.0, "0"),
            (1.5, "1.5"),
            (0.75, "0.75"),
            (-3.0, "-3"),
            (123_456.0, "123456"),
            (1_234_567.0, "1.23457e+06"),
            (0.0001, "0.0001"),
            (0.000_012, "1.2e-05"),
        ] {
            assert_eq!(general(v), text);
        }
    }

    #[test]
    fn values_of_every_type() {
        for (kind, data, text) in [
            (0x00, 0, "@null"),
            (0x00, 1, "@empty"),
            (0x01, 0x7F01_0002, "@0x7f010002"),
            (0x01, 0, "@null"),
            (0x02, 0x0101_0036, "?0x01010036"),
            (0x04, 1.5f32.to_bits(), "1.5"),
            (0x05, 16 << 8 | 1, "16.000000dp"),
            (0x05, (25 << 7) << 7 | 1 << 4 | 2, "12.500000sp"),
            (0x05, 0xFFFF_FF00, "-1.000000px"),
            (0x06, 1 << 29 | 3 << 4 | 1, "0.250000%p"),
            (0x07, 0x0201_0000, "@0x02010000"),
            (0x08, 0x0201_0000, "?0x02010000"),
            (0x10, 0xFFFF_FFF9, "-7"),
            (0x11, 0x30001, "0x00030001"),
            (0x12, 0xFFFF_FFFF, "true"),
            (0x1C, 0x80FF_0000, "#80ff0000"),
            (0x1F, 0xFF33_6699, "#ff336699"),
            (0x33, 5, "(unknown 0x33) 0x00000005"),
        ] {
            assert_eq!(Value::of(kind, data).to_string(), text);
        }
    }
}
